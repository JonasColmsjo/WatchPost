#!/usr/bin/env python3
"""CLI for querying the exploited CVEs collection: status, search, show."""

import re
import sys

from pymongo import MongoClient


def get_db():
    return MongoClient("mongodb://127.0.0.1:27017")["misp"]


def cmd_status():
    db = get_db()
    coll = db["cves"]
    total = coll.count_documents({})
    if total == 0:
        print("No CVEs yet. Run: just darkweb sync")
        return

    with_poc = coll.count_documents({"poc_urls.0": {"$exists": True}})
    with_actors = coll.count_documents({"actor_names.0": {"$exists": True}})
    with_reports = coll.count_documents({"report_count": {"$gt": 0}})

    print("=== Exploited CVEs ===")
    print(f"Total CVEs:      {total:,}")
    print(f"With PoC:        {with_poc:,}")
    print(f"With actors:     {with_actors:,}")
    print(f"In reports:      {with_reports:,}")

    # Top vendors
    results = list(coll.aggregate([
        {"$match": {"vendor": {"$nin": [None, ""]}}},
        {"$group": {"_id": "$vendor", "count": {"$sum": 1}}},
        {"$sort": {"count": -1}},
        {"$limit": 15},
    ]))
    if results:
        print()
        print("Top vendors:")
        for r in results:
            print(f"  {r['count']:>3}x {r['_id']}")

    # Vuln type distribution
    results = list(coll.aggregate([
        {"$match": {"vuln_type": {"$nin": [None, ""]}}},
        {"$group": {"_id": "$vuln_type", "count": {"$sum": 1}}},
        {"$sort": {"count": -1}},
        {"$limit": 10},
    ]))
    if results:
        print()
        print("Vulnerability types:")
        for r in results:
            print(f"  {r['count']:>3}x {r['_id']}")

    # CVEs with most actor associations
    results = list(coll.find(
        {"actor_names.0": {"$exists": True}},
        {"cve_id": 1, "vendor": 1, "actor_names": 1, "_id": 0},
    ).sort("actor_names", -1).limit(10))
    # Sort by count of actor_names descending
    results.sort(key=lambda x: len(x.get("actor_names", [])), reverse=True)
    if results:
        print()
        print("Most exploited (by actor count):")
        for r in results[:10]:
            actors = r.get("actor_names", [])
            print(f"  {r['cve_id']:<18} {r.get('vendor', '?'):<15} "
                  f"{len(actors)} actors: {', '.join(actors[:5])}")


def cmd_search(query):
    db = get_db()
    pattern = re.compile(query, re.IGNORECASE)
    results = list(db.cves.find(
        {"$or": [
            {"cve_id": pattern},
            {"vendor": pattern},
            {"vuln_type": pattern},
            {"actor_names": pattern},
        ]},
        {"_id": 0},
    ).sort("cve_id", 1).limit(30))

    if not results:
        print(f"No CVEs matching: {query}")
        return

    print(f"Found {len(results)} CVE(s) matching: {query}")
    print()
    print(f"  {'CVE ID':<18} {'Vendor':<15} {'Type':<25} {'Actors':>6} {'PoC':>4}")
    print(f"  {'─'*18} {'─'*15} {'─'*25} {'─'*6} {'─'*4}")
    for r in results:
        n_actors = len(r.get("actor_names", []))
        n_poc = len(r.get("poc_urls", []))
        print(f"  {r['cve_id']:<18} {r.get('vendor', '?'):<15} "
              f"{r.get('vuln_type', '?'):<25} {n_actors:>6} {n_poc:>4}")


def cmd_show(cve_id):
    db = get_db()

    # Normalize input
    cve_id = re.sub(r"CVE\s+(\d{4})", r"CVE-\1", cve_id.strip())

    doc = db.cves.find_one({"cve_id": cve_id})
    if not doc:
        # Try case-insensitive regex
        doc = db.cves.find_one({"cve_id": re.compile(cve_id, re.IGNORECASE)})
    if not doc:
        print(f"CVE not found: {cve_id}")
        return

    print(f"{'='*60}")
    print(f"  {doc['cve_id']}")
    print(f"{'='*60}")
    print(f"\n  Vendor:    {doc.get('vendor', '?')}")
    print(f"  Type:      {doc.get('vuln_type', '?')}")

    poc_urls = doc.get("poc_urls", [])
    if poc_urls:
        print(f"\n  PoC URLs ({len(poc_urls)}):")
        for u in poc_urls:
            print(f"    {u}")

    # Actor cross-refs from cves collection
    actor_names = doc.get("actor_names", [])

    # Also query threat_actors directly for richer data
    if actor_names:
        print(f"\n  Threat actors exploiting this CVE ({len(actor_names)}):")
        for name in sorted(actor_names):
            actor = db.threat_actors.find_one(
                {"name": name},
                {"country": 1, "mitre_id": 1, "_id": 0},
            )
            if actor:
                country = f" ({actor.get('country', '?')})" if actor.get("country") else ""
                mitre = f" [{actor['mitre_id']}]" if actor.get("mitre_id") else ""
                print(f"    {name}{country}{mitre}")
            else:
                print(f"    {name}")
    else:
        # Fallback: check threat_actors.cves directly
        actors = list(db.threat_actors.find(
            {"cves": doc["cve_id"]},
            {"name": 1, "country": 1, "mitre_id": 1, "_id": 0},
        ).sort("name", 1))
        if actors:
            print(f"\n  Threat actors exploiting this CVE ({len(actors)}):")
            for a in actors:
                country = f" ({a.get('country', '?')})" if a.get("country") else ""
                mitre = f" [{a['mitre_id']}]" if a.get("mitre_id") else ""
                print(f"    {a['name']}{country}{mitre}")

    # Reports mentioning this CVE
    reports = list(db.threat_reports.find(
        {"cves": doc["cve_id"]},
        {"title": 1, "source": 1, "published": 1, "actors.name": 1, "_id": 0},
    ).sort("published", -1).limit(10))

    rcount = doc.get("report_count", len(reports))
    if reports:
        print(f"\n  Threat reports mentioning this CVE ({rcount}):")
        for r in reports:
            actors = ", ".join(a["name"] for a in r.get("actors", []) if a.get("name"))
            print(f"    [{r.get('published', '?')}] {r['title'][:60]}  [{r['source']}]")
            if actors:
                print(f"      actors: {actors}")

    print()


def main():
    if len(sys.argv) < 2:
        print("Usage: cves_cli.py <status|search|show>")
        print()
        print("  status              - CVE stats: total, top vendors, types")
        print('  search "Fortinet"   - Search by CVE ID, vendor, type')
        print("  show CVE-2024-21762 - Full CVE detail with actor/report cross-refs")
        sys.exit(1)

    action = sys.argv[1]
    if action == "status":
        cmd_status()
    elif action == "search":
        if len(sys.argv) < 3:
            print('Usage: cves_cli.py search "Fortinet"')
            sys.exit(1)
        cmd_search(sys.argv[2])
    elif action == "show":
        if len(sys.argv) < 3:
            print("Usage: cves_cli.py show CVE-2024-21762")
            sys.exit(1)
        cmd_show(sys.argv[2])
    else:
        print(f"Unknown action: {action}")
        sys.exit(1)


if __name__ == "__main__":
    main()
