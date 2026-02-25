#!/usr/bin/env python3
"""CLI for threat reports: status, search, list."""

import sys

from pymongo import MongoClient


def get_db():
    return MongoClient("mongodb://127.0.0.1:27017")["misp"]


def _actor_country_lookup(db):
    """Build a name/alias → country code dict from the threat_actors collection."""
    lookup = {}
    try:
        for doc in db.threat_actors.find(
            {"country": {"$ne": None}},
            {"name": 1, "aliases": 1, "country": 1, "_id": 0},
        ):
            country = doc["country"]
            lookup[doc["name"]] = country
            for alias in doc.get("aliases", []):
                if alias:
                    lookup[alias] = country
    except Exception:
        pass  # collection may not exist yet
    return lookup


def cmd_status():
    db = get_db()
    coll = db["threat_reports"]
    total = coll.count_documents({})
    if total == 0:
        print("No threat reports yet. Run: just reports sync")
        return

    with_actors = coll.count_documents({"actors.0": {"$exists": True}})
    print("=== Threat Reports ===")
    print(f"Total reports:   {total:,}")
    print(f"With actors:     {with_actors:,}")
    print()

    print("Per source:")
    print(f"  {'Source':<22} {'Reports':<10} {'With actors':<13} Latest")
    print(f"  {'─' * 22} {'─' * 9} {'─' * 12} {'─' * 12}")
    for r in db.threat_reports.aggregate([
        {"$group": {
            "_id": "$source",
            "count": {"$sum": 1},
            "with_actors": {"$sum": {"$cond": [{"$gt": [{"$size": {"$ifNull": ["$actors", []]}}, 0]}, 1, 0]}},
            "newest": {"$max": "$published"},
        }},
        {"$sort": {"count": -1}},
    ]):
        print(f"  {r['_id']:<22} {r['count']:<10} {r['with_actors']:<13} {r['newest'] or '?'}")

    def top_list(title, field, limit=10, unwind=None):
        unwind = unwind or field
        results = list(db.threat_reports.aggregate([
            {"$unwind": f"${unwind}"},
            {"$match": {field: {"$nin": [None, "", "None", "N/A", "Unknown"]}}},
            {"$group": {"_id": f"${field}", "count": {"$sum": 1}}},
            {"$sort": {"count": -1}},
            {"$limit": limit},
        ]))
        if not results:
            return
        print()
        print(f"{title}:")
        for r in results:
            print(f"  {r['count']}x {r['_id']}")

    top_list("Top actors", "actors.name", unwind="actors")
    top_list("Top targeted industries", "targeted_industries")
    top_list("Top targeted regions", "targeted_regions")
    top_list("Top malware/tools", "malware")
    top_list("Top TTPs", "ttps.name", unwind="ttps")
    top_list("CVEs", "cves")

    # Narrative: one line per report with actors
    junk = {"", "None", "N/A", "Unknown", None}
    country_map = _actor_country_lookup(db)
    reports = list(db.threat_reports.find(
        {"actors.0": {"$exists": True}},
        {"actors.name": 1, "targeted_industries": 1, "targeted_regions": 1,
         "malware": 1, "tools": 1, "cves": 1, "ttps.id": 1,
         "published": 1, "source": 1, "campaign_name": 1, "_id": 0},
    ).sort("published", -1))

    if reports:
        print()
        print("Threat activity:")
        for r in reports:
            actors = [a["name"] for a in r.get("actors", []) if a.get("name") not in junk]
            if not actors:
                continue
            # Annotate actors with country codes from threat_actors catalog
            labeled = []
            for name in actors[:3]:
                cc = country_map.get(name)
                labeled.append(f"{name} ({cc})" if cc else name)
            parts = [", ".join(labeled)]
            industries = [i for i in r.get("targeted_industries", []) if i not in junk]
            regions = [g for g in r.get("targeted_regions", []) if g not in junk]
            malware = [m for m in r.get("malware", []) if m not in junk]
            tools = [t for t in r.get("tools", []) if t not in junk]
            cves = [c for c in r.get("cves", []) if c not in junk]
            ttps = [t["id"] for t in r.get("ttps", []) if t.get("id") not in junk]
            if industries:
                parts.append("targeted " + ", ".join(industries[:3]))
            if regions:
                parts.append("in " + ", ".join(regions[:3]))
            weapons = malware[:2] + tools[:2]
            if weapons:
                parts.append("using " + ", ".join(weapons))
            if cves:
                parts.append("(" + ", ".join(cves[:3]) + ")")
            if ttps:
                parts.append("[" + ", ".join(ttps[:3]) + "]")
            line = " | ".join(parts)
            print(f"  {r.get('published', '?')}  {line}  [{r['source']}]")


def cmd_search(query, text=False):
    import re
    db = get_db()
    pattern = re.compile(query, re.IGNORECASE)
    or_clauses = [
        {"actors.name": pattern},
        {"actors.aliases": pattern},
        {"malware": pattern},
        {"tools": pattern},
        {"campaign_name": pattern},
        {"ttps.name": pattern},
        {"targeted_industries": pattern},
        {"targeted_regions": pattern},
        {"cves": pattern},
        {"title": pattern},
    ]
    if text:
        or_clauses.append({"summary": pattern})
        or_clauses.append({"raw_text": pattern})

    results = list(db.threat_reports.find(
        {"$or": or_clauses},
        {"title": 1, "source": 1, "published": 1, "actors.name": 1, "summary": 1, "url": 1},
    ).sort("published", -1).limit(20))

    if not results:
        print(f"No reports found matching: {query}")
        return

    mode = " (full text)" if text else ""
    print(f"Found {len(results)} report(s) matching: {query}{mode}")
    print()
    for r in results:
        actors = ", ".join(
            (a["name"] if isinstance(a, dict) else str(a)) for a in r.get("actors", [])
        ) or "(none)"
        print(f"  {r.get('published', '?')}  [{r['source']}]  {r['title']}")
        print(f"    Actors: {actors}")
        print(f"    {(r.get('summary') or '')[:120]}")
        print(f"    {r.get('url', '')}")
        print()


def cmd_list():
    db = get_db()
    results = list(db.threat_reports.find(
        {},
        {"title": 1, "source": 1, "published": 1, "actors.name": 1, "url": 1},
    ).sort("published", -1).limit(20))

    if not results:
        print("No threat reports yet. Run: just reports sync")
        return

    print(f"Last {len(results)} reports:")
    print()
    for r in results:
        actors = ", ".join(
            (a["name"] if isinstance(a, dict) else str(a)) for a in r.get("actors", [])
        ) or "(none)"
        title = (r.get("title") or "")[:60]
        print(f"  {r.get('published', '?')}  [{r['source']}]  {title}")
        print(f"    Actors: {actors}")
        print()


def main():
    if len(sys.argv) < 2:
        print("Usage: reports_cli.py <status|search|list>")
        sys.exit(1)

    action = sys.argv[1]
    if action == "status":
        cmd_status()
    elif action == "search":
        if len(sys.argv) < 3:
            print('Usage: reports_cli.py search "query" [--text]')
            sys.exit(1)
        text = "--text" in sys.argv
        query = sys.argv[2]
        cmd_search(query, text=text)
    elif action == "list":
        cmd_list()
    else:
        print(f"Unknown action: {action}")
        sys.exit(1)


if __name__ == "__main__":
    main()
