#!/usr/bin/env python3
"""Dashboard: database stats, collection counts, report progress."""

import os
from pathlib import Path
from pymongo import MongoClient

DBPATH = Path(__file__).parent / "mongo-data"


def fmt(b):
    if b < 1024**2:
        return f"{b / 1024:.0f} KB"
    if b < 1024**3:
        return f"{b / 1024**2:.1f} MB"
    return f"{b / 1024**3:.1f} GB"


def dir_size(path):
    """Total size of all files in a directory tree."""
    total = 0
    for dirpath, _, filenames in os.walk(path):
        for f in filenames:
            total += os.path.getsize(os.path.join(dirpath, f))
    return total


def main():
    client = MongoClient("mongodb://127.0.0.1:27017")
    db = client["misp"]

    # Overall DB size
    try:
        stats = db.command("dbStats")
        disk_usage = dir_size(DBPATH) if DBPATH.exists() else None
        parts = [f"{fmt(stats.get('storageSize', 0))} data"]
        parts.append(f"{fmt(stats.get('indexSize', 0))} indexes")
        if disk_usage is not None:
            parts.append(f"{fmt(disk_usage)} on disk")
        print(f"=== Database (misp) — {', '.join(parts)} ===")
    except Exception:
        print("=== Database (misp) ===")
    print()

    # Collection stats
    colls = [
        ("events", "MISP events"),
        ("attributes", "Spillover attrs"),
        ("threat_reports", "Threat reports"),
        ("threat_actors", "Threat actors"),
        ("darkweb_sites", "Dark web sites"),
        ("cves", "Exploited CVEs"),
    ]
    for name, label in colls:
        try:
            count = db[name].estimated_document_count()
            if count == 0:
                print(f"  {label:<18} (empty)")
                continue
            cs = db.command("collStats", name)
            print(f"  {label:<18} {count:>8,} docs  {fmt(cs.get('size', 0)):>10}")
        except Exception:
            print(f"  {label:<18} (not created)")

    # Threat reports: per-source breakdown
    print()
    print("=== Reports by source ===")
    print()
    pipeline = [
        {"$group": {
            "_id": "$source",
            "count": {"$sum": 1},
            "with_actors": {
                "$sum": {"$cond": [
                    {"$and": [
                        {"$isArray": {"$ifNull": ["$actors", []]}},
                        {"$gt": [{"$size": {"$ifNull": ["$actors", []]}}, 0]},
                    ]},
                    1, 0,
                ]},
            },
            "newest": {"$max": "$published"},
        }},
        {"$sort": {"count": -1}},
    ]
    results = list(db.threat_reports.aggregate(pipeline))
    if results:
        print(f"  {'Source':<22} {'Total':>6} {'W/actors':>9} {'Latest':>12}")
        print(f"  {'─' * 22} {'─' * 6} {'─' * 9} {'─' * 12}")
        total = 0
        total_wa = 0
        for r in results:
            total += r["count"]
            total_wa += r["with_actors"]
            print(f"  {r['_id']:<22} {r['count']:>6} {r['with_actors']:>9} "
                  f"{r['newest'] or '?':>12}")
        print(f"  {'─' * 22} {'─' * 6} {'─' * 9} {'─' * 12}")
        print(f"  {'TOTAL':<22} {total:>6} {total_wa:>9}")
    else:
        print("  (no reports yet)")

    # Threat actors: brief stats
    ta_total = db.threat_actors.estimated_document_count()
    if ta_total:
        ta_country = db.threat_actors.count_documents({"country": {"$ne": None}})
        ta_mitre = db.threat_actors.count_documents({"mitre_id": {"$ne": None}})
        print()
        print(f"=== Actor catalog: {ta_total:,} actors "
              f"({ta_country} with country, {ta_mitre} with MITRE ID) ===")


if __name__ == "__main__":
    main()
