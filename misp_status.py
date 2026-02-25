#!/usr/bin/env python3
"""Show MISP feed database status."""

from pymongo import MongoClient


def fmt_size(b):
    if b < 1024:
        return f"{b} B"
    if b < 1024 * 1024:
        return f"{b / 1024:.1f} KB"
    if b < 1024 * 1024 * 1024:
        return f"{b / (1024 * 1024):.1f} MB"
    return f"{b / (1024 * 1024 * 1024):.1f} GB"


def main():
    db = MongoClient("mongodb://127.0.0.1:27017")["misp"]
    evts = db.events.count_documents({})
    attrs = db.attributes.count_documents({})
    stats = db.command("collStats", "events")

    print("=== MISP Feed Database ===")
    print(f"Events:          {evts:,}")
    print(f"Split attrs:     {attrs:,}")
    print(f"Data size:       {fmt_size(stats['size'])} (+ {fmt_size(stats['totalIndexSize'])} indexes)")
    print()

    feeds = list(db.events.aggregate([
        {"$group": {
            "_id": "$_feed.name",
            "count": {"$sum": 1},
            "oldest": {"$min": "$Event.date"},
            "newest": {"$max": "$Event.date"},
            "last_sync": {"$max": "$_feed.synced_at"},
        }},
        {"$sort": {"count": -1}},
    ]))

    print("Per feed:")
    print(f"  {'Feed':<25} {'Events':<9} {'Date range':<26} Last synced")
    print(f"  {'─' * 25} {'─' * 8} {'─' * 25} {'─' * 20}")
    for r in feeds:
        synced = (r["last_sync"] or "unknown")[:16].replace("T", " ")
        print(f"  {r['_id']:<25} {r['count']:<9,} {r['oldest']} → {r['newest']:<14} {synced}")


if __name__ == "__main__":
    main()
