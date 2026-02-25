#!/usr/bin/env python3
"""Show recent MISP events by publication date."""

import json
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from pymongo import MongoClient

LAST_RESULTS_FILE = Path(__file__).parent / ".misp_recent_ids.json"


def parse_period(period):
    """Parse period string like 7d, 2w, 1m, 1y into a date string."""
    m = re.match(r"^(\d+)([dwmy])$", period)
    if not m:
        return None
    n, unit = int(m.group(1)), m.group(2)
    now = datetime.now(timezone.utc)
    if unit == "d":
        since = now - timedelta(days=n)
    elif unit == "w":
        since = now - timedelta(weeks=n)
    elif unit == "m":
        since = datetime(
            now.year - (1 if now.month <= n else 0),
            (now.month - n - 1) % 12 + 1,
            min(now.day, 28),
        )
    elif unit == "y":
        since = datetime(now.year - n, now.month, min(now.day, 28))
    return since.strftime("%Y-%m-%d")


def main():
    period = sys.argv[1] if len(sys.argv) > 1 else "7d"
    since_str = parse_period(period)
    if not since_str:
        print(f"Usage: {sys.argv[0]} <7d|2w|1m|3m|1y>")
        sys.exit(1)

    db = MongoClient("mongodb://127.0.0.1:27017")["misp"]
    results = list(
        db.events.find(
            {"Event.date": {"$gte": since_str}},
            {"Event.date": 1, "Event.info": 1, "Event.uuid": 1, "_feed.name": 1, "_id": 0},
        ).sort("Event.date", -1)
    )

    print(f"Events published since {since_str}: {len(results)}")
    print()

    # Save uuid mapping for `just misp query #N`
    id_map = {}
    last_date = ""
    for i, r in enumerate(results, 1):
        d = r["Event"]["date"]
        if d != last_date:
            if last_date:
                print()
            print(f"── {d} ──")
            last_date = d
        feed = r.get("_feed", {}).get("name", "?").replace(" (MISP)", "")
        info = (r["Event"].get("info") or "")[:90]
        print(f"  {i:>3}  [{feed}] {info}")
        id_map[str(i)] = r["Event"]["uuid"]

    # Write mapping to temp file
    with open(LAST_RESULTS_FILE, "w") as f:
        json.dump(id_map, f)

    print(f"\nUse: just misp query 1  (to view event #1)")


if __name__ == "__main__":
    main()
