#!/usr/bin/env python3
"""Show details of a specific MISP event."""

import json
import re
import sys
from pathlib import Path

from pymongo import MongoClient

LAST_RESULTS_FILE = Path(__file__).parent / ".misp_recent_ids.json"


def fmt_event(event):
    """Format a MISP event for display."""
    ev = event["Event"]
    feed = event.get("_feed", {}).get("name", "?")

    print(f"{'═' * 70}")
    print(f"  {ev.get('info', 'Untitled')}")
    print(f"{'═' * 70}")
    print(f"  Date:     {ev.get('date', '?')}")
    print(f"  Feed:     {feed}")
    print(f"  Org:      {ev.get('Orgc', {}).get('name', '?')}")
    print(f"  UUID:     {ev.get('uuid', '?')}")

    # Tags
    tags = ev.get("Tag", [])
    if tags:
        tag_names = [t["name"] for t in tags]
        print(f"  Tags:     {', '.join(tag_names)}")

    # Attributes
    attrs = ev.get("Attribute", [])
    # Also gather attrs from objects
    for obj in ev.get("Object", []):
        for a in obj.get("Attribute", []):
            a["_from_object"] = obj.get("name", "?")
            attrs.append(a)

    split = ev.get("_attributes_split", False)
    if split:
        db = MongoClient("mongodb://127.0.0.1:27017")["misp"]
        extra = list(db.attributes.find({"_event_uuid": ev["uuid"]}))
        print(f"  IOCs:     {ev.get('_attribute_count', '?')} (split across collections)")
        attrs.extend(extra)
    else:
        print(f"  IOCs:     {len(attrs)}")

    print()

    # Group by type
    by_type = {}
    for a in attrs:
        t = a.get("type", "unknown")
        by_type.setdefault(t, []).append(a)

    for attr_type in sorted(by_type.keys(), key=lambda t: -len(by_type[t])):
        items = by_type[attr_type]
        print(f"  ── {attr_type} ({len(items)}) ──")
        for a in items[:20]:
            comment = a.get("comment", "")
            if comment:
                comment = f"  # {comment[:60]}"
            print(f"    {a['value']}{comment}")
        if len(items) > 20:
            print(f"    ... and {len(items) - 20} more")
        print()


def main():
    if len(sys.argv) < 2:
        print("Usage: just misp query <number | search terms>")
        print()
        print("Examples:")
        print("  just misp query 3                     # event #3 from recent listing")
        print('  just misp query "KRVTZ-NET 2026-02-05" # search by keyword + date')
        print('  just misp query "APT28"                # search by keyword')
        sys.exit(1)

    query = " ".join(sys.argv[1:])
    db = MongoClient("mongodb://127.0.0.1:27017")["misp"]

    # Check if query is a row number from `just misp recent`
    if re.match(r"^\d+$", query) and LAST_RESULTS_FILE.exists():
        with open(LAST_RESULTS_FILE) as f:
            id_map = json.load(f)
        uuid = id_map.get(query)
        if uuid:
            event = db.events.find_one({"Event.uuid": uuid})
            if event:
                fmt_event(event)
                return
            print(f"Event UUID {uuid} not found in database")
            sys.exit(1)
        print(f"No event #{query} in last recent listing (max: {max(id_map.keys(), key=int)})")
        sys.exit(1)

    # Text search: try exact date + feed match first (e.g. "CIRCL 2026-02-05")
    date_match = re.search(r"(\d{4}-\d{2}-\d{2})", query)
    text_part = re.sub(r"\d{4}-\d{2}-\d{2}", "", query).strip()

    filters = {}
    if date_match:
        filters["Event.date"] = date_match.group(1)
    if text_part:
        filters["Event.info"] = {"$regex": text_part, "$options": "i"}

    results = list(db.events.find(filters).sort("Event.date", -1).limit(5))

    if not results:
        # Fallback: search in attribute values
        results = list(db.events.find(
            {"Event.Attribute.value": {"$regex": query, "$options": "i"}},
        ).sort("Event.date", -1).limit(5))

    if not results:
        print(f"No events found matching: {query}")
        sys.exit(0)

    if len(results) > 1:
        print(f"Found {len(results)} matching events:\n")

    for event in results:
        fmt_event(event)


if __name__ == "__main__":
    main()
