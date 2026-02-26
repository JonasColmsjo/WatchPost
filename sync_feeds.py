#!/usr/bin/env python3
"""Download MISP feed events and sync to MongoDB.

Fetches manifest.json from each feed, filters by date, downloads
event JSON files, and upserts them into MongoDB.
"""

import argparse
import json
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path

import bson
import requests
from pymongo import MongoClient, UpdateOne
from pymongo.errors import BulkWriteError

# MongoDB max document size is 16MB
MAX_BSON_SIZE = 16 * 1024 * 1024

SCRIPT_DIR = Path(__file__).parent
FEEDS_FILE = SCRIPT_DIR / "feeds.json"

MISP_FEEDS = [
    "CIRCL OSINT Feed",
    "The Botvrij.eu Data",
    "Threatfox (MISP)",
    "MalwareBazaar (MISP)",
    "URLhaus (MISP)",
]

HEADERS = {"User-Agent": "MISP-Feed-Sync/1.0"}


def fetch_manifest(feed, timeout):
    """Fetch and parse manifest.json for a MISP feed."""
    url = feed["url"].rstrip("/") + "/manifest.json"
    resp = requests.get(url, timeout=timeout, headers=HEADERS)
    resp.raise_for_status()
    return resp.json()


def fetch_event(base_url, uuid, timeout):
    """Fetch a single event JSON file."""
    url = base_url.rstrip("/") + f"/{uuid}.json"
    resp = requests.get(url, timeout=timeout, headers=HEADERS)
    resp.raise_for_status()
    return resp.json()


def sync_feed(feed, db, since_date, timeout, dry_run=False):
    """Sync a single feed: fetch manifest, filter, download new events, upsert to MongoDB."""
    name = feed["name"]
    base_url = feed["url"]
    collection = db["events"]

    print(f"\n{'─'*60}")
    print(f"  {name}")
    print(f"  {base_url}")
    print(f"{'─'*60}")

    # Fetch manifest
    try:
        manifest = fetch_manifest(feed, timeout)
    except Exception as e:
        print(f"  ERROR fetching manifest: {e}")
        return {"feed": name, "status": "error", "error": str(e)}

    # Filter by date
    total = len(manifest)
    filtered = {}
    for uuid, meta in manifest.items():
        event_date = meta.get("date", "1970-01-01")
        if event_date >= since_date:
            filtered[uuid] = meta

    print(f"  Manifest: {total:,} events total, {len(filtered):,} since {since_date}")

    # Check which events we already have
    existing_uuids = set()
    if not dry_run:
        cursor = collection.find(
            {"Event.uuid": {"$in": list(filtered.keys())}},
            {"Event.uuid": 1}
        )
        for doc in cursor:
            existing_uuids.add(doc["Event"]["uuid"])

    to_download = {uuid: meta for uuid, meta in filtered.items() if uuid not in existing_uuids}
    print(f"  Already in DB: {len(existing_uuids):,}, to download: {len(to_download):,}")

    if dry_run:
        print(f"  [DRY RUN] Would download {len(to_download)} events")
        return {"feed": name, "status": "dry_run", "would_download": len(to_download)}

    if not to_download:
        print(f"  Up to date.")
        return {"feed": name, "status": "ok", "downloaded": 0, "total_in_range": len(filtered)}

    # Download events in parallel
    downloaded = 0
    errors = 0
    oversized = 0
    attr_coll = db["attributes"]

    def _download(uuid):
        return uuid, fetch_event(base_url, uuid, timeout)

    def _upsert_event(event_data):
        """Insert event, splitting attributes to separate collection if >16MB."""
        nonlocal oversized
        event_uuid = event_data["Event"]["uuid"]
        # Check BSON size
        try:
            doc_size = len(bson.BSON.encode(event_data))
        except Exception:
            doc_size = 0

        if doc_size > MAX_BSON_SIZE:
            # Extract attributes into separate collection
            attrs = event_data["Event"].pop("Attribute", [])
            obj_attrs = []
            for obj in event_data["Event"].get("Object", []):
                obj_attrs.extend(obj.pop("Attribute", []))
            event_data["Event"]["_attributes_split"] = True
            event_data["Event"]["_attribute_count"] = len(attrs) + len(obj_attrs)

            # Insert event (now smaller)
            collection.update_one(
                {"Event.uuid": event_uuid}, {"$set": event_data}, upsert=True
            )
            # Insert attributes with event reference
            if attrs or obj_attrs:
                attr_docs = []
                for attr in attrs + obj_attrs:
                    attr["_event_uuid"] = event_uuid
                    attr["_event_date"] = event_data["Event"].get("date")
                    attr["_event_info"] = event_data["Event"].get("info", "")[:200]
                    attr["_feed"] = event_data["_feed"]["name"]
                    attr_docs.append(attr)
                attr_coll.insert_many(attr_docs, ordered=False)
            oversized += 1
            print(f"    [>16MB] {event_uuid}: split {len(attrs)+len(obj_attrs)} attrs to attributes collection")
        else:
            collection.update_one(
                {"Event.uuid": event_uuid}, {"$set": event_data}, upsert=True
            )

    with ThreadPoolExecutor(max_workers=5) as executor:
        futures = {executor.submit(_download, uuid): uuid for uuid in to_download}
        for i, future in enumerate(as_completed(futures), 1):
            uuid = futures[future]
            try:
                uuid, event_data = future.result()
                if "Event" in event_data:
                    event_data["_feed"] = {
                        "name": name,
                        "provider": feed["provider"],
                        "category": feed["category"],
                        "region": feed["region"],
                        "synced_at": datetime.now(timezone.utc).isoformat(),
                    }
                    _upsert_event(event_data)
                    downloaded += 1
                else:
                    print(f"    [!] {uuid}: no 'Event' key in response")
                    errors += 1
            except Exception as e:
                print(f"    [!] {uuid}: {e}")
                errors += 1

            if i % 100 == 0 or i == len(to_download):
                print(f"    [{i}/{len(to_download)}] downloaded ({errors} errors)")

    print(f"  Done: {downloaded:,} downloaded, {errors} errors" + (f", {oversized} oversized (split)" if oversized else ""))
    return {"feed": name, "status": "ok", "downloaded": downloaded, "errors": errors, "oversized": oversized, "total_in_range": len(filtered)}


def create_indexes(db):
    """Create indexes for efficient querying."""
    coll = db["events"]
    indexes = [
        ("Event.uuid", {"unique": True}),
        ("Event.date", {}),
        ("Event.info", {}),
        ("Event.Orgc.name", {}),
        ("Event.Tag.name", {}),
        ("Event.Attribute.type", {}),
        ("Event.Attribute.value", {}),
        ("Event.Attribute.category", {}),
        ("_feed.name", {}),
        ("_feed.category", {}),
    ]
    attr_indexes = [
        ("_event_uuid", {}),
        ("type", {}),
        ("value", {}),
        ("category", {}),
        ("_feed", {}),
    ]
    print("\nCreating indexes on 'events'...")
    for field, opts in indexes:
        try:
            if opts.get("unique"):
                coll.create_index(field, unique=True)
            else:
                coll.create_index(field)
            print(f"  [+] events.{field}")
        except Exception as e:
            print(f"  [!] events.{field}: {e}")
    attr_coll = db["attributes"]
    if attr_coll.count_documents({}, limit=1) > 0:
        print("Creating indexes on 'attributes' (oversized event spillover)...")
        for field, opts in attr_indexes:
            try:
                attr_coll.create_index(field)
                print(f"  [+] attributes.{field}")
            except Exception as e:
                print(f"  [!] attributes.{field}: {e}")


def main():
    parser = argparse.ArgumentParser(description="Sync MISP feeds to MongoDB")
    parser.add_argument("--since", type=str, default="2023-01-01",
                        help="Only fetch events from this date onwards (YYYY-MM-DD, default: 2023-01-01)")
    parser.add_argument("--timeout", type=int, default=30,
                        help="HTTP timeout per request in seconds (default: 30)")
    from config import MONGO_URI, MONGO_DB
    parser.add_argument("--mongo-uri", type=str, default=MONGO_URI,
                        help="MongoDB connection URI")
    parser.add_argument("--db", type=str, default=MONGO_DB, help="MongoDB database name")
    parser.add_argument("--feeds", type=str, nargs="*", default=None,
                        help="Feed names to sync (default: all 5 recommended feeds)")
    parser.add_argument("--dry-run", action="store_true", help="Show what would be downloaded without doing it")
    parser.add_argument("--reindex", action="store_true", help="Only recreate indexes, don't download")
    args = parser.parse_args()

    # Load feed definitions
    with open(FEEDS_FILE) as f:
        all_feeds = json.load(f)

    # Filter to MISP-format feeds
    feed_names = args.feeds or MISP_FEEDS
    feeds = [f for f in all_feeds if f["name"] in feed_names and f["format"] == "misp"]

    if not feeds:
        print(f"No matching MISP feeds found. Available:", file=sys.stderr)
        for f in all_feeds:
            if f["format"] == "misp":
                print(f"  - {f['name']}", file=sys.stderr)
        sys.exit(1)

    # Connect to MongoDB
    client = MongoClient(args.mongo_uri)
    db = client[args.db]

    if args.reindex:
        create_indexes(db)
        return

    print(f"Syncing {len(feeds)} feeds (events since {args.since})")
    print(f"MongoDB: {args.mongo_uri}/{args.db}")
    start = time.time()

    results = []
    for feed in feeds:
        result = sync_feed(feed, db, args.since, args.timeout, dry_run=args.dry_run)
        results.append(result)

    # Create indexes after first sync
    if not args.dry_run:
        create_indexes(db)

    elapsed = time.time() - start
    total_downloaded = sum(r.get("downloaded", 0) for r in results)
    total_errors = sum(r.get("errors", 0) for r in results)

    # Show collection stats
    if not args.dry_run:
        count = db["events"].count_documents({})
        stats = db.command("collStats", "events")
        size_mb = stats.get("size", 0) / (1024 * 1024)
        print(f"\n{'='*60}")
        print(f"  SYNC COMPLETE")
        print(f"{'='*60}")
        print(f"  Downloaded:    {total_downloaded:,} events ({total_errors} errors)")
        print(f"  Total in DB:   {count:,} events")
        print(f"  DB size:       {size_mb:.1f} MB")
        print(f"  Elapsed:       {elapsed:.0f}s")
    else:
        print(f"\n[DRY RUN] Would download {total_downloaded:,} events")


if __name__ == "__main__":
    main()
