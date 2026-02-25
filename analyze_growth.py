#!/usr/bin/env python3
"""Analyze MISP feed growth rates and retention from manifest.json data."""

import json
import sys
from collections import defaultdict
from datetime import datetime, timedelta

import requests

FEEDS = [
    ("CIRCL OSINT Feed", "https://www.circl.lu/doc/misp/feed-osint"),
    ("Botvrij.eu", "https://www.botvrij.eu/data/feed-osint"),
    ("Threatfox (MISP)", "https://threatfox.abuse.ch/downloads/misp/"),
    ("MalwareBazaar (MISP)", "https://bazaar.abuse.ch/downloads/misp/"),
    ("URLhaus (MISP)", "https://urlhaus.abuse.ch/downloads/misp/"),
    ("Roesti", "https://rosti.64617461.xyz/downloads/misp/"),
    ("Infoblox", "https://raw.githubusercontent.com/infobloxopen/threat-intelligence/main/indicators/misp"),
]

def analyze_feed(name, base_url):
    url = base_url.rstrip("/") + "/manifest.json"
    print(f"\n{'='*70}")
    print(f"  {name}")
    print(f"{'='*70}")
    try:
        resp = requests.get(url, timeout=30, headers={"User-Agent": "MISP-Feed-Probe/1.0"})
        resp.raise_for_status()
        manifest = resp.json()
    except Exception as e:
        print(f"  ERROR: {e}")
        return None

    # Parse dates and timestamps
    events_by_month = defaultdict(int)
    events_by_year = defaultdict(int)
    dates = []
    timestamps = []
    orgs = defaultdict(int)

    for uuid, meta in manifest.items():
        if "date" in meta:
            d = meta["date"]
            dates.append(d)
            parts = d.split("-")
            if len(parts) >= 2:
                events_by_month[f"{parts[0]}-{parts[1]}"] += 1
                events_by_year[parts[0]] += 1
        if "timestamp" in meta:
            timestamps.append(int(meta["timestamp"]))
        if "Orgc" in meta and "name" in meta["Orgc"]:
            orgs[meta["Orgc"]["name"]] += 1

    dates.sort()
    timestamps.sort()

    total = len(manifest)
    oldest = dates[0] if dates else "?"
    newest = dates[-1] if dates else "?"

    # Calculate time span
    try:
        d_oldest = datetime.strptime(oldest, "%Y-%m-%d")
        d_newest = datetime.strptime(newest, "%Y-%m-%d")
        span_days = (d_newest - d_oldest).days
        span_years = span_days / 365.25
        span_months = span_days / 30.44
    except ValueError:
        span_days = span_months = span_years = 0

    print(f"  Total events:    {total:,}")
    print(f"  Date range:      {oldest} → {newest} ({span_days:,} days / {span_years:.1f} years)")
    print(f"  Manifest size:   {len(resp.content):,} bytes ({len(resp.content)/1024:.0f} KB)")

    # Retention
    print(f"\n  RETENTION:")
    print(f"    Oldest event:  {oldest}")
    print(f"    Data retained: {span_years:.1f} years ({span_days:,} days)")

    # Growth rates
    if span_months > 0:
        avg_per_month = total / span_months
        avg_per_week = total / (span_days / 7) if span_days > 0 else 0
        avg_per_day = total / span_days if span_days > 0 else 0
        print(f"\n  OVERALL AVERAGES:")
        print(f"    Per day:       {avg_per_day:.1f} events")
        print(f"    Per week:      {avg_per_week:.1f} events")
        print(f"    Per month:     {avg_per_month:.1f} events")
        print(f"    Per year:      {total / span_years:.0f} events" if span_years > 0 else "")

    # Recent activity (last 12 months)
    sorted_months = sorted(events_by_month.keys(), reverse=True)
    recent_12 = sorted_months[:12]
    if recent_12:
        print(f"\n  RECENT MONTHLY ACTIVITY (last 12 months):")
        recent_total = 0
        for m in reversed(recent_12):
            count = events_by_month[m]
            recent_total += count
            bar = "█" * min(count, 80)
            print(f"    {m}:  {count:>5} {bar}")
        if len(recent_12) > 0:
            recent_avg = recent_total / len(recent_12)
            print(f"    ─────────────────────────────")
            print(f"    Recent avg:  {recent_avg:.1f} events/month")

            # Estimate monthly data volume
            est_size_per_event_kb = 100  # conservative 100KB avg
            monthly_mb = recent_avg * est_size_per_event_kb / 1024
            weekly_mb = monthly_mb / 4.33
            print(f"\n  ESTIMATED DATA VOLUME (recent pace):")
            print(f"    Per week:      ~{weekly_mb:.1f} MB")
            print(f"    Per month:     ~{monthly_mb:.1f} MB")
            print(f"    Per year:      ~{monthly_mb * 12:.0f} MB ({monthly_mb * 12 / 1024:.1f} GB)")

    # Yearly breakdown
    sorted_years = sorted(events_by_year.keys())
    if sorted_years:
        print(f"\n  YEARLY BREAKDOWN:")
        for y in sorted_years:
            count = events_by_year[y]
            bar = "█" * min(count // 5, 60)
            print(f"    {y}:  {count:>5} {bar}")

    # Top orgs
    if orgs:
        print(f"\n  TOP ORGANIZATIONS:")
        for org, count in sorted(orgs.items(), key=lambda x: -x[1])[:8]:
            print(f"    {org}: {count:,} events")

    return {
        "name": name,
        "total_events": total,
        "date_range": f"{oldest} to {newest}",
        "span_days": span_days,
        "recent_avg_per_month": recent_avg if recent_12 else 0,
        "events_by_month": dict(events_by_month),
        "events_by_year": dict(events_by_year),
    }


def main():
    print("MISP Feed Growth & Retention Analysis")
    print("=" * 70)

    all_results = []
    for name, url in FEEDS:
        result = analyze_feed(name, url)
        if result:
            all_results.append(result)

    # Summary comparison
    print(f"\n\n{'='*70}")
    print(f"  SUMMARY COMPARISON")
    print(f"{'='*70}")
    print(f"  {'Feed':<25} {'Events':>8} {'Retention':>12} {'Avg/month':>10} {'~MB/month':>10}")
    print(f"  {'─'*25} {'─'*8} {'─'*12} {'─'*10} {'─'*10}")
    for r in sorted(all_results, key=lambda x: -x["total_events"]):
        years = r["span_days"] / 365.25 if r["span_days"] else 0
        retention = f"{years:.1f} years"
        avg_m = r.get("recent_avg_per_month", 0)
        mb_m = avg_m * 100 / 1024  # 100KB per event estimate
        print(f"  {r['name']:<25} {r['total_events']:>8,} {retention:>12} {avg_m:>10.1f} {mb_m:>9.1f}")

    with open("growth_analysis.json", "w") as f:
        json.dump(all_results, f, indent=2)
    print(f"\nWrote growth_analysis.json")


if __name__ == "__main__":
    main()
