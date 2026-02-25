#!/usr/bin/env python3
"""Probe MISP feeds and generate a size/metadata report."""

import argparse
import json
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path

import requests

SCRIPT_DIR = Path(__file__).parent
FEEDS_FILE = SCRIPT_DIR / "feeds.json"
RESULTS_FILE = SCRIPT_DIR / "results.json"
REPORT_FILE = SCRIPT_DIR / "report.md"

# Average size per MISP event JSON file (empirical: 50KB-500KB, use 100KB as conservative estimate)
AVG_EVENT_SIZE_BYTES = 100_000


def probe_misp_feed(feed, timeout):
    """Probe a MISP-native feed by fetching manifest.json."""
    url = feed["url"].rstrip("/") + "/manifest.json"
    result = {
        "name": feed["name"],
        "url": feed["url"],
        "provider": feed["provider"],
        "format": feed["format"],
        "category": feed["category"],
        "region": feed["region"],
        "status": "error",
    }
    try:
        resp = requests.get(url, timeout=timeout, headers={"User-Agent": "MISP-Feed-Probe/1.0"})
        resp.raise_for_status()
        manifest = resp.json()
        event_count = len(manifest)
        dates = []
        orgs = set()
        for uuid, meta in manifest.items():
            if "date" in meta:
                dates.append(meta["date"])
            if "Orgc" in meta and "name" in meta["Orgc"]:
                orgs.add(meta["Orgc"]["name"])
            elif "orgc" in meta:
                orgs.add(str(meta["orgc"]))
        dates.sort()
        estimated_size = event_count * AVG_EVENT_SIZE_BYTES
        result.update({
            "status": "ok",
            "event_count": event_count,
            "date_range": f"{dates[0]} to {dates[-1]}" if dates else "unknown",
            "organizations": sorted(orgs) if orgs else [],
            "estimated_size_bytes": estimated_size,
            "estimated_size_human": format_size(estimated_size),
            "manifest_size_bytes": len(resp.content),
        })
    except requests.exceptions.Timeout:
        result["status"] = "timeout"
        result["error"] = f"Timed out after {timeout}s"
    except requests.exceptions.RequestException as e:
        result["error"] = str(e)[:200]
    except (json.JSONDecodeError, KeyError, ValueError) as e:
        result["status"] = "parse_error"
        result["error"] = str(e)[:200]
    return result


def probe_text_feed(feed, timeout):
    """Probe a CSV/freetext feed using HEAD then partial GET."""
    result = {
        "name": feed["name"],
        "url": feed["url"],
        "provider": feed["provider"],
        "format": feed["format"],
        "category": feed["category"],
        "region": feed["region"],
        "status": "error",
    }
    url = feed["url"]
    try:
        # Try HEAD first for Content-Length
        content_length = None
        try:
            head = requests.head(url, timeout=timeout, headers={"User-Agent": "MISP-Feed-Probe/1.0"}, allow_redirects=True)
            if head.status_code < 400:
                content_length = head.headers.get("Content-Length")
                if content_length:
                    content_length = int(content_length)
        except Exception:
            pass

        # GET a sample to count lines
        resp = requests.get(url, timeout=timeout, headers={"User-Agent": "MISP-Feed-Probe/1.0"}, stream=True)
        resp.raise_for_status()

        # Read up to 128KB
        sample = b""
        for chunk in resp.iter_content(chunk_size=8192):
            sample += chunk
            if len(sample) >= 131072:
                break
        resp.close()

        sample_text = sample.decode("utf-8", errors="replace")
        # Count non-empty, non-comment lines
        lines = [l for l in sample_text.splitlines() if l.strip() and not l.strip().startswith("#") and not l.strip().startswith("//")]
        sample_line_count = len(lines)

        if content_length and content_length > 0:
            total_size = content_length
            if len(sample) > 0 and sample_line_count > 0:
                bytes_per_line = len(sample) / sample_line_count
                estimated_lines = int(content_length / bytes_per_line) if bytes_per_line > 0 else sample_line_count
            else:
                estimated_lines = sample_line_count
        else:
            total_size = len(sample)
            estimated_lines = sample_line_count
            # If we got exactly 128KB, the file is probably larger
            if len(sample) >= 131072:
                total_size = None  # unknown, mark as truncated

        result.update({
            "status": "ok",
            "line_count": estimated_lines,
            "sample_lines": sample_line_count,
            "estimated_size_bytes": total_size,
            "estimated_size_human": format_size(total_size) if total_size else "unknown (>128KB)",
        })
    except requests.exceptions.Timeout:
        result["status"] = "timeout"
        result["error"] = f"Timed out after {timeout}s"
    except requests.exceptions.RequestException as e:
        result["error"] = str(e)[:200]
    return result


def probe_feed(feed, timeout):
    """Route to the right prober based on format."""
    if feed["format"] == "misp":
        return probe_misp_feed(feed, timeout)
    else:
        return probe_text_feed(feed, timeout)


def format_size(size_bytes):
    """Format bytes as human-readable string."""
    if size_bytes is None:
        return "unknown"
    if size_bytes < 1024:
        return f"{size_bytes} B"
    elif size_bytes < 1024 * 1024:
        return f"{size_bytes / 1024:.1f} KB"
    elif size_bytes < 1024 * 1024 * 1024:
        return f"{size_bytes / (1024 * 1024):.1f} MB"
    else:
        return f"{size_bytes / (1024 * 1024 * 1024):.1f} GB"


def generate_report(results):
    """Generate a markdown report from probe results."""
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    ok = [r for r in results if r["status"] == "ok"]
    errors = [r for r in results if r["status"] != "ok"]

    # Sort by estimated size descending (None/unknown at bottom)
    ok.sort(key=lambda r: r.get("estimated_size_bytes") or 0, reverse=True)

    lines = []
    lines.append(f"# MISP Feed Catalog - Probe Results")
    lines.append(f"")
    lines.append(f"**Generated:** {now}  ")
    lines.append(f"**Feeds probed:** {len(results)} | **OK:** {len(ok)} | **Errors:** {len(errors)}")
    lines.append(f"")

    # Summary stats
    total_size = sum(r.get("estimated_size_bytes") or 0 for r in ok)
    total_events = sum(r.get("event_count", 0) for r in ok)
    total_lines = sum(r.get("line_count", 0) for r in ok)
    lines.append(f"**Estimated total size (all feeds):** {format_size(total_size)}  ")
    lines.append(f"**Total MISP events:** {total_events:,}  ")
    lines.append(f"**Total IOC lines (text/CSV feeds):** {total_lines:,}")
    lines.append(f"")

    # MISP-native feeds table
    misp_feeds = [r for r in ok if r.get("event_count")]
    if misp_feeds:
        lines.append(f"## MISP-Native Feeds (JSON)")
        lines.append(f"")
        lines.append(f"| Feed | Provider | Events | Date Range | Est. Size | Region |")
        lines.append(f"|------|----------|-------:|------------|-----------|--------|")
        for r in misp_feeds:
            lines.append(f"| {r['name']} | {r['provider']} | {r['event_count']:,} | {r.get('date_range', 'N/A')} | {r['estimated_size_human']} | {r['region']} |")
        lines.append(f"")

    # Text/CSV feeds table
    text_feeds = [r for r in ok if not r.get("event_count")]
    if text_feeds:
        # Group by category
        categories = {}
        for r in text_feeds:
            cat = r.get("category", "Misc")
            categories.setdefault(cat, []).append(r)

        lines.append(f"## Text/CSV Feeds by Category")
        lines.append(f"")

        for cat in sorted(categories.keys()):
            feeds_in_cat = categories[cat]
            feeds_in_cat.sort(key=lambda r: r.get("estimated_size_bytes") or 0, reverse=True)
            lines.append(f"### {cat}")
            lines.append(f"")
            lines.append(f"| Feed | Provider | Lines/Entries | Est. Size | Region |")
            lines.append(f"|------|----------|-------------:|-----------|--------|")
            for r in feeds_in_cat:
                size_str = r.get("estimated_size_human", "unknown")
                line_count = r.get("line_count", "?")
                if isinstance(line_count, int):
                    line_count = f"{line_count:,}"
                lines.append(f"| {r['name']} | {r['provider']} | {line_count} | {size_str} | {r['region']} |")
            lines.append(f"")

    # Errors table
    if errors:
        lines.append(f"## Feeds with Errors")
        lines.append(f"")
        lines.append(f"| Feed | Provider | Status | Error |")
        lines.append(f"|------|----------|--------|-------|")
        for r in errors:
            err = r.get("error", "unknown error")[:80]
            lines.append(f"| {r['name']} | {r['provider']} | {r['status']} | {err} |")
        lines.append(f"")

    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description="Probe MISP feeds and generate size report")
    parser.add_argument("--timeout", type=int, default=10, help="Timeout per feed in seconds (default: 10)")
    parser.add_argument("--workers", type=int, default=10, help="Number of parallel workers (default: 10)")
    parser.add_argument("--feeds", type=str, default=str(FEEDS_FILE), help="Path to feeds.json")
    args = parser.parse_args()

    feeds_path = Path(args.feeds)
    if not feeds_path.exists():
        print(f"Error: {feeds_path} not found", file=sys.stderr)
        sys.exit(1)

    with open(feeds_path) as f:
        feeds = json.load(f)

    print(f"Probing {len(feeds)} feeds with {args.workers} workers (timeout: {args.timeout}s)...")
    start = time.time()

    results = []
    with ThreadPoolExecutor(max_workers=args.workers) as executor:
        futures = {executor.submit(probe_feed, feed, args.timeout): feed for feed in feeds}
        for i, future in enumerate(as_completed(futures), 1):
            feed = futures[future]
            try:
                result = future.result()
                results.append(result)
                status = result["status"]
                symbol = "+" if status == "ok" else "!"
                detail = ""
                if status == "ok" and result.get("event_count"):
                    detail = f" ({result['event_count']:,} events, ~{result['estimated_size_human']})"
                elif status == "ok":
                    detail = f" ({result.get('line_count', '?')} lines, {result.get('estimated_size_human', '?')})"
                print(f"  [{symbol}] [{i}/{len(feeds)}] {feed['name']}{detail}")
            except Exception as e:
                print(f"  [!] [{i}/{len(feeds)}] {feed['name']}: {e}")
                results.append({
                    "name": feed["name"],
                    "url": feed["url"],
                    "provider": feed["provider"],
                    "format": feed["format"],
                    "category": feed["category"],
                    "region": feed["region"],
                    "status": "error",
                    "error": str(e)[:200],
                })

    elapsed = time.time() - start
    ok_count = sum(1 for r in results if r["status"] == "ok")

    # Write results.json
    with open(RESULTS_FILE, "w") as f:
        json.dump(results, f, indent=2)
    print(f"\nWrote {RESULTS_FILE}")

    # Generate and write report
    report = generate_report(results)
    with open(REPORT_FILE, "w") as f:
        f.write(report)
    print(f"Wrote {REPORT_FILE}")

    print(f"\nDone in {elapsed:.1f}s: {ok_count}/{len(feeds)} feeds OK, {len(feeds) - ok_count} errors")


if __name__ == "__main__":
    main()
