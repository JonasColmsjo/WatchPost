#!/usr/bin/env python3
"""Fetch threat intel reports from vendor RSS feeds and extract structured data via LLM.

Monitors 12 security vendor blogs via RSS, extracts article text with trafilatura,
and uses Ollama (qwen3:8b) to extract threat actors, TTPs, targeted industries,
malware, tools, and CVEs. Results are stored in MongoDB misp.threat_reports.

Falls back to headless Chromium (playwright) when trafilatura can't fetch a page
(JS-rendered content, bot protection). Adds polite delays between requests.
"""

import argparse
import html
import json
import os
import re
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone

PROGRESS_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                             ".reports_sync_progress.json")


def _write_progress(data):
    """Write sync progress to a temp file atomically."""
    tmp = PROGRESS_FILE + ".tmp"
    try:
        with open(tmp, "w") as f:
            json.dump(data, f)
        os.replace(tmp, PROGRESS_FILE)
    except OSError:
        pass


def _remove_progress():
    """Remove progress file when sync is done."""
    try:
        os.remove(PROGRESS_FILE)
    except OSError:
        pass

import feedparser
import trafilatura
from pymongo import MongoClient

# Delay between article fetches within a feed (seconds) to avoid rate limiting
FETCH_DELAY = 2

FEEDS = [
    {"name": "google-mandiant", "url": "https://cloudblog.withgoogle.com/topics/threat-intelligence/rss/"},
    {"name": "microsoft-ti", "url": "https://www.microsoft.com/en-us/security/blog/topic/threat-intelligence/feed/"},
{"name": "talos", "url": "https://blog.talosintelligence.com/rss/"},
    {"name": "eset", "url": "https://www.welivesecurity.com/en/rss/feed/"},
    {"name": "kaspersky", "url": "https://securelist.com/feed/"},
    {"name": "sentinelone", "url": "https://www.sentinelone.com/labs/feed/"},
    {"name": "unit42", "url": "https://unit42.paloaltonetworks.com/feed/"},
    {"name": "recorded-future", "url": "https://www.recordedfuture.com/feed"},
    {"name": "trendmicro", "url": "https://feeds.feedburner.com/TrendMicroResearch"},
    {"name": "sophos", "url": "https://www.sophos.com/en-us/blog/feed"},
    {"name": "checkpoint", "url": "https://research.checkpoint.com/feed/"},
]

EXTRACTION_PROMPT = """/no_think
You are a threat intelligence analyst. Extract structured information from the following security blog post.

Return ONLY valid JSON (no markdown code fences, no explanation) with these fields:
{
  "actors": [{"name": "...", "aliases": ["..."]}],
  "ttps": [{"id": "T1234.001", "name": "Technique Name"}],
  "targeted_industries": ["..."],
  "targeted_regions": ["..."],
  "malware": ["..."],
  "tools": ["..."],
  "cves": ["CVE-YYYY-NNNNN"],
  "campaign_name": "..." or null,
  "summary": "2-3 sentence summary of the threat intel"
}

Rules:
- Use MITRE ATT&CK IDs for TTPs where possible (e.g. T1566.001)
- Use standard industry names (Government, Defense, Finance, Healthcare, Technology, Energy, Telecommunications, Education, Manufacturing, Retail)
- Use standard region names (North America, Europe, East Asia, Southeast Asia, South Asia, Middle East, Africa, Latin America)
- If the post is product marketing, company news, or general security advice with NO specific threat actor intelligence, return empty arrays for all list fields, null for campaign_name, and still provide a summary
- For actor names, use the most common name and list others as aliases
- Only include CVEs explicitly mentioned in the text

BLOG POST:
"""

EMPTY_EXTRACTION = {
    "actors": [], "ttps": [], "targeted_industries": [],
    "targeted_regions": [], "malware": [], "tools": [],
    "cves": [], "campaign_name": None, "summary": "",
}

# Lazy-initialized playwright browser (shared across all feeds in a run)
_browser = None
_playwright = None


def _get_browser():
    """Lazily start a playwright Chromium browser."""
    global _browser, _playwright
    if _browser is None:
        from playwright.sync_api import sync_playwright
        _playwright = sync_playwright().start()
        _browser = _playwright.chromium.launch(
            headless=True,
            args=["--disable-blink-features=AutomationControlled"],
        )
    return _browser


def _close_browser():
    """Clean up playwright browser if started."""
    global _browser, _playwright
    if _browser:
        _browser.close()
        _browser = None
    if _playwright:
        _playwright.stop()
        _playwright = None


def fetch_with_playwright(url, timeout=20000):
    """Fetch page HTML using headless Chromium, return extracted text or None."""
    try:
        browser = _get_browser()
        ctx = browser.new_context(
            user_agent="Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                       "(KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36",
            viewport={"width": 1920, "height": 1080},
            locale="en-US",
        )
        page = ctx.new_page()
        page.goto(url, timeout=timeout)
        page.wait_for_load_state("networkidle")
        # Dismiss common cookie consent overlays
        for sel in ["#onetrust-accept-btn-handler", 'button:has-text("Accept All")',
                     'button:has-text("Accept")']:
            try:
                page.click(sel, timeout=1500)
                page.wait_for_timeout(500)
                break
            except Exception:
                pass
        html = page.content()
        page.close()
        ctx.close()
        text = trafilatura.extract(html)
        return text if text and len(text) > 200 else None
    except Exception:
        return None


def repair_json(raw):
    """Try to fix common LLM JSON errors (trailing commas, truncation)."""
    # Remove trailing commas before } or ]
    fixed = re.sub(r",\s*([}\]])", r"\1", raw)

    # Walk the string to detect truncation state
    in_string = False
    escape = False
    string_start = -1  # position of opening " for current string

    for i, ch in enumerate(fixed):
        if escape:
            escape = False
            continue
        if ch == "\\" and in_string:
            escape = True
            continue
        if ch == '"':
            if in_string:
                in_string = False
                string_start = -1
            else:
                in_string = True
                string_start = i

    if in_string and string_start >= 0:
        # Truncated inside a string — cut at the opening quote
        truncated = fixed[:string_start]
    elif not in_string:
        # Not inside a string — check if brackets are balanced
        truncated = fixed.rstrip()
    else:
        truncated = fixed.rstrip()

    # Clean trailing dangling tokens: "key":, bare "key", commas, colons
    prev = None
    while truncated != prev:
        prev = truncated
        truncated = re.sub(r',?\s*"[^"]*"\s*:\s*$', "", truncated)  # ,"key":
        truncated = re.sub(r',\s*"[^"]*"\s*$', "", truncated)       # ,"key" (bare key, no colon)
        truncated = re.sub(r"[,:\s]+$", "", truncated)

    # Re-walk to find unclosed delimiters and close them
    stack = []
    in_string = False
    escape = False
    for ch in truncated:
        if escape:
            escape = False
            continue
        if ch == "\\":
            if in_string:
                escape = True
            continue
        if ch == '"':
            in_string = not in_string
            continue
        if in_string:
            continue
        if ch in "{[":
            stack.append("}" if ch == "{" else "]")
        elif ch in "}]" and stack:
            stack.pop()
    if stack:
        truncated += "".join(reversed(stack))

    return truncated


def ollama_extract(text, ollama_url, model, via_ssh=None, timeout=120):
    """Send text to Ollama and get structured extraction back."""
    prompt = EXTRACTION_PROMPT + text[:12000]  # Truncate very long articles
    payload = json.dumps({
        "model": model,
        "prompt": prompt,
        "stream": False,
        "options": {"temperature": 0.1, "num_predict": 4096},
    })

    if via_ssh:
        result = subprocess.run(
            ["ssh", "-o", "ConnectTimeout=5", via_ssh,
             "curl", "-s", "--max-time", str(timeout),
             "-X", "POST", f"{ollama_url}/api/generate",
             "-d", "@-"],
            input=payload.encode(),
            capture_output=True,
            timeout=timeout + 30,
        )
        if result.returncode != 0:
            raise RuntimeError(f"SSH/curl failed: {result.stderr.decode()[:200]}")
        response = json.loads(result.stdout)
    else:
        import requests
        resp = requests.post(
            f"{ollama_url}/api/generate",
            json=json.loads(payload),
            timeout=timeout,
        )
        resp.raise_for_status()
        response = resp.json()

    raw = response.get("response", "")
    raw = raw.strip()
    # Strip markdown code fences if present
    if raw.startswith("```"):
        raw = raw.split("\n", 1)[1] if "\n" in raw else raw[3:]
        if raw.endswith("```"):
            raw = raw[:-3]
        raw = raw.strip()

    # Try parsing as-is, then with repairs
    for attempt in [raw, repair_json(raw)]:
        try:
            parsed = json.loads(attempt)
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            pass

    # Try to find JSON object in the response
    start = raw.find("{")
    end = raw.rfind("}") + 1
    if start >= 0 and end > start:
        fragment = raw[start:end]
        for attempt in [fragment, repair_json(fragment)]:
            try:
                parsed = json.loads(attempt)
                if isinstance(parsed, dict):
                    return parsed
            except json.JSONDecodeError:
                pass

    raise ValueError(f"Could not parse LLM response as JSON: {raw[:200]}")


def _parse_date_string(s):
    """Try to parse a date string in common non-standard formats."""
    for fmt in (
        "%b %d, %Y %H:%M:%S%z",   # Feb 12, 2026 00:00:00-0600 (CrowdStrike)
        "%b %d, %Y %H:%M:%S",     # Feb 12, 2026 00:00:00
        "%b %d, %Y",              # Feb 12, 2026
        "%Y-%m-%dT%H:%M:%S%z",   # ISO 8601
        "%Y-%m-%d",               # 2026-02-12
    ):
        try:
            dt = datetime.strptime(s.strip(), fmt)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt
        except (ValueError, AttributeError):
            continue
    return None


def parse_published(entry):
    """Extract published date from a feedparser entry."""
    if hasattr(entry, "published_parsed") and entry.published_parsed:
        return datetime(*entry.published_parsed[:6], tzinfo=timezone.utc)
    if hasattr(entry, "updated_parsed") and entry.updated_parsed:
        return datetime(*entry.updated_parsed[:6], tzinfo=timezone.utc)
    # Fallback: parse the raw date string (handles non-standard formats)
    for attr in ("published", "updated"):
        raw = getattr(entry, attr, None)
        if raw:
            dt = _parse_date_string(raw)
            if dt:
                return dt
    return None


def fetch_rss_feed(feed, coll, dry_run=False):
    """Fetch and parse an RSS feed, return new entries not yet in DB.

    Thread-safe — only uses feedparser (HTTP) and MongoDB reads.
    """
    name = feed["name"]
    url = feed["url"]

    try:
        parsed = feedparser.parse(url)
        if parsed.bozo and not parsed.entries:
            return {"feed": name, "status": "error", "error": str(parsed.bozo_exception),
                    "total": 0, "existing": 0, "entries": []}
    except Exception as e:
        return {"feed": name, "status": "error", "error": str(e),
                "total": 0, "existing": 0, "entries": []}

    entries = parsed.entries
    if not entries:
        return {"feed": name, "status": "ok", "total": 0, "existing": 0, "entries": []}

    # Check which URLs we already have
    entry_urls = [e.get("link", "") for e in entries if e.get("link")]
    existing = set()
    if not dry_run:
        for doc in coll.find({"url": {"$in": entry_urls}}, {"url": 1}):
            existing.add(doc["url"])

    new_entries = [e for e in entries if e.get("link") and e.link not in existing]
    return {"feed": name, "status": "ok", "total": len(entries),
            "existing": len(existing), "entries": new_entries}


def fetch_article_text(url):
    """Fetch article text via trafilatura. Thread-safe (no playwright)."""
    try:
        downloaded = trafilatura.fetch_url(url)
        text = trafilatura.extract(downloaded) if downloaded else ""
        return text or ""
    except Exception:
        return ""


def process_feed_entries(feed, new_entries, coll, ollama_url, model, via_ssh, prefetch_pool):
    """Process new entries for a feed: fetch article text, extract via LLM, store.

    Uses prefetch_pool to fetch the next article's text while the LLM processes
    the current one (saves ~2-5s per article).
    """
    name = feed["name"]
    processed = 0
    errors = 0

    # Kick off first article text pre-fetch
    prefetch_future = prefetch_pool.submit(fetch_article_text, new_entries[0].link) if new_entries else None

    for i, entry in enumerate(new_entries, 1):
        entry_url = entry.link
        title = html.unescape(entry.get("title", "Untitled"))
        published = parse_published(entry)
        print(f"  [{i}/{len(new_entries)}] {title[:60]}...")

        # Get pre-fetched text
        raw_text = ""
        if prefetch_future:
            raw_text = prefetch_future.result()
            prefetch_future = None

        # Pre-fetch next article while we process this one (during LLM time)
        if i < len(new_entries):
            prefetch_future = prefetch_pool.submit(fetch_article_text, new_entries[i].link)

        # Playwright fallback if trafilatura failed (not thread-safe, runs on main thread)
        if not raw_text:
            print(f"    Trying headless browser...")
            raw_text = fetch_with_playwright(entry_url) or ""

        if not raw_text:
            # Final fallback: RSS summary
            raw_text = entry.get("summary", "")
            if raw_text:
                print(f"    Using RSS summary (fetch failed)")
            else:
                print(f"    [!] No text available, skipping")
                errors += 1
                continue

        # Extract intel via LLM (GPU-bound, sequential)
        try:
            extracted = ollama_extract(raw_text, ollama_url, model, via_ssh)
        except Exception as e:
            print(f"    [!] LLM extraction failed: {e}")
            extracted = {**EMPTY_EXTRACTION, "summary": f"Extraction failed: {e}"}

        # Build document
        doc = {
            "url": entry_url,
            "title": title,
            "source": name,
            "published": published.strftime("%Y-%m-%d") if published else None,
            "fetched_at": datetime.now(timezone.utc),
            "actors": extracted.get("actors", []),
            "ttps": extracted.get("ttps", []),
            "targeted_industries": extracted.get("targeted_industries", []),
            "targeted_regions": extracted.get("targeted_regions", []),
            "malware": extracted.get("malware", []),
            "tools": extracted.get("tools", []),
            "cves": extracted.get("cves", []),
            "campaign_name": extracted.get("campaign_name"),
            "summary": extracted.get("summary", ""),
            "raw_text": raw_text,
        }

        # Upsert by URL
        coll.update_one({"url": entry_url}, {"$set": doc}, upsert=True)
        processed += 1

        actor_names = []
        for a in doc.get("actors") or []:
            if isinstance(a, dict):
                actor_names.append(a.get("name", "?"))
            elif isinstance(a, str):
                actor_names.append(a)
        print(f"    Actors: {', '.join(actor_names) or '(none)'}")

    print(f"  Done: {processed} processed, {errors} errors")
    return {"feed": name, "status": "ok", "new": processed, "errors": errors}


def create_indexes(db):
    """Create indexes on threat_reports collection."""
    coll = db["threat_reports"]
    indexes = [
        ("url", {"unique": True}),
        ("source", {}),
        ("published", {}),
        ("actors.name", {}),
        ("ttps.id", {}),
        ("targeted_industries", {}),
        ("targeted_regions", {}),
        ("malware", {}),
    ]
    print("\nCreating indexes on 'threat_reports'...")
    for field, opts in indexes:
        try:
            if opts.get("unique"):
                coll.create_index(field, unique=True)
            else:
                coll.create_index(field)
            print(f"  [+] threat_reports.{field}")
        except Exception as e:
            print(f"  [!] threat_reports.{field}: {e}")


def main():
    parser = argparse.ArgumentParser(
        description="Fetch threat intel reports from vendor RSS feeds and extract structured data via LLM"
    )
    parser.add_argument("--mongo-uri", default="mongodb://127.0.0.1:27017",
                        help="MongoDB connection URI (default: mongodb://127.0.0.1:27017)")
    parser.add_argument("--db", default="misp", help="MongoDB database name (default: misp)")
    parser.add_argument("--ollama-url", default="http://localhost:11434",
                        help="Ollama API base URL (default: http://localhost:11434)")
    parser.add_argument("--ollama-via-ssh", default=None, metavar="HOST",
                        help="SSH host to reach Ollama (e.g. 'loq' if Ollama binds to localhost)")
    parser.add_argument("--model", default="qwen3:8b",
                        help="Ollama model for extraction (default: qwen3:8b)")
    parser.add_argument("--feeds", nargs="*", default=None,
                        help="Feed names to process (default: all 12)")
    parser.add_argument("--dry-run", action="store_true",
                        help="Show what would be fetched without processing")
    parser.add_argument("--reindex", action="store_true",
                        help="Only recreate indexes, don't fetch")
    args = parser.parse_args()

    client = MongoClient(args.mongo_uri)
    db = client[args.db]

    if args.reindex:
        create_indexes(db)
        return

    feeds = FEEDS
    if args.feeds:
        feeds = [f for f in FEEDS if f["name"] in args.feeds]
        if not feeds:
            print("No matching feeds. Available:", file=sys.stderr)
            for f in FEEDS:
                print(f"  - {f['name']}", file=sys.stderr)
            sys.exit(1)

    print(f"Processing {len(feeds)} RSS feeds")
    print(f"MongoDB: {args.mongo_uri}/{args.db}")
    print(f"Ollama: {args.ollama_url}" + (f" (via ssh {args.ollama_via_ssh})" if args.ollama_via_ssh else ""))
    print(f"Model: {args.model}")
    start = time.time()

    coll = db["threat_reports"]

    # Phase 1: Fetch all RSS feeds in parallel
    print(f"\nFetching {len(feeds)} RSS feeds in parallel...")
    feed_results = {}
    with ThreadPoolExecutor(max_workers=len(feeds)) as executor:
        futures = {executor.submit(fetch_rss_feed, feed, coll, args.dry_run): feed
                   for feed in feeds}
        for future in as_completed(futures):
            feed = futures[future]
            try:
                feed_results[feed["name"]] = future.result()
            except Exception as e:
                feed_results[feed["name"]] = {
                    "feed": feed["name"], "status": "error", "error": str(e),
                    "total": 0, "existing": 0, "entries": [],
                }

    total_new = sum(len(r["entries"]) for r in feed_results.values())
    print(f"RSS fetch complete: {total_new} new articles to process")

    # Build per-feed plan for progress tracking
    feed_plan = []
    for feed in feeds:
        name = feed["name"]
        r = feed_results[name]
        n = len(r.get("entries", []))
        feed_plan.append({"feed": name, "posts": n})

    # Phase 2: Process entries per feed (LLM is sequential, but pre-fetch article text)
    results = []
    prefetch_pool = ThreadPoolExecutor(max_workers=1)
    feeds_done = 0
    posts_done = 0

    for fi, feed in enumerate(feeds):
        name = feed["name"]
        r = feed_results[name]

        # Update progress file
        _write_progress({
            "started_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "feeds_total": len(feeds),
            "feeds_done": feeds_done,
            "posts_total": total_new,
            "posts_done": posts_done,
            "current_feed": name,
            "feeds": feed_plan,
        })

        print(f"\n{'─'*60}")
        print(f"  {name}")
        print(f"  {feed['url']}")
        print(f"{'─'*60}")

        if r["status"] == "error":
            print(f"  ERROR: {r['error']}")
            results.append({"feed": name, "status": "error", "error": r["error"]})
            feeds_done += 1
            continue

        print(f"  RSS entries: {r['total']}")
        print(f"  Already in DB: {r['existing']}, new: {len(r['entries'])}")

        new_entries = r["entries"]
        if not new_entries:
            print(f"  Done: 0 processed, 0 errors")
            results.append({"feed": name, "status": "ok", "new": 0})
            feeds_done += 1
            continue

        if args.dry_run:
            print(f"  [DRY RUN] Would process {len(new_entries)} new entries")
            for e in new_entries[:5]:
                pub = parse_published(e)
                pub_str = pub.strftime("%Y-%m-%d") if pub else "?"
                print(f"    {pub_str}  {html.unescape(e.get('title', '?'))[:70]}")
            if len(new_entries) > 5:
                print(f"    ... and {len(new_entries) - 5} more")
            results.append({"feed": name, "status": "dry_run", "would_process": len(new_entries)})
            feeds_done += 1
            continue

        result = process_feed_entries(feed, new_entries, coll, args.ollama_url,
                                      args.model, args.ollama_via_ssh, prefetch_pool)
        results.append(result)
        feeds_done += 1
        posts_done += result.get("new", 0) + result.get("errors", 0)

    prefetch_pool.shutdown(wait=False)
    _close_browser()
    _remove_progress()

    if not args.dry_run:
        create_indexes(db)

    elapsed = time.time() - start
    total_new = sum(r.get("new", 0) for r in results)
    total_errors = sum(r.get("errors", 0) for r in results)

    if not args.dry_run:
        count = db["threat_reports"].count_documents({})
        print(f"\n{'='*60}")
        print(f"  SYNC COMPLETE")
        print(f"{'='*60}")
        print(f"  New reports:   {total_new:,} ({total_errors} errors)")
        print(f"  Total in DB:   {count:,} reports")
        print(f"  Elapsed:       {elapsed:.0f}s")
    else:
        total_would = sum(r.get("would_process", 0) for r in results)
        print(f"\n[DRY RUN] Would process {total_would:,} new entries")


if __name__ == "__main__":
    main()
