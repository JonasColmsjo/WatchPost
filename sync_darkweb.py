#!/usr/bin/env python3
"""Clone/pull deepdarkCTI repo and sync dark web intel into MongoDB.

Parses markdown tables from the deepdarkCTI GitHub repo to populate:
  - darkweb_sites: ransomware gangs, Telegram actors, forums, markets, MaaS
  - cves: commonly exploited CVEs with PoC links
  - threat_actors.darkweb: enrichment subdocument on matched actors

Sources:
  - ransomware_gang.md      (~446 groups with onion URLs, Telegram, Twitter, Tox)
  - telegram_threat_actors.md (~694 actors with Telegram channels)
  - twitter_threat_actors.md  (~38 actors with X/Twitter URLs)
  - cve_most_exploited.md     (~93 CVEs with vendor, type, PoC URLs)
  - forum.md                  (~296 forums)
  - markets.md                (~193 markets)
  - maas.md                   (~10 MaaS platforms)
"""

import argparse
import os
import re
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from pymongo import MongoClient

REPO_URL = "https://github.com/fastfire/deepdarkCTI.git"
REPO_DIR = Path(__file__).parent / ".deepdarkcti"


# ---------------------------------------------------------------------------
# Git management
# ---------------------------------------------------------------------------

def ensure_repo():
    """Clone or pull the deepdarkCTI repo. Returns True on success."""
    if (REPO_DIR / ".git").exists():
        print(f"Updating {REPO_DIR}...")
        result = subprocess.run(
            ["git", "pull", "--ff-only"],
            cwd=REPO_DIR, capture_output=True, text=True, timeout=60,
        )
        if result.returncode == 0:
            print(f"  {result.stdout.strip()}")
            return True
        # Corruption fallback: delete and re-clone
        print(f"  git pull failed: {result.stderr.strip()}")
        print("  Re-cloning...")
        shutil.rmtree(REPO_DIR, ignore_errors=True)

    print(f"Cloning {REPO_URL} → {REPO_DIR}...")
    result = subprocess.run(
        ["git", "clone", "--depth", "1", REPO_URL, str(REPO_DIR)],
        capture_output=True, text=True, timeout=120,
    )
    if result.returncode != 0:
        print(f"  Clone failed: {result.stderr.strip()}", file=sys.stderr)
        return False
    print("  Done")
    return True


# ---------------------------------------------------------------------------
# Markdown table parser
# ---------------------------------------------------------------------------

def parse_md_table(filepath):
    """Parse a pipe-delimited markdown table into a list of dicts.

    Handles variable column counts, whitespace inconsistency, and blank rows.
    """
    lines = Path(filepath).read_text(encoding="utf-8").splitlines()

    # Find the header row (first line with pipes)
    header_idx = None
    for i, line in enumerate(lines):
        if "|" in line and line.strip().startswith("|"):
            header_idx = i
            break
    if header_idx is None:
        return []

    header_line = lines[header_idx]
    headers = [h.strip() for h in header_line.split("|")]
    # Remove empty strings from leading/trailing pipes
    headers = [h for h in headers if h]
    n_cols = len(headers)

    rows = []
    for line in lines[header_idx + 1:]:
        line = line.strip()
        if not line or not line.startswith("|"):
            continue
        # Skip separator rows (|---|---|...)
        if re.match(r"^\|[\s\-:|]+\|$", line):
            continue

        cells = line.split("|")
        # Remove leading/trailing empty from pipes
        cells = cells[1:]  # drop leading empty
        if cells and cells[-1].strip() == "":
            cells = cells[:-1]

        # Pad short rows, truncate long
        cells = [c.strip() for c in cells]
        while len(cells) < n_cols:
            cells.append("")
        cells = cells[:n_cols]

        row = dict(zip(headers, cells))
        rows.append(row)

    return rows


def parse_md_link(text):
    """Extract (display_name, url) from '[name](url)' markdown link.

    Returns (text, None) if no link found.
    """
    m = re.match(r"\[([^\]]*)\]\(([^)]*)\)", text.strip())
    if m:
        return m.group(1).strip(), m.group(2).strip()
    return text.strip(), None


def clean_actor_name(display_name):
    """Strip parenthetical annotations and normalize whitespace.

    'LockBit (Dark)' → 'LockBit'
    'ALPHV (aka BlackCat 1)' → 'ALPHV'
    """
    # Remove trailing parenthetical: (Dark), (Deep), (Victims page), (Tor v3), etc.
    name = re.sub(r"\s*\([^)]*\)\s*$", "", display_name).strip()
    # Remove version suffixes like " 2" or " 3.0" at end
    # But be careful not to strip legitimate names like "8BASE"
    # Only strip if preceded by a letter and the number looks like a version
    name = re.sub(r"\s+\d+(\.\d+)?$", "", name) if re.search(r"[a-zA-Z]\s+\d+(\.\d+)?$", name) else name
    return re.sub(r"\s+", " ", name).strip()


# ---------------------------------------------------------------------------
# Per-file parsers
# ---------------------------------------------------------------------------

def parse_ransomware_gangs():
    """Parse ransomware_gang.md → dict of group_name → merged data."""
    filepath = REPO_DIR / "ransomware_gang.md"
    if not filepath.exists():
        print("  [!] ransomware_gang.md not found")
        return {}

    rows = parse_md_table(filepath)
    groups = {}  # clean_name → merged data

    for row in rows:
        name_field = row.get("Name", "")
        if not name_field:
            continue

        display_name, url = parse_md_link(name_field)
        if not display_name:
            continue

        # Extract label from parenthetical in display name
        label_match = re.search(r"\(([^)]+)\)$", display_name.strip())
        label = label_match.group(1) if label_match else None

        cname = clean_actor_name(display_name)
        if not cname:
            continue

        status = row.get("Status", "").strip().upper()

        # Classify URL
        onion_urls = []
        clearnet_urls = []
        if url:
            entry = {"url": url, "status": status}
            if label:
                entry["label"] = label
            if ".onion" in url:
                onion_urls.append(entry)
            else:
                clearnet_urls.append(entry)

        # Parse contacts: Tox ID or other channel
        contact_field = row.get("Tox ID or other channel", "")
        telegram = []
        twitter = []
        tox_ids = []
        contacts = []

        if contact_field:
            tokens = re.split(r"\s*-\s+|\s+-\s*", contact_field)
            for token in tokens:
                token = token.strip()
                if not token:
                    continue
                if "t.me/" in token or "telegram" in token.lower():
                    telegram.append({"url": token, "status": status})
                elif "twitter.com/" in token or "x.com/" in token:
                    twitter.append({"url": token})
                elif re.match(r"^[0-9A-Fa-f]{64}$", token):
                    tox_ids.append(token)
                elif "@" in token and "." in token:
                    contacts.append(token)

        # Merge into group
        if cname not in groups:
            groups[cname] = {
                "name": cname,
                "type": "ransomware_gang",
                "onion_urls": [],
                "clearnet_urls": [],
                "telegram": [],
                "twitter": [],
                "tox_ids": [],
                "contacts": [],
                "attack_types": ["Ransomware"],
                "status": status,
            }

        g = groups[cname]
        g["onion_urls"].extend(onion_urls)
        g["clearnet_urls"].extend(clearnet_urls)
        g["telegram"].extend(telegram)
        g["twitter"].extend(twitter)
        g["tox_ids"].extend(tox_ids)
        g["contacts"].extend(contacts)
        # Prefer ONLINE status
        if status == "ONLINE":
            g["status"] = "ONLINE"

    # Deduplicate URLs within each group
    for g in groups.values():
        g["onion_urls"] = _dedup_url_list(g["onion_urls"])
        g["clearnet_urls"] = _dedup_url_list(g["clearnet_urls"])
        g["telegram"] = _dedup_url_list(g["telegram"])
        g["twitter"] = _dedup_url_list(g["twitter"])
        g["tox_ids"] = list(dict.fromkeys(g["tox_ids"]))
        g["contacts"] = list(dict.fromkeys(g["contacts"]))

    return groups


def _dedup_url_list(entries):
    """Deduplicate list of dicts by 'url' key, keeping first occurrence."""
    seen = set()
    result = []
    for e in entries:
        u = e.get("url", "")
        if u and u not in seen:
            seen.add(u)
            result.append(e)
    return result


# Normalization map for attack types
_ATTACK_TYPE_NORM = {
    "ddos": "DDoS", "ddos attack": "DDoS", "ddos attacks": "DDoS",
    "data leaks": "Data Leaks", "dataleaks": "Data Leaks", "data leak": "Data Leaks",
    "ransomware": "Ransomware", "ransomware gang": "Ransomware",
    "data breaches": "Data Breaches", "data breach": "Data Breaches",
    "defacement": "Defacement", "defacements": "Defacement",
    "hacking": "Hacking", "hack": "Hacking",
    "carding": "Carding", "phishing": "Phishing",
}


def _normalize_attack_type(raw):
    """Normalize attack type string."""
    return _ATTACK_TYPE_NORM.get(raw.strip().lower(), raw.strip())


def parse_telegram_actors():
    """Parse telegram_threat_actors.md → dict of actor_name → data."""
    filepath = REPO_DIR / "telegram_threat_actors.md"
    if not filepath.exists():
        print("  [!] telegram_threat_actors.md not found")
        return {}

    rows = parse_md_table(filepath)
    actors = {}  # clean_name → merged data

    for row in rows:
        tg_url = row.get("Telegram", "").strip()
        name = row.get("Threat Actor Name", "").strip()
        status = row.get("Status", "").strip().upper()
        attack_raw = row.get("Type of attacks", "").strip()

        if not name:
            continue

        # Clean emoji flags and date suffixes for grouping
        cname = re.sub(r"[\U0001F1E0-\U0001F1FF]+", "", name).strip()
        # Remove trailing date-like suffixes: " - april 2025", " - jan 2026"
        cname = re.sub(r"\s*-\s*\w+\s+\d{4}$", "", cname, flags=re.IGNORECASE).strip()
        if not cname:
            continue

        attack_types = []
        if attack_raw:
            for part in re.split(r"[,/]", attack_raw):
                norm = _normalize_attack_type(part)
                if norm:
                    attack_types.append(norm)

        if cname not in actors:
            actors[cname] = {
                "name": cname,
                "type": "telegram_actor",
                "onion_urls": [],
                "clearnet_urls": [],
                "telegram": [],
                "twitter": [],
                "tox_ids": [],
                "contacts": [],
                "attack_types": [],
                "status": status,
            }

        a = actors[cname]
        if tg_url:
            a["telegram"].append({"url": tg_url, "status": status})
        for at in attack_types:
            if at not in a["attack_types"]:
                a["attack_types"].append(at)
        if status == "ONLINE":
            a["status"] = "ONLINE"

    # Deduplicate
    for a in actors.values():
        a["telegram"] = _dedup_url_list(a["telegram"])

    return actors


def parse_twitter_actors():
    """Parse twitter_threat_actors.md → dict of actor_name → data."""
    filepath = REPO_DIR / "twitter_threat_actors.md"
    if not filepath.exists():
        print("  [!] twitter_threat_actors.md not found")
        return {}

    rows = parse_md_table(filepath)
    actors = {}

    for row in rows:
        url = row.get("Link", "").strip()
        name = row.get("Description", "").strip()
        category = row.get("Category", "").strip()
        status = row.get("Status", "").strip().upper()

        if not name:
            continue

        cname = name.strip()
        attack_types = []
        if category:
            norm = _normalize_attack_type(category)
            if norm:
                attack_types.append(norm)

        if cname not in actors:
            actors[cname] = {
                "name": cname,
                "type": "twitter_actor",
                "onion_urls": [],
                "clearnet_urls": [],
                "telegram": [],
                "twitter": [],
                "tox_ids": [],
                "contacts": [],
                "attack_types": [],
                "status": status or "ONLINE",
            }

        a = actors[cname]
        if url:
            a["twitter"].append({"url": url})
        for at in attack_types:
            if at not in a["attack_types"]:
                a["attack_types"].append(at)

    for a in actors.values():
        a["twitter"] = _dedup_url_list(a["twitter"])

    return actors


def parse_cves():
    """Parse cve_most_exploited.md → list of CVE dicts."""
    filepath = REPO_DIR / "cve_most_exploited.md"
    if not filepath.exists():
        print("  [!] cve_most_exploited.md not found")
        return []

    rows = parse_md_table(filepath)
    cves = {}  # cve_id → merged data

    for row in rows:
        vendor = row.get("Vendor", "").strip()
        cve_raw = row.get("CVE", "").strip()
        vuln_type = row.get("Type", "").strip()
        poc_raw = row.get("PoC", "").strip()

        if not cve_raw:
            continue

        # Fix "CVE YYYY-NNNNN" (space) → "CVE-YYYY-NNNNN"
        cve_id = re.sub(r"CVE\s+(\d{4})", r"CVE-\1", cve_raw).strip()
        # Validate format
        if not re.match(r"CVE-\d{4}-\d+", cve_id):
            continue

        # Normalize vuln types
        vuln_type = _normalize_vuln_type(vuln_type)

        # Extract PoC URLs
        poc_urls = []
        if poc_raw:
            # Could be a markdown link or plain URL
            _, poc_url = parse_md_link(poc_raw)
            if poc_url:
                poc_urls.append(poc_url)
            elif poc_raw.startswith("http"):
                poc_urls.append(poc_raw)

        if cve_id not in cves:
            cves[cve_id] = {
                "cve_id": cve_id,
                "vendor": vendor,
                "vuln_type": vuln_type,
                "poc_urls": [],
            }

        c = cves[cve_id]
        for u in poc_urls:
            if u not in c["poc_urls"]:
                c["poc_urls"].append(u)
        # Keep first non-empty vendor
        if not c["vendor"] and vendor:
            c["vendor"] = vendor

    return list(cves.values())


# Vuln type normalization
_VULN_TYPE_NORM = {
    "remote code execution (rce)": "Remote Code Execution",
    "remote code execution": "Remote Code Execution",
    "remote code exec (rce)": "Remote Code Execution",
    "arbitrary code execution": "Arbitrary Code Execution",
    "privilege escalation": "Privilege Escalation",
    "authentication bypass": "Authentication Bypass",
    "sql injection": "SQL Injection",
    "path traversal": "Path Traversal",
    "directory traversal": "Path Traversal",
    "server-side request forgery (ssrf)": "SSRF",
    "ssrf": "SSRF",
    "command injection": "Command Injection",
    "deserialization": "Deserialization",
    "information disclosure": "Information Disclosure",
}


def _normalize_vuln_type(raw):
    """Normalize vulnerability type string."""
    # Strip parenthetical abbreviations for lookup
    key = raw.strip().lower()
    if key in _VULN_TYPE_NORM:
        return _VULN_TYPE_NORM[key]
    # Try without parenthetical
    no_paren = re.sub(r"\s*\([^)]*\)\s*", " ", key).strip()
    if no_paren in _VULN_TYPE_NORM:
        return _VULN_TYPE_NORM[no_paren]
    # Return title-cased original
    return raw.strip().title() if raw.strip() else ""


def parse_infrastructure(filepath, entity_type):
    """Parse forum.md / markets.md / maas.md → dict of name → data."""
    if not Path(filepath).exists():
        print(f"  [!] {Path(filepath).name} not found")
        return {}

    rows = parse_md_table(filepath)
    entities = {}

    for row in rows:
        name_field = row.get("Name", "")
        if not name_field:
            continue

        display_name, url = parse_md_link(name_field)
        if not display_name:
            continue

        status = row.get("Status", "").strip().upper()
        cname = clean_actor_name(display_name)
        if not cname:
            continue

        # Classify URL
        onion_urls = []
        clearnet_urls = []
        if url:
            entry = {"url": url, "status": status}
            if ".onion" in url or ".b32.i2p" in url:
                onion_urls.append(entry)
            else:
                clearnet_urls.append(entry)

        if cname not in entities:
            entities[cname] = {
                "name": cname,
                "type": entity_type,
                "onion_urls": [],
                "clearnet_urls": [],
                "telegram": [],
                "twitter": [],
                "tox_ids": [],
                "contacts": [],
                "attack_types": [],
                "status": status,
            }

        e = entities[cname]
        e["onion_urls"].extend(onion_urls)
        e["clearnet_urls"].extend(clearnet_urls)
        if status == "ONLINE":
            e["status"] = "ONLINE"

    for e in entities.values():
        e["onion_urls"] = _dedup_url_list(e["onion_urls"])
        e["clearnet_urls"] = _dedup_url_list(e["clearnet_urls"])

    return entities


# ---------------------------------------------------------------------------
# Actor enrichment
# ---------------------------------------------------------------------------

def build_actor_lookup(db):
    """Build normalized name/alias → canonical actor name lookup."""
    lookup = {}
    for doc in db.threat_actors.find({}, {"name": 1, "aliases": 1, "_id": 0}):
        canonical = doc["name"]
        norm = canonical.strip().lower()
        lookup[norm] = canonical
        for alias in doc.get("aliases", []):
            if alias:
                lookup[alias.strip().lower()] = canonical
    return lookup


def enrich_actors(db, darkweb_entities, dry_run=False):
    """Match darkweb entities to existing threat_actors and set darkweb subdoc."""
    lookup = build_actor_lookup(db)
    matched = 0
    enrichments = {}  # canonical_name → merged darkweb data

    for entity in darkweb_entities:
        name_norm = entity["name"].strip().lower()
        canonical = lookup.get(name_norm)
        if not canonical:
            continue

        if canonical not in enrichments:
            enrichments[canonical] = {
                "onion_urls": [],
                "clearnet_urls": [],
                "telegram": [],
                "twitter": [],
                "tox_ids": [],
                "attack_types": [],
            }

        e = enrichments[canonical]
        e["onion_urls"].extend(entity.get("onion_urls", []))
        e["clearnet_urls"].extend(entity.get("clearnet_urls", []))
        e["telegram"].extend(entity.get("telegram", []))
        e["twitter"].extend(entity.get("twitter", []))
        e["tox_ids"].extend(entity.get("tox_ids", []))
        for at in entity.get("attack_types", []):
            if at not in e["attack_types"]:
                e["attack_types"].append(at)

    # Deduplicate and write
    for canonical, data in enrichments.items():
        data["onion_urls"] = _dedup_url_list(data["onion_urls"])
        data["clearnet_urls"] = _dedup_url_list(data["clearnet_urls"])
        data["telegram"] = _dedup_url_list(data["telegram"])
        data["twitter"] = _dedup_url_list(data["twitter"])
        data["tox_ids"] = list(dict.fromkeys(data["tox_ids"]))
        data["updated_at"] = datetime.now(timezone.utc)

        if not dry_run:
            db.threat_actors.update_one(
                {"name": canonical},
                {"$set": {"darkweb": data}},
            )
        matched += 1

    return matched, enrichments


# ---------------------------------------------------------------------------
# CVE cross-referencing
# ---------------------------------------------------------------------------

def crossref_cves(db, dry_run=False):
    """Populate actor_names and report_count on CVE documents."""
    cve_coll = db["cves"]
    cve_ids = [doc["cve_id"] for doc in cve_coll.find({}, {"cve_id": 1, "_id": 0})]
    if not cve_ids:
        return

    # Actor cross-refs
    actor_cves = {}  # cve_id → set of actor names
    for doc in db.threat_actors.find(
        {"cves": {"$in": cve_ids}},
        {"name": 1, "cves": 1, "_id": 0},
    ):
        for cve in doc.get("cves", []):
            if cve in cve_ids:
                actor_cves.setdefault(cve, set()).add(doc["name"])

    # Report cross-refs
    report_cves = {}  # cve_id → count
    for doc in db.threat_reports.find(
        {"cves": {"$in": cve_ids}},
        {"cves": 1, "_id": 0},
    ):
        for cve in doc.get("cves", []):
            if cve in cve_ids:
                report_cves[cve] = report_cves.get(cve, 0) + 1

    updated = 0
    for cve_id in cve_ids:
        actors = sorted(actor_cves.get(cve_id, set()))
        rcount = report_cves.get(cve_id, 0)
        if not dry_run:
            cve_coll.update_one(
                {"cve_id": cve_id},
                {"$set": {"actor_names": actors, "report_count": rcount}},
            )
        updated += 1

    return updated


# ---------------------------------------------------------------------------
# MongoDB writes
# ---------------------------------------------------------------------------

def upsert_darkweb_sites(db, entities, dry_run=False):
    """Upsert darkweb entities into darkweb_sites collection."""
    coll = db["darkweb_sites"]
    upserted = 0
    modified = 0

    for entity in entities:
        doc = {
            **entity,
            "source": "deepdark-cti",
            "updated_at": datetime.now(timezone.utc),
        }
        if dry_run:
            upserted += 1
            continue

        result = coll.update_one(
            {"name": entity["name"], "type": entity["type"]},
            {"$set": doc},
            upsert=True,
        )
        if result.upserted_id:
            upserted += 1
        elif result.modified_count:
            modified += 1

    return upserted, modified


def upsert_cves(db, cves, dry_run=False):
    """Upsert CVEs into cves collection."""
    coll = db["cves"]
    upserted = 0
    modified = 0

    for cve in cves:
        doc = {
            **cve,
            "actor_names": [],
            "report_count": 0,
            "source": "deepdark-cti",
            "updated_at": datetime.now(timezone.utc),
        }
        if dry_run:
            upserted += 1
            continue

        # Preserve existing cross-refs during upsert
        result = coll.update_one(
            {"cve_id": cve["cve_id"]},
            {"$set": {
                "vendor": cve["vendor"],
                "vuln_type": cve["vuln_type"],
                "source": "deepdark-cti",
                "updated_at": datetime.now(timezone.utc),
            }, "$addToSet": {
                "poc_urls": {"$each": cve["poc_urls"]},
            }, "$setOnInsert": {
                "actor_names": [],
                "report_count": 0,
            }},
            upsert=True,
        )
        if result.upserted_id:
            upserted += 1
        elif result.modified_count:
            modified += 1

    return upserted, modified


def create_indexes(db):
    """Create indexes on darkweb_sites and cves collections."""
    print("\nCreating indexes...")

    # darkweb_sites
    dw = db["darkweb_sites"]
    for idx in [
        ({"keys": [("name", 1), ("type", 1)], "unique": True}),
        ({"keys": [("type", 1)]}),
        ({"keys": [("status", 1)]}),
        ({"keys": [("attack_types", 1)]}),
    ]:
        try:
            dw.create_index(idx["keys"], unique=idx.get("unique", False))
            fields = ", ".join(k for k, _ in idx["keys"])
            print(f"  [+] darkweb_sites.({fields})")
        except Exception as e:
            print(f"  [!] darkweb_sites index: {e}")

    # cves
    cv = db["cves"]
    for field, opts in [("cve_id", {"unique": True}), ("vendor", {}), ("vuln_type", {})]:
        try:
            cv.create_index(field, unique=opts.get("unique", False))
            print(f"  [+] cves.{field}")
        except Exception as e:
            print(f"  [!] cves.{field}: {e}")


# ---------------------------------------------------------------------------
# CLI: status, search, gangs, forums
# ---------------------------------------------------------------------------

def cmd_status(db):
    """Show dark web entity stats."""
    coll = db["darkweb_sites"]
    total = coll.estimated_document_count()
    if total == 0:
        print("No dark web entities yet. Run: just darkweb sync")
        return

    print("=== Dark Web Intel ===")
    print(f"Total entities:  {total:,}")
    print()

    # By type
    print("By type:")
    for r in coll.aggregate([
        {"$group": {
            "_id": "$type",
            "count": {"$sum": 1},
            "online": {"$sum": {"$cond": [{"$eq": ["$status", "ONLINE"]}, 1, 0]}},
        }},
        {"$sort": {"count": -1}},
    ]):
        print(f"  {r['_id']:<20} {r['count']:>5} total  {r['online']:>5} online")

    # Top attack types
    results = list(coll.aggregate([
        {"$unwind": "$attack_types"},
        {"$group": {"_id": "$attack_types", "count": {"$sum": 1}}},
        {"$sort": {"count": -1}},
        {"$limit": 10},
    ]))
    if results:
        print()
        print("Top attack types:")
        for r in results:
            print(f"  {r['count']:>5}x {r['_id']}")

    # Actor enrichment
    enriched = db.threat_actors.count_documents({"darkweb": {"$exists": True}})
    if enriched:
        print()
        print(f"Actors with dark web data: {enriched}")

    # CVEs
    cve_count = db.cves.estimated_document_count()
    if cve_count:
        print(f"Exploited CVEs:           {cve_count}")


def cmd_search(db, query):
    """Search dark web entities."""
    import re as _re
    pattern = _re.compile(query, _re.IGNORECASE)
    results = list(db.darkweb_sites.find(
        {"$or": [
            {"name": pattern},
            {"attack_types": pattern},
            {"onion_urls.url": pattern},
            {"clearnet_urls.url": pattern},
            {"telegram.url": pattern},
            {"twitter.url": pattern},
        ]},
        {"_id": 0, "source": 0, "updated_at": 0},
    ).sort("name", 1).limit(30))

    if not results:
        print(f"No dark web entities matching: {query}")
        return

    print(f"Found {len(results)} entit{'y' if len(results) == 1 else 'ies'} matching: {query}")
    print()
    for r in results:
        status = r.get("status", "?")
        etype = r.get("type", "?")
        print(f"  {r['name']} [{etype}] ({status})")
        for u in r.get("onion_urls", [])[:3]:
            print(f"    .onion: {u['url'][:70]}")
        for u in r.get("clearnet_urls", [])[:3]:
            print(f"    web:    {u['url'][:70]}")
        for u in r.get("telegram", [])[:2]:
            print(f"    tg:     {u['url']}")
        for u in r.get("twitter", [])[:2]:
            print(f"    x:      {u['url']}")
        attacks = r.get("attack_types", [])
        if attacks:
            print(f"    attacks: {', '.join(attacks)}")
        print()


def cmd_gangs(db, online_only=False):
    """List ransomware gangs."""
    query = {"type": "ransomware_gang"}
    if online_only:
        query["status"] = "ONLINE"

    results = list(db.darkweb_sites.find(
        query,
        {"name": 1, "status": 1, "onion_urls": 1, "telegram": 1, "_id": 0},
    ).sort("name", 1))

    if not results:
        print("No ransomware gangs found.")
        return

    label = "online " if online_only else ""
    print(f"=== {len(results)} {label}ransomware gangs ===")
    print()
    for r in results:
        status = r.get("status", "?")
        n_onion = len(r.get("onion_urls", []))
        n_tg = len(r.get("telegram", []))
        extras = []
        if n_onion:
            extras.append(f"{n_onion} .onion")
        if n_tg:
            extras.append(f"{n_tg} telegram")
        extra_str = f"  ({', '.join(extras)})" if extras else ""
        print(f"  {r['name']:<30} {status:<8}{extra_str}")


def cmd_forums(db, online_only=False):
    """List forums."""
    query = {"type": {"$in": ["forum", "market", "maas"]}}
    if online_only:
        query["status"] = "ONLINE"

    results = list(db.darkweb_sites.find(
        query,
        {"name": 1, "type": 1, "status": 1, "onion_urls": 1, "clearnet_urls": 1, "_id": 0},
    ).sort([("type", 1), ("name", 1)]))

    if not results:
        print("No forums/markets found.")
        return

    label = "online " if online_only else ""
    print(f"=== {len(results)} {label}forums/markets/MaaS ===")
    print()
    current_type = None
    for r in results:
        if r["type"] != current_type:
            current_type = r["type"]
            print(f"  --- {current_type} ---")
        n_urls = len(r.get("onion_urls", [])) + len(r.get("clearnet_urls", []))
        print(f"    {r['name']:<30} {r.get('status', '?'):<8} ({n_urls} URLs)")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="Sync dark web intel from deepdarkCTI into MongoDB"
    )
    parser.add_argument("action", nargs="?", default="sync",
                        choices=["sync", "status", "search", "gangs", "forums"],
                        help="Action to perform (default: sync)")
    parser.add_argument("query", nargs="?", default="",
                        help="Search query (for search action)")
    from config import MONGO_URI, MONGO_DB
    parser.add_argument("--mongo-uri", default=MONGO_URI)
    parser.add_argument("--db", default=MONGO_DB)
    parser.add_argument("--dry-run", action="store_true",
                        help="Parse and show stats without writing to MongoDB")
    parser.add_argument("--online", action="store_true",
                        help="Filter to online entities only (for gangs/forums)")
    args = parser.parse_args()

    client = MongoClient(args.mongo_uri)
    db = client[args.db]

    if args.action == "status":
        cmd_status(db)
        return
    elif args.action == "search":
        if not args.query:
            print("Usage: sync_darkweb.py search <query>")
            sys.exit(1)
        cmd_search(db, args.query)
        return
    elif args.action == "gangs":
        cmd_gangs(db, online_only=args.online)
        return
    elif args.action == "forums":
        cmd_forums(db, online_only=args.online)
        return

    # --- Sync ---
    print("=== deepdarkCTI Sync ===")
    print(f"MongoDB: {args.mongo_uri}/{args.db}")
    if args.dry_run:
        print("[DRY RUN]")
    start = time.time()

    # Step 1: Clone/pull repo
    if not ensure_repo():
        sys.exit(1)

    # Step 2: Parse all sources
    print("\nParsing markdown tables...")

    ransomware = parse_ransomware_gangs()
    print(f"  ransomware_gang.md:       {len(ransomware):>4} groups")

    telegram = parse_telegram_actors()
    print(f"  telegram_threat_actors.md: {len(telegram):>4} actors")

    twitter = parse_twitter_actors()
    print(f"  twitter_threat_actors.md:  {len(twitter):>4} actors")

    cves = parse_cves()
    print(f"  cve_most_exploited.md:     {len(cves):>4} CVEs")

    forums = parse_infrastructure(REPO_DIR / "forum.md", "forum")
    print(f"  forum.md:                  {len(forums):>4} forums")

    markets = parse_infrastructure(REPO_DIR / "markets.md", "market")
    print(f"  markets.md:                {len(markets):>4} markets")

    maas = parse_infrastructure(REPO_DIR / "maas.md", "maas")
    print(f"  maas.md:                   {len(maas):>4} MaaS platforms")

    # Collect all darkweb entities
    all_entities = (
        list(ransomware.values()) +
        list(telegram.values()) +
        list(twitter.values()) +
        list(forums.values()) +
        list(markets.values()) +
        list(maas.values())
    )
    print(f"\n  Total entities: {len(all_entities):,}")
    print(f"  Total CVEs:     {len(cves)}")

    if args.dry_run:
        # Show summary stats
        online = sum(1 for e in all_entities if e.get("status") == "ONLINE")
        print(f"  Online:         {online:,}")
        print(f"\n[DRY RUN] Would upsert {len(all_entities):,} entities and {len(cves)} CVEs")

        # Show actor enrichment preview
        lookup = build_actor_lookup(db)
        matches = 0
        for entity in all_entities:
            if entity["name"].strip().lower() in lookup:
                matches += 1
        print(f"  Would enrich {matches} existing threat actors with dark web data")
        return

    # Step 3: Upsert to MongoDB
    print("\nUpserting dark web entities...")
    site_new, site_mod = upsert_darkweb_sites(db, all_entities)
    print(f"  darkweb_sites: {site_new:,} new, {site_mod:,} updated")

    print("Upserting CVEs...")
    cve_new, cve_mod = upsert_cves(db, cves)
    print(f"  cves: {cve_new:,} new, {cve_mod:,} updated")

    # Step 4: Enrich actors
    print("Enriching threat actors...")
    matched, _ = enrich_actors(db, all_entities)
    print(f"  Matched {matched} actors with dark web data")

    # Step 5: Cross-reference CVEs
    print("Cross-referencing CVEs...")
    xref = crossref_cves(db)
    print(f"  Updated {xref} CVE cross-references")

    # Step 6: Create indexes
    create_indexes(db)

    elapsed = time.time() - start
    total_sites = db.darkweb_sites.estimated_document_count()
    total_cves = db.cves.estimated_document_count()

    print(f"\n{'='*60}")
    print(f"  SYNC COMPLETE")
    print(f"{'='*60}")
    print(f"  Dark web entities: {total_sites:,}")
    print(f"  Exploited CVEs:    {total_cves:,}")
    print(f"  Actors enriched:   {matched:,}")
    print(f"  Elapsed:           {elapsed:.0f}s")


if __name__ == "__main__":
    main()
