#!/usr/bin/env python3
"""Download and merge threat actor catalogs from 5 open sources into MongoDB.

Sources:
  - MISP Galaxy threat-actor cluster (~941 actors)
  - MITRE ATT&CK intrusion-set STIX data (~172 actors)
  - Malpedia actor API (~940 actors)
  - ThaiCERT ETDA Galaxy export (~504 actors)
  - GapMATRIX TTP index (~479 actors)

Actors are merged via union-find on overlapping name/alias sets, then upserted
into the misp.threat_actors collection with canonical names, countries, techniques,
and cross-references.
"""

import argparse
import re
import sys
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone

import requests
from pymongo import MongoClient

SOURCES = {
    "misp-galaxy": "https://raw.githubusercontent.com/MISP/misp-galaxy/main/clusters/threat-actor.json",
    "mitre-attack": "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json",
    "malpedia": "https://malpedia.caad.fkie.fraunhofer.de/api/get/actors",
    "thaicert": "https://apt.etda.or.th/cgi-bin/getmisp.cgi?o=g",
    "gapmatrix": "https://raw.githubusercontent.com/EssexRich/ThreatActors-TTPs/main/ttp-index.json",
}

# Priority order for picking canonical name and country
SOURCE_PRIORITY = ["misp-galaxy", "mitre-attack", "thaicert", "malpedia", "gapmatrix"]

HEADERS = {"User-Agent": "ThreatActorCatalog/1.0"}


def download_source(name, url, timeout=60):
    """Download and parse JSON from a source URL."""
    resp = requests.get(url, timeout=timeout, headers=HEADERS)
    resp.raise_for_status()
    size_mb = len(resp.content) / (1024 * 1024)
    data = resp.json()
    print(f"  Downloaded {name}: {size_mb:.1f} MB")
    return data


def normalize_name(name):
    """Lowercase, strip, collapse whitespace for matching."""
    return re.sub(r"\s+", " ", name.strip().lower())


def parse_misp_galaxy(data):
    """Parse MISP Galaxy threat-actor.json → list of actor dicts."""
    actors = []
    for v in data.get("values", []):
        meta = v.get("meta", {})
        aliases = list(set(
            meta.get("synonyms", []) +
            [v["value"]]  # include primary name as alias too
        ))
        country = (meta.get("country") or "").upper().strip() or None
        cfr = meta.get("cfr-type-of-incident", [])
        if isinstance(cfr, str):
            cfr = [cfr]
        actors.append({
            "name": v["value"],
            "aliases": aliases,
            "country": country,
            "description": v.get("description", ""),
            "motivation": ", ".join(cfr) or None,
            "targeted_sectors": meta.get("cfr-target-category", []),
            "targeted_countries": meta.get("cfr-suspected-victims", []),
            "mitre_id": None,
            "mitre_techniques": [],
            "mitre_software": [],
            "cves": [],
            "refs": (meta.get("refs") or [])[:50],
            "source": "misp-galaxy",
        })
    return actors


def parse_mitre_attack(data):
    """Parse MITRE ATT&CK STIX bundle → list of actor dicts with techniques/software."""
    objects = data.get("objects", [])

    # Index intrusion-sets by ID
    groups = {}
    for obj in objects:
        if obj.get("type") == "intrusion-set" and not obj.get("revoked"):
            groups[obj["id"]] = obj

    # Index tools/malware by ID
    software = {}
    for obj in objects:
        if obj.get("type") in ("tool", "malware") and not obj.get("revoked"):
            software[obj["id"]] = obj

    # Index attack-patterns by ID
    techniques = {}
    for obj in objects:
        if obj.get("type") == "attack-pattern" and not obj.get("revoked"):
            ext = obj.get("external_references", [])
            mitre_id = None
            for ref in ext:
                if ref.get("source_name") == "mitre-attack":
                    mitre_id = ref.get("external_id")
                    break
            if mitre_id:
                techniques[obj["id"]] = mitre_id

    # Resolve relationships: group → techniques, group → software
    group_techniques = {}
    group_software = {}
    for obj in objects:
        if obj.get("type") == "relationship" and not obj.get("revoked"):
            src = obj.get("source_ref", "")
            tgt = obj.get("target_ref", "")
            rel = obj.get("relationship_type", "")
            if rel == "uses" and src in groups:
                if tgt in techniques:
                    group_techniques.setdefault(src, []).append(techniques[tgt])
                elif tgt in software:
                    sw = software[tgt]
                    ext = sw.get("external_references", [])
                    sw_id = None
                    for ref in ext:
                        if ref.get("source_name") == "mitre-attack":
                            sw_id = ref.get("external_id")
                            break
                    if sw_id:
                        group_software.setdefault(src, []).append(sw_id)

    actors = []
    for gid, g in groups.items():
        ext = g.get("external_references", [])
        mitre_id = None
        refs = []
        for ref in ext:
            if ref.get("source_name") == "mitre-attack":
                mitre_id = ref.get("external_id")
            if ref.get("url"):
                refs.append(ref["url"])

        aliases = list(set(
            g.get("aliases", []) +
            [g["name"]]
        ))

        actors.append({
            "name": g["name"],
            "aliases": aliases,
            "country": None,  # MITRE doesn't attribute countries
            "description": g.get("description", ""),
            "motivation": None,
            "targeted_sectors": [],
            "targeted_countries": [],
            "mitre_id": mitre_id,
            "mitre_techniques": sorted(set(group_techniques.get(gid, []))),
            "mitre_software": sorted(set(group_software.get(gid, []))),
            "cves": [],
            "refs": refs[:50],
            "source": "mitre-attack",
        })
    return actors


def parse_malpedia(data):
    """Parse Malpedia actor dict → list of actor dicts."""
    actors = []
    for actor_id, info in data.items():
        name = info.get("value") or info.get("common_name") or actor_id
        meta = info.get("meta", {}) if isinstance(info, dict) else {}

        # Malpedia uses different structures; handle both
        if isinstance(info, dict):
            aliases = list(set(
                (info.get("synonyms") or meta.get("synonyms", [])) +
                [name]
            ))
            country = (info.get("country") or meta.get("country") or "").upper().strip() or None
            desc = info.get("description") or meta.get("description", "")
            refs = (info.get("refs") or meta.get("refs") or info.get("urls", []))[:50]
        else:
            aliases = [name]
            country = None
            desc = ""
            refs = []

        actors.append({
            "name": name,
            "aliases": aliases,
            "country": country,
            "description": desc if isinstance(desc, str) else "",
            "motivation": None,
            "targeted_sectors": [],
            "targeted_countries": [],
            "mitre_id": None,
            "mitre_techniques": [],
            "mitre_software": [],
            "cves": [],
            "refs": refs,
            "source": "malpedia",
        })
    return actors


def parse_thaicert(data):
    """Parse ThaiCERT ETDA Galaxy export (same format as MISP Galaxy).

    ThaiCERT sometimes uses comma-separated primary names like
    "APT 29, Cozy Bear, The Dukes" — split these into name + extra aliases.
    """
    actors = []
    values = data.get("values", [])
    for v in values:
        meta = v.get("meta", {})
        raw_name = v["value"]
        # Split comma-separated primary names (ThaiCERT convention)
        name_parts = [p.strip() for p in raw_name.split(",") if p.strip()]
        name = name_parts[0] if name_parts else raw_name
        extra_aliases = name_parts[1:] if len(name_parts) > 1 else []
        aliases = list(set(
            meta.get("synonyms", []) +
            [name] + extra_aliases
        ))
        country = (meta.get("country") or "").upper().strip() or None
        actors.append({
            "name": name,
            "aliases": aliases,
            "country": country,
            "description": v.get("description", ""),
            "motivation": None,
            "targeted_sectors": meta.get("cfr-target-category", []),
            "targeted_countries": meta.get("cfr-suspected-victims", []),
            "mitre_id": None,
            "mitre_techniques": [],
            "mitre_software": [],
            "cves": [],
            "refs": (meta.get("refs") or [])[:50],
            "source": "thaicert",
        })
    return actors


def parse_gapmatrix(data):
    """Parse GapMATRIX ttp-index.json → list of actor dicts."""
    actors = []
    for entry in data.get("actors", data if isinstance(data, list) else []):
        if not isinstance(entry, dict):
            continue
        name = entry.get("actor") or entry.get("name", "")
        if not name:
            continue
        techniques = []
        cves = []
        for t in entry.get("techniques", entry.get("ttps", [])):
            if isinstance(t, str):
                techniques.append(t)
            elif isinstance(t, dict):
                tid = t.get("technique_id") or t.get("id", "")
                if tid:
                    techniques.append(tid)
        for c in entry.get("cves", []):
            if isinstance(c, str):
                cves.append(c)

        actors.append({
            "name": name,
            "aliases": [name],
            "country": None,
            "description": "",
            "motivation": None,
            "targeted_sectors": [],
            "targeted_countries": [],
            "mitre_id": None,
            "mitre_techniques": sorted(set(techniques)),
            "mitre_software": [],
            "cves": cves,
            "refs": [],
            "source": "gapmatrix",
        })
    return actors


PARSERS = {
    "misp-galaxy": parse_misp_galaxy,
    "mitre-attack": parse_mitre_attack,
    "malpedia": parse_malpedia,
    "thaicert": parse_thaicert,
    "gapmatrix": parse_gapmatrix,
}


class UnionFind:
    """Union-find for merging actors with overlapping name/alias sets."""

    def __init__(self):
        self.parent = {}
        self.rank = {}

    def find(self, x):
        if x not in self.parent:
            self.parent[x] = x
            self.rank[x] = 0
        if self.parent[x] != x:
            self.parent[x] = self.find(self.parent[x])
        return self.parent[x]

    def union(self, x, y):
        rx, ry = self.find(x), self.find(y)
        if rx == ry:
            return
        if self.rank[rx] < self.rank[ry]:
            rx, ry = ry, rx
        self.parent[ry] = rx
        if self.rank[rx] == self.rank[ry]:
            self.rank[rx] += 1


def merge_actors(all_actors):
    """Merge actors from all sources using two-phase union-find.

    Phase 1: Merge actors that share a primary name (handles same actor across sources).
    Phase 2: Merge on aliases, but skip aliases that map to 2+ Phase-1 groups
             (e.g. "Grizzly Steppe" shared by APT28 and APT29 groups).

    Returns list of merged actor dicts ready for MongoDB.
    """
    uf = UnionFind()

    # Phase 1: merge on primary names
    primary_to_indices = {}  # normalized primary name → list of actor indices
    for i, actor in enumerate(all_actors):
        p = normalize_name(actor["name"])
        primary_to_indices.setdefault(p, []).append(i)

    # Union actors that share a primary name
    for p, indices in primary_to_indices.items():
        for j in range(1, len(indices)):
            uf.union(indices[0], indices[j])

    # Phase 2: build alias → set of Phase-1 group roots
    alias_to_groups = {}  # normalized alias → set of uf roots
    for i, actor in enumerate(all_actors):
        root = uf.find(i)
        for alias in actor.get("aliases", []):
            n = normalize_name(alias)
            if n and len(n) > 1:
                alias_to_groups.setdefault(n, set()).add(root)

    # Also add primary names as aliases for cross-matching
    for i, actor in enumerate(all_actors):
        root = uf.find(i)
        n = normalize_name(actor["name"])
        alias_to_groups.setdefault(n, set()).add(root)

    # Count shared aliases between each pair of Phase-1 groups.
    # Only merge groups that share 2+ aliases (single shared alias is often
    # ambiguous, e.g. "Andariel" shared by Lazarus Group and Silent Chollima,
    # or "Grizzly Steppe" shared by APT28 and APT29).
    pair_shared = Counter()  # (min_root, max_root) → count of shared aliases
    for alias, groups in alias_to_groups.items():
        resolved = sorted(set(uf.find(g) for g in groups))
        if len(resolved) < 2:
            continue
        for a in range(len(resolved)):
            for b in range(a + 1, len(resolved)):
                pair_shared[(resolved[a], resolved[b])] += 1

    # Merge pairs with 2+ shared aliases
    merged_pairs = 0
    for (g1, g2), count in pair_shared.items():
        if count >= 2:
            uf.union(g1, g2)
            merged_pairs += 1

    skipped_pairs = sum(1 for c in pair_shared.values() if c < 2)
    if skipped_pairs:
        print(f"  Skipped {skipped_pairs} group pairs with only 1 shared alias")

    # Group actors by their final root
    groups = {}
    for i in range(len(all_actors)):
        root = uf.find(i)
        groups.setdefault(root, []).append(i)

    # Merge each group
    merged = []
    for root, indices in groups.items():
        group_actors = [all_actors[i] for i in indices]

        # Sort by source priority for picking canonical name/country
        def source_order(a):
            try:
                return SOURCE_PRIORITY.index(a["source"])
            except ValueError:
                return len(SOURCE_PRIORITY)

        group_actors.sort(key=source_order)

        # Pick canonical name (first non-empty from priority-ordered sources)
        name = group_actors[0]["name"]

        # Collect all aliases (union)
        all_aliases = set()
        for a in group_actors:
            all_aliases.add(a["name"])
            for alias in a.get("aliases", []):
                if alias and len(alias.strip()) > 1:
                    all_aliases.add(alias.strip())
        # Remove the canonical name from aliases
        all_aliases.discard(name)

        # Country: first non-null from priority order
        country = None
        for a in group_actors:
            if a.get("country"):
                country = a["country"]
                break

        # Description: longest
        description = max(
            (a.get("description") or "" for a in group_actors),
            key=len
        )

        # Motivation: first non-null
        motivation = None
        for a in group_actors:
            if a.get("motivation"):
                motivation = a["motivation"]
                break

        # Union sets
        targeted_sectors = sorted(set(
            s for a in group_actors for s in a.get("targeted_sectors", []) if s
        ))
        targeted_countries = sorted(set(
            c for a in group_actors for c in a.get("targeted_countries", []) if c
        ))
        mitre_techniques = sorted(set(
            t for a in group_actors for t in a.get("mitre_techniques", []) if t
        ))
        mitre_software = sorted(set(
            s for a in group_actors for s in a.get("mitre_software", []) if s
        ))
        cves = sorted(set(
            c for a in group_actors for c in a.get("cves", []) if c
        ))

        # MITRE ID: first non-null
        mitre_id = None
        for a in group_actors:
            if a.get("mitre_id"):
                mitre_id = a["mitre_id"]
                break

        # Refs: union, capped at 50
        refs = []
        seen_refs = set()
        for a in group_actors:
            for ref in a.get("refs", []):
                if ref and ref not in seen_refs:
                    seen_refs.add(ref)
                    refs.append(ref)
                    if len(refs) >= 50:
                        break
            if len(refs) >= 50:
                break

        # Sources
        sources = sorted(set(a["source"] for a in group_actors))

        merged.append({
            "name": name,
            "aliases": sorted(all_aliases),
            "country": country,
            "description": description,
            "motivation": motivation,
            "targeted_sectors": targeted_sectors,
            "targeted_countries": targeted_countries,
            "mitre_id": mitre_id,
            "mitre_techniques": mitre_techniques,
            "mitre_software": mitre_software,
            "cves": cves,
            "refs": refs,
            "sources": sources,
            "updated_at": datetime.now(timezone.utc),
        })

    return merged


def sync_mitre_catalog(db, stix_data):
    """Extract techniques and software from MITRE STIX bundle into mitre_catalog."""
    objects = stix_data.get("objects", [])
    docs = []

    for obj in objects:
        otype = obj.get("type")
        if otype not in ("attack-pattern", "tool", "malware") or obj.get("revoked"):
            continue

        ext = obj.get("external_references", [])
        mitre_id = None
        url = None
        for ref in ext:
            if ref.get("source_name") == "mitre-attack":
                mitre_id = ref.get("external_id")
                url = ref.get("url")
                break
        if not mitre_id:
            continue

        if otype == "attack-pattern":
            category = "technique"
        else:
            category = otype  # "tool" or "malware"

        # Extract tactic (kill chain phase) for techniques
        tactics = []
        for kc in obj.get("kill_chain_phases", []):
            if kc.get("kill_chain_name") == "mitre-attack":
                tactics.append(kc["phase_name"])

        # Extract platforms
        platforms = obj.get("x_mitre_platforms", [])

        docs.append({
            "mitre_id": mitre_id,
            "name": obj["name"],
            "category": category,
            "description": (obj.get("description") or "")[:500],
            "tactics": tactics,
            "platforms": platforms,
            "url": url,
            "deprecated": obj.get("x_mitre_deprecated", False),
        })

    if not docs:
        return

    coll = db["mitre_catalog"]
    coll.delete_many({})
    coll.insert_many(docs)
    coll.create_index("mitre_id", unique=True)
    coll.create_index("category")

    by_cat = {}
    for d in docs:
        by_cat[d["category"]] = by_cat.get(d["category"], 0) + 1
    print(f"\nMITRE catalog: {len(docs)} entries synced")
    for cat, n in sorted(by_cat.items()):
        print(f"  {cat}: {n}")


def create_indexes(db):
    """Create indexes on the threat_actors collection."""
    coll = db["threat_actors"]
    indexes = [
        ("name", {"unique": True}),
        ("aliases", {}),
        ("country", {}),
        ("mitre_id", {}),
        ("sources", {}),
    ]
    print("\nCreating indexes on 'threat_actors'...")
    for field, opts in indexes:
        try:
            if opts.get("unique"):
                coll.create_index(field, unique=True)
            else:
                coll.create_index(field)
            print(f"  [+] threat_actors.{field}")
        except Exception as e:
            print(f"  [!] threat_actors.{field}: {e}")


def main():
    parser = argparse.ArgumentParser(
        description="Download and merge threat actor catalogs from 5 open sources into MongoDB"
    )
    parser.add_argument("--mongo-uri", default="mongodb://127.0.0.1:27017",
                        help="MongoDB connection URI (default: mongodb://127.0.0.1:27017)")
    parser.add_argument("--db", default="misp",
                        help="MongoDB database name (default: misp)")
    parser.add_argument("--dry-run", action="store_true",
                        help="Download and merge but don't write to MongoDB")
    parser.add_argument("--sources", nargs="*", default=None,
                        help=f"Sources to sync (default: all). Options: {', '.join(SOURCES.keys())}")
    parser.add_argument("--reindex", action="store_true",
                        help="Only recreate indexes, don't download")
    parser.add_argument("--timeout", type=int, default=60,
                        help="HTTP timeout per source in seconds (default: 60)")
    args = parser.parse_args()

    client = MongoClient(args.mongo_uri)
    db = client[args.db]

    if args.reindex:
        create_indexes(db)
        return

    # Select sources
    source_names = args.sources or list(SOURCES.keys())
    invalid = [s for s in source_names if s not in SOURCES]
    if invalid:
        print(f"Unknown sources: {', '.join(invalid)}", file=sys.stderr)
        print(f"Available: {', '.join(SOURCES.keys())}", file=sys.stderr)
        sys.exit(1)

    print(f"Syncing threat actor catalog from {len(source_names)} sources")
    print(f"MongoDB: {args.mongo_uri}/{args.db}")
    start = time.time()

    # Download all sources in parallel (MITRE ATT&CK is ~48MB, dominates serial time)
    all_actors = []
    source_counts = {}
    raw_data = {}

    def _download(name):
        url = SOURCES[name]
        return name, download_source(name, url, timeout=args.timeout)

    with ThreadPoolExecutor(max_workers=len(source_names)) as executor:
        futures = {executor.submit(_download, name): name for name in source_names}
        for future in as_completed(futures):
            name = futures[future]
            try:
                name, data = future.result()
                raw_data[name] = data
            except Exception as e:
                print(f"  {name}: ERROR: {e}")
                source_counts[name] = 0

    # Parse sequentially (fast, needs consistent output order)
    for name in source_names:
        if name not in raw_data:
            continue
        try:
            actors = PARSERS[name](raw_data[name])
            source_counts[name] = len(actors)
            all_actors.extend(actors)
            print(f"  {name}: {len(actors):,} actors")
        except Exception as e:
            print(f"  {name}: parse ERROR: {e}")
            source_counts[name] = 0

    print(f"\nTotal raw actors: {len(all_actors):,}")

    # Merge
    print("Merging on overlapping names/aliases...")
    merged = merge_actors(all_actors)
    with_country = sum(1 for a in merged if a.get("country"))
    with_mitre = sum(1 for a in merged if a.get("mitre_id"))
    print(f"  Merged: {len(merged):,} canonical actors")
    print(f"  With country: {with_country:,}")
    print(f"  With MITRE ID: {with_mitre:,}")

    if args.dry_run:
        print(f"\n[DRY RUN] Would upsert {len(merged):,} actors to threat_actors collection")
        # Show top countries
        countries = {}
        for a in merged:
            if a.get("country"):
                countries[a["country"]] = countries.get(a["country"], 0) + 1
        if countries:
            print("\nTop countries:")
            for c, n in sorted(countries.items(), key=lambda x: -x[1])[:15]:
                print(f"  {c}: {n}")
        return

    # Upsert to MongoDB
    coll = db["threat_actors"]
    print(f"\nUpserting {len(merged):,} actors to threat_actors...")
    upserted = 0
    modified = 0
    for actor in merged:
        result = coll.update_one(
            {"name": actor["name"]},
            {"$set": actor},
            upsert=True,
        )
        if result.upserted_id:
            upserted += 1
        elif result.modified_count:
            modified += 1

    # Remove actors no longer in any source (stale entries)
    current_names = set(a["name"] for a in merged)
    stale = coll.count_documents({"name": {"$nin": list(current_names)}})
    if stale:
        coll.delete_many({"name": {"$nin": list(current_names)}})
        print(f"  Removed {stale} stale actors")

    create_indexes(db)

    # Sync MITRE technique/software catalog if MITRE data was downloaded
    if "mitre-attack" in raw_data:
        sync_mitre_catalog(db, raw_data["mitre-attack"])

    elapsed = time.time() - start
    total = coll.count_documents({})
    print(f"\n{'='*60}")
    print(f"  SYNC COMPLETE")
    print(f"{'='*60}")
    print(f"  Upserted:      {upserted:,} new, {modified:,} updated")
    print(f"  Total in DB:   {total:,} actors")
    print(f"  With country:  {with_country:,}")
    print(f"  With MITRE ID: {with_mitre:,}")
    print(f"  Elapsed:       {elapsed:.0f}s")
    print()
    print("Source coverage:")
    for name in source_names:
        print(f"  {name:<16} {source_counts.get(name, 0):>6,} raw actors")


if __name__ == "__main__":
    main()
