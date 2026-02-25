# watchpost — Threat Intel Database

Local threat intelligence database backed by MongoDB. Holds MISP feed data, structured threat reports extracted from vendor security blogs, merged threat actor catalogs, dark web intel, and exploited CVEs.

## Quick Start

```bash
just setup                    # install all prerequisites (first time only)
just db start                 # start local MongoDB
just status                   # dashboard: processes, DB stats, sync progress
just misp sync                # sync MISP feeds (default: since 2023-01-01)
just misp status              # show MISP event counts per feed
just reports sync             # fetch vendor blog RSS, extract threat intel via LLM
just reports status           # show threat report stats
just reports search "APT28"   # search reports by actor, TTP, malware, etc.
just actors sync              # download & merge threat actor catalogs
just actors search "APT28"    # search actor catalog by name, alias, country
just actors profile SE        # full threat profile for a region
just darkweb sync             # clone deepdarkCTI, parse all, update DB
just darkweb status           # dark web entity stats
just darkweb gangs --online   # list online ransomware gangs
just cves status              # exploited CVE stats
just cves show CVE-2024-21762 # full CVE detail with cross-refs
just db export                # full database dump (gzip compressed)
just db shell misp            # open mongosh on misp database
just db stop                  # stop MongoDB
```

## Architecture

```
justfile                  All commands via `just` (thin wrappers calling Python)
feeds.json                Master catalog of 88 known free MISP feeds
probe_feeds.py            Probes all feeds, writes report.md + results.json
sync_feeds.py             Downloads MISP-native feed events into MongoDB
misp_status.py            Per-feed stats: event counts, date ranges, last sync
misp_recent.py            Show recent events by publication date
db_status.py              MongoDB overview: all databases, sizes, doc counts
status_dashboard.py       Combined dashboard: collection stats, reports by source, actor stats
fetch_threat_reports.py   Fetches vendor blog RSS, extracts threat intel via Ollama LLM
reports_cli.py            Threat report queries: status, search, list
sync_actors.py            Downloads & merges threat actor catalogs from 5 open sources
actors_cli.py             Threat actor queries: status, search, show, list, profile
sync_darkweb.py           Clones deepdarkCTI repo, parses dark web intel into MongoDB
cves_cli.py               Exploited CVE queries: status, search, show
analyze_growth.py         Analyzes feed growth rates from manifest.json
ansible/setup.yml         Ansible playbook: installs MongoDB, Python, tools (no root needed)
```

### MongoDB (local, no auth)

- **Binary**: `~/bin/mongod` (8.0.4, installed from tarball — no root needed)
- **Shell**: `~/bin/mongosh` (2.3.8)
- **Data dir**: `./mongo-data/`
- **Port**: 127.0.0.1:27017
- **Databases**: `misp` (MISP feed events + threat reports)

### Collections (misp database)

| Collection       | Contents                                                                          | Indexed fields                                                                                                                                          |
|------------------|-----------------------------------------------------------------------------------|---------------------------------------------------------------------------------------------------------------------------------------------------------|
| `events`         | Full MISP event documents                                                         | `Event.uuid` (unique), `Event.date`, `Event.info`, `Event.Orgc.name`, `Event.Tag.name`, `Event.Attribute.{type,value,category}`, `_feed.{name,category}` |
| `attributes`     | Spillover attributes from events >16MB                                            | `_event_uuid`, `type`, `value`, `category`, `_feed`                                                                                                     |
| `threat_reports` | Structured threat intel from vendor blogs (12 RSS feeds)                          | `url` (unique), `source`, `published`, `actors.name`, `ttps.id`, `targeted_industries`, `targeted_regions`, `malware`                                   |
| `threat_actors`  | Canonical threat actor catalog merged from 5 open sources                         | `name` (unique), `aliases`, `country`, `mitre_id`, `sources`                                                                                            |
| `darkweb_sites`  | Dark web entities from deepdarkCTI (gangs, forums, markets, MaaS, Telegram actors) | `(name, type)` (unique), `type`, `status`, `attack_types`                                                                                              |
| `cves`           | Commonly exploited CVEs with PoC links and cross-references                       | `cve_id` (unique), `vendor`, `vuln_type`                                                                                                                |

### Event document structure

```
{
  "Event": {
    "uuid", "date", "info", "timestamp",
    "Orgc": {"name", "uuid"},
    "Tag": [{"name", "colour"}],
    "Attribute": [{"type", "value", "category", "to_ids", "comment"}],
    "Object": [{"name", "Attribute": [...]}]
  },
  "_feed": {"name", "provider", "category", "region", "synced_at"}
}
```

Events >16MB have `Event._attributes_split: true` and their attributes live in the `attributes` collection with `_event_uuid` as the link.

### Threat report document structure

```
{
  "url": "https://...",
  "title": "...",
  "source": "unit42",              // feed short name
  "published": "2026-02-12",
  "fetched_at": ISODate,
  "actors": [{"name": "...", "aliases": ["..."]}],
  "ttps": [{"id": "T1566.001", "name": "Spearphishing Attachment"}],
  "targeted_industries": ["Government", "Defense"],
  "targeted_regions": ["Southeast Asia"],
  "malware": ["PlugX"],
  "tools": ["Cobalt Strike"],
  "cves": ["CVE-2024-1234"],
  "campaign_name": "...",
  "summary": "2-3 sentence summary",
  "raw_text": "full article text (for re-processing)"
}
```

Extracted via Ollama from full article text. Posts with no threat actor intel have empty arrays.

### Threat actor document structure

```
{
  "name": "APT28",
  "aliases": ["Fancy Bear", "Sednit", ...],
  "country": "RU",
  "description": "...",
  "motivation": "Espionage",
  "targeted_sectors": ["Government", "Military"],
  "targeted_countries": ["United States", ...],
  "mitre_id": "G0007",
  "mitre_techniques": ["T1566.001", ...],
  "mitre_software": ["S0154", ...],
  "cves": ["CVE-2023-1234"],
  "refs": ["https://..."],
  "sources": ["misp-galaxy", "mitre-attack", ...],
  "updated_at": ISODate
}
```

Merged from 5 open sources via union-find on overlapping name/alias sets. Matched actors are enriched with a `darkweb` subdocument containing onion URLs, Telegram/Twitter channels, and attack types from deepdarkCTI.

### Dark web site document structure

```
{
  "name": "LockBit",
  "type": "ransomware_gang",  // ransomware_gang | telegram_actor | twitter_actor | forum | market | maas
  "onion_urls": [{"url": "http://lockbit...onion", "status": "ONLINE", "label": "Dark"}],
  "clearnet_urls": [{"url": "https://lockbit.cc", "status": "OFFLINE"}],
  "telegram": [{"url": "https://t.me/...", "status": "ONLINE"}],
  "twitter": [{"url": "https://x.com/lockbitsupp"}],
  "tox_ids": ["ABC123..."],
  "contacts": ["email@proton.me"],
  "attack_types": ["Ransomware"],
  "status": "ONLINE",
  "source": "deepdark-cti",
  "updated_at": ISODate
}
```

### CVE document structure

```
{
  "cve_id": "CVE-2024-21762",
  "vendor": "Fortinet",
  "vuln_type": "Remote Code Execution",
  "poc_urls": ["https://github.com/..."],
  "actor_names": ["APT28", "LockBit"],
  "report_count": 3,
  "source": "deepdark-cti",
  "updated_at": ISODate
}
```

Cross-referenced: `actor_names` populated from `threat_actors.cves`, `report_count` from `threat_reports.cves`.

## Ollama Configuration

Threat report extraction uses Ollama. Set `OLLAMA_SSH_HOST` if Ollama runs on a remote host:

```bash
export OLLAMA_SSH_HOST=myserver    # optional: SSH host where Ollama runs
just reports sync
```

If unset, Ollama is expected locally on port 11434.

## Python Environment

Uses `~/micromamba-base` (Python 3.12 + requests + pymongo). Installed automatically by `just setup`.

```bash
export PATH="$HOME/micromamba-base/bin:$PATH"
python3 sync_feeds.py --help
```

## Common Queries (misp database)

```javascript
// Threat actor search
db.events.find({"Event.info": /APT28|Lazarus|SideWinder/i}, {"Event.info":1, "Event.date":1}).sort({"Event.date":-1})

// Search for a specific IOC (IP, domain, hash)
db.events.find({"Event.Attribute.value": "evil.com"}, {"Event.info":1, "Event.date":1, "_feed.name":1})

// Also check oversized-event attributes
db.attributes.find({"value": "evil.com"}, {"_event_info":1, "_event_date":1, "type":1})

// Count IOC types
db.events.aggregate([{$unwind: "$Event.Attribute"}, {$group: {_id: "$Event.Attribute.type", n: {$sum:1}}}, {$sort: {n:-1}}])

// Top threat actors by report count
db.threat_reports.aggregate([{$unwind:"$actors"},{$group:{_id:"$actors.name",n:{$sum:1}}},{$sort:{n:-1}},{$limit:15}])

// Look up an actor by name or alias
db.threat_actors.findOne({$or: [{name: "APT28"}, {aliases: "APT28"}]})

// Online ransomware gangs
db.darkweb_sites.find({type: "ransomware_gang", status: "ONLINE"}, {name:1, onion_urls:1}).sort({name:1})

// Search CVEs by vendor
db.cves.find({vendor: /Fortinet/i}, {cve_id:1, vendor:1, vuln_type:1, actor_names:1})
```
