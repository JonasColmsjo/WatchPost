# Threat Intel Database

Local threat intelligence database backed by MongoDB. Holds MISP feed data and structured threat reports extracted from vendor security blogs.

## Quick Start

```bash
just setup                    # install all prerequisites (first time only)
just db start                 # start local MongoDB
just status                   # dashboard: processes, DB stats, sync progress
just status misp              # show MISP event counts per feed
just status cves              # exploited CVE stats
just sync                     # sync all data sources (misp, reports, actors, darkweb)
just sync misp                # sync MISP feeds only
just sync reports             # fetch vendor blog RSS, extract threat intel via LLM
just sync actors              # download & merge threat actor catalogs
just sync darkweb             # clone deepdarkCTI, parse all, update DB
just search reports "APT28"   # search reports by actor, TTP, malware, etc.
just search actors "APT28"    # search actor catalog by name, alias, country
just search darkweb "LockBit" # search dark web by name, URL, attack type
just search cves "Fortinet"   # search CVEs by ID, vendor, type
just show actors profile SE   # full threat profile for a region
just show darkweb gangs --online  # list online ransomware gangs
just show cves CVE-2024-21762    # full CVE detail with cross-refs
just report banking europe    # generate sector/region threat report via LLM
just report banking europe --data-only  # extract data only (skip LLM)
just db export                # full database dump (gzip compressed)
just db shell misp            # open mongosh on misp database
just db stop                  # stop MongoDB
```

## Architecture

```
justfile                  All commands via `just` (thin wrappers calling Python)
config.py                 Shared configuration: reads env vars, exports get_db()/get_client()
.env.example              Documents all configurable environment variables
README.md                 Public-facing documentation for GitHub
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
extract_report_data.py    Extracts sector/region data from all collections for LLM report
PROMPT-sector-report.md   Prompt template for claude -p threat report generation
analyze_growth.py         Analyzes feed growth rates from manifest.json
ansible/setup.yml         Ansible playbook: installs MongoDB, Python, tools (no root needed)
```

### MongoDB (local, no auth)

- **Binary**: `~/bin/mongod` (8.0.4, installed from tarball — no root needed)
- **Shell**: `~/bin/mongosh` (2.3.8)
- **Data dir**: `./mongo-data/` (~1.8 GB)
- **Port**: 127.0.0.1:27017
- **Databases**: `misp` (MISP feed events + threat reports)

### Collections (misp database)

| Collection | Contents | Indexed fields |
|------------|----------|----------------|
| `events` | Full MISP event documents (3,606 events) | `Event.uuid` (unique), `Event.date`, `Event.info`, `Event.Orgc.name`, `Event.Tag.name`, `Event.Attribute.{type,value,category}`, `_feed.{name,category}` |
| `attributes` | Spillover attributes from events >16MB | `_event_uuid`, `type`, `value`, `category`, `_feed` |
| `threat_reports` | Structured threat intel from vendor blogs (12 RSS feeds) | `url` (unique), `source`, `published`, `actors.name`, `ttps.id`, `targeted_industries`, `targeted_regions`, `malware` |
| `threat_actors` | Canonical threat actor catalog merged from 5 open sources | `name` (unique), `aliases`, `country`, `mitre_id`, `sources` |
| `darkweb_sites` | Dark web entities from deepdarkCTI (gangs, forums, markets, MaaS, Telegram actors) | `(name, type)` (unique), `type`, `status`, `attack_types` |
| `cves` | Commonly exploited CVEs with PoC links and cross-references | `cve_id` (unique), `vendor`, `vuln_type` |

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

Extracted via Ollama (qwen3:8b on loq) from full article text. Posts with no threat actor intel have empty arrays.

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

Merged from 5 open sources via union-find on overlapping name/alias sets. Country codes enriched into `reports_cli.py` narrative. Matched actors are enriched with a `darkweb` subdocument containing onion URLs, Telegram/Twitter channels, and attack types from deepdarkCTI.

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

## deepdarkCTI Integration

Dark web operational intelligence from [deepdarkCTI](https://github.com/fastfire/deepdarkCTI) (daily-updated). Repo cloned to `.deepdarkcti/` (gitignored).

| File | Entities | What |
|------|----------|------|
| `ransomware_gang.md` | ~446 groups | Onion URLs, status, Telegram/Twitter/Tox channels |
| `telegram_threat_actors.md` | ~694 actors | Telegram channels, attack types |
| `twitter_threat_actors.md` | ~38 actors | X/Twitter URLs |
| `cve_most_exploited.md` | ~93 CVEs | Vendor, vuln type, PoC URLs |
| `forum.md` | ~296 forums | Dark web forums with URLs and status |
| `markets.md` | ~193 markets | Dark web markets |
| `maas.md` | ~10 MaaS | Malware-as-a-Service platforms |

## Synced Feeds (5 MISP-native feeds)

| Feed | Provider | Events | Region | Best for |
|------|----------|-------:|--------|----------|
| CIRCL OSINT Feed | CIRCL | ~138 | Luxembourg | Curated APT/campaign analysis, threat actor attribution |
| Botvrij.eu | CUDESO | ~129 | Netherlands | European threat intel, campaign events |
| Threatfox (MISP) | abuse.ch | ~1,128 | Switzerland | Malware family IOCs (Cobalt Strike, Emotet, etc.) |
| MalwareBazaar (MISP) | abuse.ch | ~1,122 | Switzerland | Malware samples by family |
| URLhaus (MISP) | abuse.ch | ~1,091 | Switzerland | Malware distribution URLs |

Data synced since 2023-01-01. Abuse.ch feeds produce ~1 event/day. CIRCL/Botvrij publish irregularly (~3-5/month).

## RSS Threat Report Feeds (12 vendor blogs)

| Feed | Vendor | Focus |
|------|--------|-------|
| google-mandiant | Google/Mandiant | APT campaigns, nation-state actors |
| microsoft-ti | Microsoft | Threat intelligence, actor tracking |
| crowdstrike | CrowdStrike | Adversary intel, campaign analysis |
| talos | Cisco Talos | Malware analysis, vulnerability research |
| eset | ESET | APT research, malware families |
| kaspersky | Kaspersky | Securelist threat research |
| sentinelone | SentinelOne | Labs research, threat analysis |
| unit42 | Palo Alto | Threat briefs, campaign tracking |
| recorded-future | Recorded Future | Threat intelligence reports |
| trendmicro | Trend Micro | Research blog, campaign analysis |
| sophos | Sophos | Threat research blog |
| checkpoint | Check Point | CPR threat research |

Articles fetched via RSS, text extracted with trafilatura, intel extracted with Ollama qwen3:8b on loq (via SSH).

## Threat Actor Catalog (5 open sources)

| Source | URL | Actors | Key fields |
|--------|-----|-------:|------------|
| MISP Galaxy | github.com/MISP/misp-galaxy | ~941 | country, aliases, motivation, targets |
| MITRE ATT&CK | github.com/mitre-attack/attack-stix-data | ~172 | aliases, techniques, software |
| Malpedia | malpedia.caad.fkie.fraunhofer.de | ~940 | country, aliases |
| ThaiCERT ETDA | apt.etda.or.th | ~504 | independent attribution |
| GapMATRIX | github.com/EssexRich/ThreatActors-TTPs | ~479 | techniques, CVEs per actor |

Actors merged via union-find on overlapping names/aliases. Priority: Galaxy > MITRE > ThaiCERT > Malpedia > GapMATRIX for canonical name and country.

## Justfile Targets

```bash
# Setup & status
just setup                                   # Install all prerequisites via Ansible
just setup --check                           # Dry run (show what would change)
just status                                  # Dashboard: processes, DB stats, sync progress
just status misp                             # Per-feed stats: events, date range, last sync
just status reports                          # Report collection stats + top actors
just status actors                           # Actor catalog stats
just status darkweb                          # Dark web entity stats
just status cves                             # CVE stats: total, top vendors, types

# MongoDB server
just db start                                # Start local mongod
just db stop                                 # Stop mongod
just db status                               # Show all databases with sizes
just db shell misp                           # Open mongosh on misp db
just db export                               # Full database dump (gzip compressed)
just db restore <dir>                        # Restore from a previous export

# Sync data sources (starts DB if needed)
just sync                                    # Sync all sources (misp, reports, actors, darkweb)
just sync all                                # Same as above (explicit)
just sync misp [--since DATE] [--dry-run]    # Sync MISP feeds
just sync reports [--feeds f1 f2 ...]        # Fetch vendor blog RSS, extract via LLM
just sync actors [--sources s1 s2 ...]       # Download & merge threat actor catalogs
just sync darkweb [--dry-run]                # Clone deepdarkCTI, parse all

# Search across all data sources
just search misp "APT28"                     # Search MISP events by keyword
just search misp "KRVTZ 2026-02-05"          # Search by keyword + date
just search reports "APT28"                  # Search reports by actor, TTP, malware, CVE
just search reports "Stockholm" --text       # Full-text search (includes article body)
just search actors "APT28"                   # Search actors by name, alias, country, MITRE ID
just search darkweb "LockBit"                # Search dark web by name, URL, attack type
just search cves "Fortinet"                  # Search CVEs by ID, vendor, type

# Show/browse details
just show misp 3                             # Show event #3 from recent listing
just show misp recent 7d                     # Events published in the last 7 days
just show misp recent 2w                     # Events published in the last 2 weeks
just show misp recent 1m                     # Events published in the last month
just show misp probe [--timeout 10]          # Probe all 88 feeds, write report.md
just show reports list                       # List 20 most recent reports
just show actors "APT28"                     # Full detail view for one actor
just show actors list origin                 # List actors grouped by origin country
just show actors list origin SE              # List actors originating from SE
just show actors list region DE              # List actors targeting DE (Germany)
just show actors list industry               # List actors grouped by targeted industry
just show actors profile SE                  # Full threat profile for a region
just show darkweb gangs                      # List ransomware gangs
just show darkweb gangs --online             # List online ransomware gangs only
just show darkweb forums                     # List forums, markets, MaaS
just show darkweb forums --online            # List online forums/markets only
just show cves CVE-2024-21762                # Full CVE detail with actor/report cross-refs

# Threat reports (sector/region → LLM-generated markdown)
just report banking europe                   # Full pipeline: extract data → claude -p → markdown
just report banking europe --data-only       # Extract data only (print to stdout, skip LLM)
```

## Common Queries (misp database)

```javascript
// Threat actor search
db.events.find({"Event.info": /APT28|Lazarus|SideWinder/i}, {"Event.info":1, "Event.date":1}).sort({"Event.date":-1})

// Search for a specific IOC (IP, domain, hash)
db.events.find({"Event.Attribute.value": "evil.com"}, {"Event.info":1, "Event.date":1, "_feed.name":1})

// Also check oversized-event attributes
db.attributes.find({"value": "evil.com"}, {"_event_info":1, "_event_date":1, "type":1})

// IOCs from a specific feed this month
db.events.find({"_feed.name": "Threatfox (MISP)", "Event.date": {$gte: "2026-02-01"}}, {"Event.info":1})

// Count IOC types
db.events.aggregate([{$unwind: "$Event.Attribute"}, {$group: {_id: "$Event.Attribute.type", n: {$sum:1}}}, {$sort: {n:-1}}])

// Events with specific tags
db.events.find({"Event.Tag.name": /threat-actor/i}, {"Event.info":1, "Event.date":1})

// --- Threat Reports ---

// Search for an actor across reports
db.threat_reports.find({"actors.name": /APT28/i}, {title:1, source:1, published:1, summary:1}).sort({published:-1})

// Reports targeting a specific industry
db.threat_reports.find({targeted_industries: "Government"}, {title:1, source:1, published:1, "actors.name":1})

// Top threat actors by report count
db.threat_reports.aggregate([{$unwind:"$actors"},{$group:{_id:"$actors.name",n:{$sum:1}}},{$sort:{n:-1}},{$limit:15}])

// Reports mentioning a specific malware family
db.threat_reports.find({malware: /Cobalt Strike/i}, {title:1, source:1, published:1, "actors.name":1})

// Reports with specific CVE
db.threat_reports.find({cves: "CVE-2024-1234"}, {title:1, source:1, published:1, summary:1})

// --- Threat Actor Catalog ---

// Look up an actor by name or alias
db.threat_actors.findOne({$or: [{name: "APT28"}, {aliases: "APT28"}]})

// Actors from a specific country
db.threat_actors.find({country: "RU"}, {name:1, aliases:1, mitre_id:1}).sort({name:1})

// Actors with a specific MITRE technique
db.threat_actors.find({mitre_techniques: "T1566.001"}, {name:1, country:1, mitre_id:1})

// Top countries by actor count
db.threat_actors.aggregate([{$match:{country:{$ne:null}}},{$group:{_id:"$country",n:{$sum:1}}},{$sort:{n:-1}},{$limit:15}])

// Actors with most MITRE techniques mapped
db.threat_actors.aggregate([{$project:{name:1,count:{$size:"$mitre_techniques"}}},{$sort:{count:-1}},{$limit:15}])

// --- Dark Web Sites ---

// Online ransomware gangs
db.darkweb_sites.find({type: "ransomware_gang", status: "ONLINE"}, {name:1, onion_urls:1}).sort({name:1})

// Search dark web entities
db.darkweb_sites.find({name: /LockBit/i}, {name:1, type:1, status:1, onion_urls:1})

// Entity counts by type
db.darkweb_sites.aggregate([{$group:{_id:"$type",n:{$sum:1},online:{$sum:{$cond:[{$eq:["$status","ONLINE"]},1,0]}}}},{$sort:{n:-1}}])

// Actors with dark web enrichment
db.threat_actors.find({"darkweb": {$exists: true}}, {name:1, "darkweb.attack_types":1, "darkweb.onion_urls":1})

// --- Exploited CVEs ---

// Search CVEs by vendor
db.cves.find({vendor: /Fortinet/i}, {cve_id:1, vendor:1, vuln_type:1, actor_names:1})

// CVEs with most actor associations
db.cves.find({"actor_names.0": {$exists: true}}).sort({"actor_names": -1}).limit(10)

// Top vendors by CVE count
db.cves.aggregate([{$group:{_id:"$vendor",n:{$sum:1}}},{$sort:{n:-1}},{$limit:15}])
```

## Python Environment

Uses `~/micromamba-base` (Python 3.12 + requests + pymongo). Do not use system Python.

```bash
export PATH="$HOME/micromamba-base/bin:$PATH"
python3 sync_feeds.py --help
```

## Key Files (generated)

| File | What |
|------|------|
| `report.md` | Probe results table for all 88 feeds |
| `results.json` | Raw probe results (structured) |
| `growth_analysis.json` | Feed growth rates and retention data |
| `sample_event.json` | Example MISP event for reference |
