#!/usr/bin/env python3
"""Extract threat intelligence data from MongoDB for a given sector/region.

Queries all 5 collections (threat_actors, threat_reports, events, darkweb_sites,
cves) and outputs structured text sections to stdout, suitable for LLM consumption.

Usage:
    python3 extract_report_data.py --sector banking --region europe
"""

import argparse
import re
import sys
from collections import Counter

from config import get_db


# ---------------------------------------------------------------------------
# Sector → regex patterns for matching industries/tags/event info
# ---------------------------------------------------------------------------
SECTOR_PATTERNS = {
    "banking": r"bank|financ|payment|swift|card(?:ing)?|credit|debit|atm|fintech|insurance",
    "healthcare": r"health|hospital|medic|pharma|clinic|patient",
    "energy": r"energy|oil|gas|power|grid|electr|nuclear|utilit",
    "government": r"govern|military|defense|defence|diplomat|embassy|public.?sector|state.?sponsor",
    "telecom": r"telecom|telco|mobile.?operator|isp|5g|carrier",
    "technology": r"technolog|software|cloud|saas|semiconductor|chip|cyber",
    "manufacturing": r"manufactur|industrial|ics|scada|ot|plc|factory",
    "retail": r"retail|e.?commerce|shop|merchant|point.?of.?sale|pos",
    "education": r"educat|universit|school|academ|research.?institut",
    "transport": r"transport|aviation|airline|airport|rail|shipping|maritime|logistics",
}

# ---------------------------------------------------------------------------
# Region → country codes + country names (for matching targeted_countries,
# targeted_regions, actor origin, MISP event tags, etc.)
# ---------------------------------------------------------------------------
EUROPE_CODES = {
    "AD", "AL", "AT", "BA", "BE", "BG", "BY", "CH", "CY", "CZ",
    "DE", "DK", "EE", "ES", "FI", "FR", "GB", "GE", "GI", "GR",
    "HR", "HU", "IE", "IS", "IT", "LI", "LT", "LU", "LV", "MC",
    "MD", "ME", "MK", "MT", "NL", "NO", "PL", "PT", "RO", "RS",
    "SE", "SI", "SK", "UA",
}

REGION_CODES = {
    "europe": EUROPE_CODES,
    "north-america": {"US", "CA", "MX"},
    "middle-east": {"AE", "BH", "IL", "IQ", "IR", "JO", "KW", "LB", "OM", "PS", "QA", "SA", "SY", "YE"},
    "east-asia": {"CN", "JP", "KP", "KR", "MN", "TW", "HK", "MO"},
    "southeast-asia": {"BN", "ID", "KH", "LA", "MM", "MY", "PH", "SG", "TH", "VN"},
    "south-asia": {"AF", "BD", "BT", "IN", "LK", "MV", "NP", "PK"},
    "africa": {
        "AO", "BF", "BJ", "BW", "CD", "CF", "CG", "CI", "CM", "DJ", "DZ", "EG",
        "ET", "GA", "GH", "GN", "GQ", "KE", "LR", "LY", "MA", "MG", "ML", "MR",
        "MU", "MZ", "NA", "NE", "NG", "RW", "SC", "SD", "SL", "SN", "SO", "SS",
        "SW", "SZ", "TD", "TG", "TN", "TZ", "UG", "ZA", "ZM", "ZW",
    },
    "south-america": {"AR", "BO", "BR", "CL", "CO", "CR", "EC", "GY", "PA", "PE", "PY", "SR", "UY", "VE"},
    "oceania": {"AU", "FJ", "NZ", "PG", "SB"},
}

# Country code → name (subset used for display and matching)
COUNTRY_NAMES = {
    "AD": "Andorra", "AE": "UAE", "AF": "Afghanistan", "AL": "Albania",
    "AM": "Armenia", "AO": "Angola", "AR": "Argentina", "AT": "Austria",
    "AU": "Australia", "AZ": "Azerbaijan", "BA": "Bosnia and Herzegovina",
    "BD": "Bangladesh", "BE": "Belgium", "BF": "Burkina Faso", "BG": "Bulgaria",
    "BH": "Bahrain", "BN": "Brunei", "BO": "Bolivia", "BR": "Brazil",
    "BW": "Botswana", "BY": "Belarus", "CA": "Canada", "CD": "Congo",
    "CF": "Central African Republic", "CG": "Congo", "CH": "Switzerland",
    "CI": "Cote d'Ivoire", "CL": "Chile", "CM": "Cameroon", "CN": "China",
    "CO": "Colombia", "CR": "Costa Rica", "CU": "Cuba", "CY": "Cyprus",
    "CZ": "Czech Republic", "DE": "Germany", "DJ": "Djibouti", "DK": "Denmark",
    "DZ": "Algeria", "EC": "Ecuador", "EE": "Estonia", "EG": "Egypt",
    "ES": "Spain", "ET": "Ethiopia", "FI": "Finland", "FR": "France",
    "GA": "Gabon", "GB": "United Kingdom", "GE": "Georgia", "GH": "Ghana",
    "GI": "Gibraltar", "GN": "Guinea", "GR": "Greece", "GT": "Guatemala",
    "HK": "Hong Kong", "HN": "Honduras", "HR": "Croatia", "HU": "Hungary",
    "ID": "Indonesia", "IE": "Ireland", "IL": "Israel", "IN": "India",
    "IQ": "Iraq", "IR": "Iran", "IS": "Iceland", "IT": "Italy",
    "JM": "Jamaica", "JO": "Jordan", "JP": "Japan", "KE": "Kenya",
    "KG": "Kyrgyzstan", "KH": "Cambodia", "KP": "North Korea", "KR": "South Korea",
    "KW": "Kuwait", "KZ": "Kazakhstan", "LA": "Laos", "LB": "Lebanon",
    "LK": "Sri Lanka", "LR": "Liberia", "LT": "Lithuania", "LU": "Luxembourg",
    "LV": "Latvia", "LY": "Libya", "MA": "Morocco", "MC": "Monaco",
    "MD": "Moldova", "ME": "Montenegro", "MG": "Madagascar", "MK": "Macedonia",
    "ML": "Mali", "MM": "Myanmar", "MN": "Mongolia", "MO": "Macao",
    "MT": "Malta", "MU": "Mauritius", "MX": "Mexico", "MY": "Malaysia",
    "MZ": "Mozambique", "NA": "Namibia", "NE": "Niger", "NG": "Nigeria",
    "NL": "Netherlands", "NO": "Norway", "NP": "Nepal", "NZ": "New Zealand",
    "OM": "Oman", "PA": "Panama", "PE": "Peru", "PG": "Papua New Guinea",
    "PH": "Philippines", "PK": "Pakistan", "PL": "Poland", "PS": "Palestine",
    "PT": "Portugal", "PY": "Paraguay", "QA": "Qatar", "RO": "Romania",
    "RS": "Serbia", "RU": "Russia", "SA": "Saudi Arabia", "SC": "Seychelles",
    "SD": "Sudan", "SE": "Sweden", "SG": "Singapore", "SI": "Slovenia",
    "SK": "Slovakia", "SN": "Senegal", "SO": "Somalia", "SS": "South Sudan",
    "SY": "Syria", "TH": "Thailand", "TJ": "Tajikistan", "TN": "Tunisia",
    "TR": "Turkey", "TT": "Trinidad and Tobago", "TW": "Taiwan",
    "TZ": "Tanzania", "UA": "Ukraine", "UG": "Uganda", "US": "United States",
    "UY": "Uruguay", "UZ": "Uzbekistan", "VE": "Venezuela", "VN": "Vietnam",
    "YE": "Yemen", "ZA": "South Africa", "ZM": "Zambia", "ZW": "Zimbabwe",
}

# Region name variants for matching targeted_regions / targeted_countries text
REGION_NAME_VARIANTS = {
    "europe": [
        "europe", "european", "eu", "european union", "eastern europe",
        "western europe", "northern europe", "southern europe", "emea",
    ],
    "north-america": ["north america", "usa", "united states", "canada"],
    "middle-east": ["middle east", "the middle east", "gulf", "persian gulf"],
    "east-asia": ["east asia", "china", "japan", "korea", "taiwan"],
    "southeast-asia": ["southeast asia", "southeast asian", "asean"],
    "south-asia": ["south asia", "indian subcontinent"],
    "africa": ["africa", "sub-saharan africa", "north africa", "west africa"],
    "south-america": ["south america", "latin america", "central america"],
    "oceania": ["oceania", "australia", "pacific"],
}


def _sector_regex(sector):
    """Return compiled regex for a sector, or None if unknown."""
    pattern = SECTOR_PATTERNS.get(sector)
    if not pattern:
        return None
    return re.compile(pattern, re.IGNORECASE)


def _region_country_codes(region):
    """Return set of ISO country codes for a region."""
    return REGION_CODES.get(region, set())


def _region_country_names(region):
    """Return set of country names for a region (for text matching)."""
    codes = _region_country_codes(region)
    return {COUNTRY_NAMES[c] for c in codes if c in COUNTRY_NAMES}


def _region_name_regex(region):
    """Return regex matching region name variants + country names."""
    variants = REGION_NAME_VARIANTS.get(region, [])
    country_names = _region_country_names(region)
    all_terms = variants + list(country_names)
    if not all_terms:
        return None
    pattern = "|".join(re.escape(t) for t in all_terms)
    return re.compile(pattern, re.IGNORECASE)


def _actor_country_lookup(db):
    """Build name/alias → country code dict from threat_actors."""
    lookup = {}
    try:
        for doc in db.threat_actors.find(
            {"country": {"$ne": None}},
            {"name": 1, "aliases": 1, "country": 1, "_id": 0},
        ):
            country = doc["country"]
            lookup[doc["name"]] = country
            for alias in doc.get("aliases", []):
                if alias:
                    lookup[alias] = country
    except Exception:
        pass
    return lookup


# ---------------------------------------------------------------------------
# Section extractors
# ---------------------------------------------------------------------------

def extract_actors(db, sector_re, region_codes, region_name_re):
    """Find threat actors targeting the given sector and region."""
    or_clauses = []

    # Match by targeted sectors
    if sector_re:
        or_clauses.append({"targeted_sectors": sector_re})

    # Match by targeted countries (country names or codes in the region)
    if region_codes:
        country_names = {COUNTRY_NAMES[c] for c in region_codes if c in COUNTRY_NAMES}
        for name in country_names:
            or_clauses.append({"targeted_countries": re.compile(re.escape(name), re.IGNORECASE)})
        for code in region_codes:
            or_clauses.append({"targeted_countries": code})

    if not or_clauses:
        return []

    actors = list(db.threat_actors.find(
        {"$or": or_clauses},
    ).sort("name", 1))
    return actors


def extract_reports(db, sector_re, region_name_re, actor_names):
    """Find threat reports matching sector/region/known actors."""
    or_clauses = []

    if sector_re:
        or_clauses.append({"targeted_industries": sector_re})

    if region_name_re:
        or_clauses.append({"targeted_regions": region_name_re})

    if actor_names:
        or_clauses.append({"actors.name": {"$in": list(actor_names)}})

    if not or_clauses:
        return []

    reports = list(db.threat_reports.find(
        {"$or": or_clauses},
        {"raw_text": 0},  # exclude large field
    ).sort("published", -1).limit(100))
    return reports


def extract_events(db, sector_re, region_name_re):
    """Find MISP events matching sector/region via event info and tags."""
    or_clauses = []

    if sector_re:
        or_clauses.append({"Event.info": sector_re})
        or_clauses.append({"Event.Tag.name": sector_re})

    if region_name_re:
        or_clauses.append({"Event.info": region_name_re})
        or_clauses.append({"Event.Tag.name": region_name_re})

    if not or_clauses:
        return []

    events = list(db.events.find(
        {"$or": or_clauses},
        {"Event.uuid": 1, "Event.date": 1, "Event.info": 1,
         "Event.Tag.name": 1, "_feed.name": 1, "_id": 0},
    ).sort("Event.date", -1).limit(100))
    return events


def extract_darkweb(db, sector_re, actor_names):
    """Find dark web entities relevant to the sector (via attack types or actor name overlap)."""
    or_clauses = []

    if sector_re:
        or_clauses.append({"attack_types": sector_re})

    # Always include ransomware gangs and carding forums for banking
    if sector_re and sector_re.pattern and "bank" in sector_re.pattern:
        or_clauses.append({"attack_types": re.compile(r"card|skim|fraud|ransom", re.IGNORECASE)})

    if actor_names:
        # Match dark web entities whose name matches a known actor
        or_clauses.append({"name": {"$in": list(actor_names)}})

    if not or_clauses:
        # Fall back: return all ransomware gangs
        return list(db.darkweb_sites.find(
            {"type": "ransomware_gang"},
        ).sort("name", 1).limit(50))

    entities = list(db.darkweb_sites.find(
        {"$or": or_clauses},
    ).sort("name", 1).limit(100))
    return entities


def extract_cves(db, actor_names, sector_re):
    """Find exploited CVEs associated with matched actors or sector-relevant vendors."""
    or_clauses = []

    if actor_names:
        or_clauses.append({"actor_names": {"$in": list(actor_names)}})

    # Banking-relevant vendors
    if sector_re and sector_re.pattern and "bank" in sector_re.pattern:
        or_clauses.append({"vendor": re.compile(
            r"citrix|fortinet|palo alto|cisco|f5|vmware|microsoft|ivanti|pulse|juniper",
            re.IGNORECASE,
        )})

    if not or_clauses:
        return []

    cves = list(db.cves.find(
        {"$or": or_clauses},
    ).sort("cve_id", 1).limit(100))
    return cves


# ---------------------------------------------------------------------------
# Output formatters
# ---------------------------------------------------------------------------

JUNK = {"", "None", "N/A", "Unknown", None}


def format_actors(actors):
    """Format threat actors section."""
    lines = [f"=== THREAT ACTORS ({len(actors)} actors) ===", ""]
    for a in actors:
        country = a.get("country") or "?"
        name = a["name"]
        lines.append(f"Name: {name}")
        lines.append(f"  Origin: {country} ({COUNTRY_NAMES.get(country, country)})")
        aliases = [x for x in a.get("aliases", []) if x not in JUNK]
        if aliases:
            lines.append(f"  Aliases: {', '.join(aliases[:10])}")
        if a.get("motivation"):
            lines.append(f"  Motivation: {a['motivation']}")
        if a.get("mitre_id"):
            lines.append(f"  MITRE ID: {a['mitre_id']}")
        sectors = [s for s in a.get("targeted_sectors", []) if s not in JUNK]
        if sectors:
            lines.append(f"  Targeted sectors: {', '.join(sectors[:8])}")
        countries = [c for c in a.get("targeted_countries", []) if c not in JUNK]
        if countries:
            lines.append(f"  Targeted countries: {', '.join(countries[:10])}")
        techniques = a.get("mitre_techniques", [])
        if techniques:
            lines.append(f"  MITRE techniques: {', '.join(techniques[:15])}")
        software = a.get("mitre_software", [])
        if software:
            lines.append(f"  MITRE software: {', '.join(software[:10])}")
        cves = a.get("cves", [])
        if cves:
            lines.append(f"  CVEs: {', '.join(cves[:10])}")
        darkweb = a.get("darkweb")
        if darkweb:
            dw_parts = []
            for url_obj in darkweb.get("onion_urls", [])[:3]:
                dw_parts.append(f"onion:{url_obj.get('status', '?')}")
            for tg in darkweb.get("telegram", [])[:2]:
                dw_parts.append(f"telegram:{tg.get('status', '?')}")
            if darkweb.get("attack_types"):
                dw_parts.append(f"attacks:{','.join(darkweb['attack_types'][:3])}")
            if dw_parts:
                lines.append(f"  Dark web: {'; '.join(dw_parts)}")
        lines.append("")
    return "\n".join(lines)


def format_reports(reports):
    """Format threat reports section."""
    lines = [f"=== THREAT REPORTS ({len(reports)} reports) ===", ""]
    for r in reports:
        lines.append(f"Title: {r.get('title', '?')}")
        lines.append(f"  Source: {r.get('source', '?')}")
        lines.append(f"  Published: {r.get('published', '?')}")
        actors = []
        for a in r.get("actors", []):
            if isinstance(a, dict) and a.get("name") not in JUNK:
                actors.append(a["name"])
            elif isinstance(a, str) and a not in JUNK:
                actors.append(a)
        if actors:
            lines.append(f"  Actors: {', '.join(actors)}")
        ttps = []
        for t in r.get("ttps", []):
            if isinstance(t, dict) and t.get("id") not in JUNK:
                ttps.append(f"{t['id']}:{t.get('name', '')}")
            elif isinstance(t, str) and t not in JUNK:
                ttps.append(t)
        if ttps:
            lines.append(f"  TTPs: {', '.join(ttps[:10])}")
        malware = [m for m in r.get("malware", []) if m not in JUNK]
        if malware:
            lines.append(f"  Malware: {', '.join(malware)}")
        tools = [t for t in r.get("tools", []) if t not in JUNK]
        if tools:
            lines.append(f"  Tools: {', '.join(tools)}")
        cves = [c for c in r.get("cves", []) if c not in JUNK]
        if cves:
            lines.append(f"  CVEs: {', '.join(cves)}")
        industries = [i for i in r.get("targeted_industries", []) if i not in JUNK]
        if industries:
            lines.append(f"  Industries: {', '.join(industries)}")
        regions = [g for g in r.get("targeted_regions", []) if g not in JUNK]
        if regions:
            lines.append(f"  Regions: {', '.join(regions)}")
        summary = r.get("summary", "")
        if summary and summary not in JUNK:
            lines.append(f"  Summary: {summary}")
        lines.append("")
    return "\n".join(lines)


def format_events(events):
    """Format MISP events section."""
    lines = [f"=== MISP EVENTS ({len(events)} events) ===", ""]
    for e in events:
        ev = e.get("Event", {})
        lines.append(f"Date: {ev.get('date', '?')}")
        lines.append(f"  Title: {ev.get('info', '?')}")
        feed = e.get("_feed", {}).get("name", "?")
        lines.append(f"  Feed: {feed}")
        tags = [t["name"] for t in ev.get("Tag", []) if t.get("name")]
        if tags:
            lines.append(f"  Tags: {', '.join(tags[:8])}")
        lines.append("")
    return "\n".join(lines)


def format_darkweb(entities):
    """Format dark web entities section."""
    lines = [f"=== DARK WEB ENTITIES ({len(entities)} entities) ===", ""]
    for e in entities:
        lines.append(f"Name: {e['name']}")
        lines.append(f"  Type: {e.get('type', '?')}")
        lines.append(f"  Status: {e.get('status', '?')}")
        attack_types = e.get("attack_types", [])
        if attack_types:
            lines.append(f"  Attack types: {', '.join(attack_types)}")
        onion = e.get("onion_urls", [])
        if onion:
            urls = [f"{u.get('url', '?')} ({u.get('status', '?')})" for u in onion[:3]]
            lines.append(f"  Onion URLs: {'; '.join(urls)}")
        telegram = e.get("telegram", [])
        if telegram:
            tg = [f"{t.get('url', '?')} ({t.get('status', '?')})" for t in telegram[:2]]
            lines.append(f"  Telegram: {'; '.join(tg)}")
        lines.append("")
    return "\n".join(lines)


def format_cves(cves):
    """Format exploited CVEs section."""
    lines = [f"=== EXPLOITED CVES ({len(cves)} CVEs) ===", ""]
    for c in cves:
        lines.append(f"CVE: {c['cve_id']}")
        lines.append(f"  Vendor: {c.get('vendor', '?')}")
        lines.append(f"  Type: {c.get('vuln_type', '?')}")
        actor_names = c.get("actor_names", [])
        if actor_names:
            lines.append(f"  Actors: {', '.join(actor_names)}")
        poc = c.get("poc_urls", [])
        if poc:
            lines.append(f"  PoC: {'yes' if poc else 'no'} ({len(poc)} links)")
        report_count = c.get("report_count", 0)
        if report_count:
            lines.append(f"  Report mentions: {report_count}")
        lines.append("")
    return "\n".join(lines)


def compute_statistics(actors, reports, events, darkweb_entities, cves):
    """Compute aggregate statistics across all extracted data."""
    lines = ["=== STATISTICS ===", ""]

    # Top actors by report mentions
    actor_counter = Counter()
    for r in reports:
        for a in r.get("actors", []):
            name = a["name"] if isinstance(a, dict) else a
            if name and name not in JUNK:
                actor_counter[name] += 1
    if actor_counter:
        lines.append("Top actors by report count:")
        for name, count in actor_counter.most_common(15):
            lines.append(f"  {count}x {name}")
        lines.append("")

    # Top malware families
    malware_counter = Counter()
    for r in reports:
        for m in r.get("malware", []):
            if m and m not in JUNK:
                malware_counter[m] += 1
        for t in r.get("tools", []):
            if t and t not in JUNK:
                malware_counter[t] += 1
    if malware_counter:
        lines.append("Top malware/tools:")
        for name, count in malware_counter.most_common(15):
            lines.append(f"  {count}x {name}")
        lines.append("")

    # Top TTPs
    ttp_counter = Counter()
    for r in reports:
        for t in r.get("ttps", []):
            if isinstance(t, dict):
                tid = t.get("id", "")
                tname = t.get("name", "")
            else:
                tid = str(t) if t else ""
                tname = ""
            if tid and tid not in JUNK:
                label = f"{tid}" + (f" ({tname})" if tname else "")
                ttp_counter[label] += 1
    if ttp_counter:
        lines.append("Top TTPs:")
        for label, count in ttp_counter.most_common(15):
            lines.append(f"  {count}x {label}")
        lines.append("")

    # Top CVE vendors
    vendor_counter = Counter()
    for c in cves:
        v = c.get("vendor", "")
        if v and v not in JUNK:
            vendor_counter[v] += 1
    if vendor_counter:
        lines.append("Top CVE vendors:")
        for v, count in vendor_counter.most_common(10):
            lines.append(f"  {count}x {v}")
        lines.append("")

    # Actor origin countries
    origin_counter = Counter()
    for a in actors:
        cc = a.get("country")
        if cc:
            origin_counter[f"{cc} ({COUNTRY_NAMES.get(cc, cc)})"] += 1
    if origin_counter:
        lines.append("Actor origin countries:")
        for label, count in origin_counter.most_common(10):
            lines.append(f"  {count}x {label}")
        lines.append("")

    # Dark web entity types
    dw_type_counter = Counter()
    dw_online = 0
    for e in darkweb_entities:
        dw_type_counter[e.get("type", "?")] += 1
        if e.get("status") == "ONLINE":
            dw_online += 1
    if dw_type_counter:
        lines.append("Dark web entities by type:")
        for t, count in dw_type_counter.most_common():
            lines.append(f"  {count}x {t}")
        lines.append(f"  Online: {dw_online}/{len(darkweb_entities)}")
        lines.append("")

    lines.append(f"Total: {len(actors)} actors, {len(reports)} reports, "
                 f"{len(events)} MISP events, {len(darkweb_entities)} dark web entities, "
                 f"{len(cves)} CVEs")

    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(description="Extract threat intel data for sector/region report")
    parser.add_argument("--sector", required=True, help=f"Sector: {', '.join(SECTOR_PATTERNS.keys())}")
    parser.add_argument("--region", required=True, help=f"Region: {', '.join(REGION_CODES.keys())}")
    args = parser.parse_args()

    sector = args.sector.lower()
    region = args.region.lower()

    if sector not in SECTOR_PATTERNS:
        print(f"Unknown sector: {sector}", file=sys.stderr)
        print(f"Available: {', '.join(SECTOR_PATTERNS.keys())}", file=sys.stderr)
        sys.exit(1)

    if region not in REGION_CODES:
        print(f"Unknown region: {region}", file=sys.stderr)
        print(f"Available: {', '.join(REGION_CODES.keys())}", file=sys.stderr)
        sys.exit(1)

    sector_re = _sector_regex(sector)
    region_codes = _region_country_codes(region)
    region_name_re = _region_name_regex(region)

    db = get_db()

    # 1. Actors (first, since their names feed into other queries)
    actors = extract_actors(db, sector_re, region_codes, region_name_re)
    actor_names = {a["name"] for a in actors}

    # 2. Threat reports
    reports = extract_reports(db, sector_re, region_name_re, actor_names)

    # 3. MISP events
    events = extract_events(db, sector_re, region_name_re)

    # 4. Dark web entities
    darkweb_entities = extract_darkweb(db, sector_re, actor_names)

    # 5. CVEs
    cves = extract_cves(db, actor_names, sector_re)

    # Output all sections
    print(format_actors(actors))
    print(format_reports(reports))
    print(format_events(events))
    print(format_darkweb(darkweb_entities))
    print(format_cves(cves))
    print(compute_statistics(actors, reports, events, darkweb_entities, cves))


if __name__ == "__main__":
    main()
