#!/usr/bin/env python3
"""CLI for querying the threat actor catalog: status, search, show."""

import re
import sys

from pymongo import MongoClient


def get_db():
    return MongoClient("mongodb://127.0.0.1:27017")["misp"]


def cmd_status():
    db = get_db()
    coll = db["threat_actors"]
    total = coll.count_documents({})
    if total == 0:
        print("No threat actors yet. Run: just actors sync")
        return

    with_country = coll.count_documents({"country": {"$ne": None}})
    with_mitre = coll.count_documents({"mitre_id": {"$ne": None}})

    with_darkweb = coll.count_documents({"darkweb": {"$exists": True}})

    print("=== Threat Actor Catalog ===")
    print(f"Total actors:    {total:,}")
    print(f"With country:    {with_country:,}")
    print(f"With MITRE ID:   {with_mitre:,}")
    print(f"With dark web:   {with_darkweb:,}")

    # Source coverage
    print()
    print("Source coverage:")
    for r in coll.aggregate([
        {"$unwind": "$sources"},
        {"$group": {"_id": "$sources", "count": {"$sum": 1}}},
        {"$sort": {"count": -1}},
    ]):
        print(f"  {r['_id']:<16} {r['count']:>6,} actors")

    # Top countries
    results = list(coll.aggregate([
        {"$match": {"country": {"$ne": None}}},
        {"$group": {"_id": "$country", "count": {"$sum": 1}}},
        {"$sort": {"count": -1}},
        {"$limit": 15},
    ]))
    if results:
        print()
        print("Top countries:")
        for r in results:
            print(f"  {r['_id']:<4} {r['count']:>4} actors")

    # Top motivations
    results = list(coll.aggregate([
        {"$match": {"motivation": {"$ne": None}}},
        {"$group": {"_id": "$motivation", "count": {"$sum": 1}}},
        {"$sort": {"count": -1}},
        {"$limit": 10},
    ]))
    if results:
        print()
        print("Top motivations:")
        for r in results:
            print(f"  {r['count']:>4}x {r['_id']}")


def cmd_search(query):
    db = get_db()
    pattern = re.compile(query, re.IGNORECASE)
    results = list(db.threat_actors.find(
        {"$or": [
            {"name": pattern},
            {"aliases": pattern},
            {"country": pattern},
            {"mitre_id": pattern},
            {"mitre_techniques": pattern},
            {"mitre_software": pattern},
            {"cves": pattern},
            {"targeted_sectors": pattern},
            {"targeted_countries": pattern},
            {"darkweb.attack_types": pattern},
        ]},
        {"name": 1, "aliases": 1, "country": 1, "mitre_id": 1,
         "motivation": 1, "sources": 1, "_id": 0},
    ).sort("name", 1).limit(30))

    if not results:
        print(f"No actors found matching: {query}")
        return

    print(f"Found {len(results)} actor(s) matching: {query}")
    print()
    for r in results:
        country = f" ({r['country']})" if r.get("country") else ""
        mitre = f" [{r['mitre_id']}]" if r.get("mitre_id") else ""
        motivation = f"  {r['motivation']}" if r.get("motivation") else ""
        aliases = r.get("aliases", [])
        # Show up to 5 aliases (excluding the name itself)
        alias_list = [a for a in aliases if a != r["name"]][:5]
        alias_str = ", ".join(alias_list) if alias_list else ""
        sources = ", ".join(r.get("sources", []))

        print(f"  {r['name']}{country}{mitre}{motivation}")
        if alias_str:
            print(f"    aka: {alias_str}")
        print(f"    sources: {sources}")
        print()


COUNTRY_NAMES = {
    "AD": "Andorra", "AE": "UAE", "AF": "Afghanistan", "AG": "Antigua and Barbuda",
    "AL": "Albania", "AM": "Armenia", "AO": "Angola", "AR": "Argentina",
    "AT": "Austria", "AU": "Australia", "AZ": "Azerbaijan", "BA": "Bosnia and Herzegovina",
    "BB": "Barbados", "BD": "Bangladesh", "BE": "Belgium", "BF": "Burkina Faso",
    "BG": "Bulgaria", "BH": "Bahrain", "BJ": "Benin", "BN": "Brunei",
    "BO": "Bolivia", "BR": "Brazil", "BS": "Bahamas", "BT": "Bhutan",
    "BW": "Botswana", "BY": "Belarus", "BZ": "Belize", "CA": "Canada",
    "CD": "Congo", "CF": "Central African Republic", "CG": "Congo",
    "CH": "Switzerland", "CI": "Cote d'Ivoire", "CL": "Chile", "CM": "Cameroon",
    "CN": "China", "CO": "Colombia", "CR": "Costa Rica", "CU": "Cuba",
    "CY": "Cyprus", "CZ": "Czech Republic", "DE": "Germany", "DJ": "Djibouti",
    "DK": "Denmark", "DO": "Dominican Republic", "DZ": "Algeria",
    "EC": "Ecuador", "EE": "Estonia", "EG": "Egypt", "ES": "Spain",
    "ET": "Ethiopia", "FI": "Finland", "FJ": "Fiji", "FR": "France",
    "GA": "Gabon", "GB": "United Kingdom", "GE": "Georgia", "GH": "Ghana",
    "GI": "Gibraltar", "GN": "Guinea", "GQ": "Equatorial Guinea",
    "GR": "Greece", "GT": "Guatemala", "GY": "Guyana", "HK": "Hong Kong",
    "HN": "Honduras", "HR": "Croatia", "HT": "Haiti", "HU": "Hungary",
    "ID": "Indonesia", "IE": "Ireland", "IL": "Israel", "IN": "India",
    "IQ": "Iraq", "IR": "Iran", "IS": "Iceland", "IT": "Italy",
    "JM": "Jamaica", "JO": "Jordan", "JP": "Japan", "KE": "Kenya",
    "KG": "Kyrgyzstan", "KH": "Cambodia", "KP": "North Korea", "KR": "South Korea",
    "KW": "Kuwait", "KZ": "Kazakhstan", "LA": "Laos", "LB": "Lebanon",
    "LK": "Sri Lanka", "LR": "Liberia", "LT": "Lithuania", "LU": "Luxembourg",
    "LV": "Latvia", "LY": "Libya", "MA": "Morocco", "MC": "Monaco",
    "MD": "Moldova", "ME": "Montenegro", "MG": "Madagascar", "MK": "Macedonia",
    "ML": "Mali", "MM": "Myanmar", "MN": "Mongolia", "MO": "Macao",
    "MR": "Mauritania", "MT": "Malta", "MU": "Mauritius", "MV": "Maldives",
    "MX": "Mexico", "MY": "Malaysia", "MZ": "Mozambique", "NA": "Namibia",
    "NE": "Niger", "NG": "Nigeria", "NI": "Nicaragua", "NL": "Netherlands",
    "NO": "Norway", "NP": "Nepal", "NZ": "New Zealand", "OM": "Oman",
    "PA": "Panama", "PE": "Peru", "PG": "Papua New Guinea", "PH": "Philippines",
    "PK": "Pakistan", "PL": "Poland", "PS": "Palestine", "PT": "Portugal",
    "PY": "Paraguay", "QA": "Qatar", "RO": "Romania", "RS": "Serbia",
    "RU": "Russia", "RW": "Rwanda", "SA": "Saudi Arabia", "SB": "Solomon Islands",
    "SC": "Seychelles", "SD": "Sudan", "SE": "Sweden", "SG": "Singapore",
    "SI": "Slovenia", "SK": "Slovakia", "SL": "Sierra Leone", "SN": "Senegal",
    "SO": "Somalia", "SR": "Suriname", "SS": "South Sudan", "SV": "El Salvador",
    "SW": "Swaziland", "SY": "Syria", "SZ": "Eswatini", "TD": "Chad",
    "TG": "Togo", "TH": "Thailand", "TJ": "Tajikistan", "TM": "Turkmenistan",
    "TN": "Tunisia", "TR": "Turkey", "TT": "Trinidad and Tobago", "TW": "Taiwan",
    "TZ": "Tanzania", "UA": "Ukraine", "UG": "Uganda", "US": "United States",
    "UY": "Uruguay", "UZ": "Uzbekistan", "VE": "Venezuela", "VN": "Vietnam",
    "YE": "Yemen", "ZA": "South Africa", "ZM": "Zambia", "ZW": "Zimbabwe",
}

# Reverse mapping: name variants → ISO code (for targeted_countries normalization)
_NAME_TO_CODE = {}
for _code, _name in COUNTRY_NAMES.items():
    _NAME_TO_CODE[_name.lower()] = _code
# Add common variants found in the data
_NAME_TO_CODE.update({
    "usa": "US", "us": "US", "united states": "US",
    "uk": "GB", "united kingdom": "GB",
    "uae": "AE", "united arab emirates": "AE",
    "czech": "CZ", "czech republic": "CZ",
    "republic of korea": "KR", "korea (republic of)": "KR",
    "the philippines": "PH",
    "ivory coast": "CI", "cote d'ivoire": "CI",
    "swaziland": "SW", "eswatini": "SZ",
    "lebonon": "LB",  # typo in data
    "russian federation": "RU",
    "central-african republic": "CF",
    "the middle east": "_ME", "middle east": "_ME",
    "southeast asia": "_SEA", "southeast asian": "_SEA",
    "south asia": "_SA", "central asia": "_CA",
    "east asia": "_EA", "north america": "_NA",
    "south america": "_SAM", "southern africa": "_SAF",
    "northeast africa": "_NAF", "eastern europe": "_EE",
    "europe": "_EU", "asia": "_AS", "global": "_GL",
    "european union": "_EU", "european commission": "_EU",
    "nato": "_NATO", "osce": "_OSCE",
    "asean": "_ASEAN", "association of southeast asian nations": "_ASEAN",
    "asia pacific economic cooperation": "_APEC",
    "tibet": "_TIB", "gaza": "PS", "palestine": "PS",
    "kurdistan": "_KUR", "chechnya": "_CHE", "dubai": "AE",
    "hong kong": "HK", "macao": "MO",
})

# Labels for non-ISO region codes
_REGION_NAMES = {
    "_ME": "Middle East", "_SEA": "Southeast Asia", "_SA": "South Asia",
    "_CA": "Central Asia", "_EA": "East Asia", "_NA": "North America",
    "_SAM": "South America", "_SAF": "Southern Africa", "_NAF": "Northeast Africa",
    "_EE": "Eastern Europe", "_EU": "Europe/EU", "_AS": "Asia",
    "_GL": "Global", "_NATO": "NATO", "_OSCE": "OSCE",
    "_ASEAN": "ASEAN", "_APEC": "APEC", "_TIB": "Tibet",
    "_KUR": "Kurdistan", "_CHE": "Chechnya",
}


def _resolve_region_code(name):
    """Map a targeted_countries value to a standard code, or None if unmappable."""
    return _NAME_TO_CODE.get(name.lower())


def _load_mitre_catalog(db):
    """Load mitre_catalog as {mitre_id: name} lookup dict."""
    coll = db.get_collection("mitre_catalog")
    if coll.estimated_document_count() == 0:
        return {}
    return {
        doc["mitre_id"]: doc["name"]
        for doc in coll.find({}, {"mitre_id": 1, "name": 1, "_id": 0})
    }


def cmd_list(dimension, filter_code=None):
    """List actors grouped by origin, region, or industry."""
    db = get_db()
    coll = db["threat_actors"]

    if dimension == "origin":
        _list_by_origin(coll, filter_code)
    elif dimension == "region":
        _list_by_region(coll, filter_code)
    elif dimension == "industry":
        _list_by_industry(coll)
    else:
        print(f"Unknown dimension: {dimension}")
        print("Usage: actors_cli.py list <origin|region|industry> [CODE]")
        sys.exit(1)


def _list_by_origin(coll, filter_code=None):
    """Group actors by origin country, sorted by count."""
    match = {"country": {"$nin": [None, ""]}}
    if filter_code:
        match["country"] = filter_code.upper()

    pipeline = [
        {"$match": match},
        {"$group": {"_id": "$country", "actors": {"$push": "$name"},
                     "count": {"$sum": 1}}},
        {"$sort": {"count": -1}},
    ]
    results = list(coll.aggregate(pipeline))
    if not results:
        if filter_code:
            print(f"No actors with origin: {filter_code.upper()}")
        else:
            print("No actors with country attribution found.")
        return

    total = sum(r["count"] for r in results)
    header = f"Actors by Origin"
    if filter_code:
        header += f" [{filter_code.upper()}]"
    print(f"=== {header} ({total} actors, {len(results)} countries) ===\n")
    for r in results:
        code = r["_id"]
        label = COUNTRY_NAMES.get(code, code)
        names = sorted(r["actors"])
        print(f"  {code:<4} {label} — {r['count']} actors")
        for i in range(0, len(names), 4):
            row = names[i:i + 4]
            print(f"    {', '.join(row)}")
        print()


def _list_by_region(coll, filter_code=None):
    """Group actors by targeted region, normalized to standard codes."""
    pipeline = [
        {"$match": {"targeted_countries.0": {"$exists": True}}},
        {"$unwind": "$targeted_countries"},
        {"$group": {"_id": {"name": "$name", "tc": "$targeted_countries"}}},
    ]
    raw = list(coll.aggregate(pipeline))

    # Normalize: group by code, collect unique actor names
    code_actors = {}  # code -> set of actor names
    unmapped = {}     # raw value -> set of actor names (for entries we can't map)
    for r in raw:
        actor = r["_id"]["name"]
        tc = r["_id"]["tc"]
        code = _resolve_region_code(tc)
        if code:
            code_actors.setdefault(code, set()).add(actor)
        else:
            unmapped.setdefault(tc, set()).add(actor)

    if filter_code:
        fc = filter_code.upper()
        if fc in code_actors:
            code_actors = {fc: code_actors[fc]}
            unmapped = {}
        else:
            print(f"No actors targeting region: {fc}")
            return

    # Sort by count descending
    sorted_codes = sorted(code_actors.items(), key=lambda x: -len(x[1]))
    sorted_unmapped = sorted(unmapped.items(), key=lambda x: -len(x[1]))

    total_actors = len({a for actors in code_actors.values() for a in actors}
                       | {a for actors in unmapped.values() for a in actors})
    header = "Actors by Targeted Region"
    if filter_code:
        header += f" [{filter_code.upper()}]"
    total_regions = len(sorted_codes) + len(sorted_unmapped)
    print(f"=== {header} ({total_actors} actors, {total_regions} regions) ===\n")

    for code, actors in sorted_codes:
        label = _REGION_NAMES.get(code) or COUNTRY_NAMES.get(code, code)
        names = sorted(actors)
        print(f"  {code:<4} {label} — {len(names)} actors")
        for i in range(0, len(names), 4):
            row = names[i:i + 4]
            print(f"    {', '.join(row)}")
        print()

    # Show unmapped entries (orgs, companies, etc.) at the end
    if sorted_unmapped:
        print("  --- Other (unmapped) ---\n")
        for val, actors in sorted_unmapped:
            names = sorted(actors)
            print(f"       {val} — {len(names)} actors")
            for i in range(0, len(names), 4):
                row = names[i:i + 4]
                print(f"    {', '.join(row)}")
            print()


def _list_by_industry(coll):
    """Group actors by targeted industry/sector."""
    pipeline = [
        {"$match": {"targeted_sectors.0": {"$exists": True}}},
        {"$unwind": "$targeted_sectors"},
        {"$group": {"_id": "$targeted_sectors", "actors": {"$addToSet": "$name"},
                     "count": {"$sum": 1}}},
        {"$sort": {"count": -1}},
    ]
    results = list(coll.aggregate(pipeline))
    if not results:
        print("No actors with targeted industry data found.")
        return

    total_actors = len({a for r in results for a in r["actors"]})
    print(f"=== Actors by Targeted Industry ({total_actors} actors, {len(results)} industries) ===\n")
    for r in results:
        names = sorted(r["actors"])
        print(f"  {r['_id']} — {r['count']} actors")
        for i in range(0, len(names), 4):
            row = names[i:i + 4]
            print(f"    {', '.join(row)}")
        print()


def _code_to_region_names(code):
    """Return all targeted_countries name variants that map to a given code."""
    code = code.upper()
    names = set()
    for name, c in _NAME_TO_CODE.items():
        if c == code:
            names.add(name)
    # Also include the code itself and common casings
    names.add(code.lower())
    names.add(code)
    # Build case-insensitive set for $in matching
    expanded = set()
    for n in names:
        expanded.add(n)
        expanded.add(n.title())
        expanded.add(n.upper())
        expanded.add(n.capitalize())
    return list(expanded)


def _find_actors_targeting(coll, code):
    """Find all actors whose targeted_countries maps to the given code."""
    names = _code_to_region_names(code)
    return list(coll.find(
        {"targeted_countries": {"$in": names}},
        {"_id": 0},
    ).sort("name", 1))


_COUNTRY_ENTITIES = {
    "SE": ["Stockholm", "Gothenburg", "Malmö", "Uppsala", "Linköping",
           "Ericsson", "Volvo", "SAAB", "Karolinska", "KTH", "Riksdag"],
    "US": ["Washington", "New York", "Pentagon", "NSA", "CISA", "FBI",
           "Silicon Valley", "Congress", "White House"],
    "DE": ["Berlin", "Munich", "Frankfurt", "Siemens", "Bundestag",
           "Deutsche Telekom", "Hamburg", "Cologne"],
    "GB": ["London", "GCHQ", "NHS", "Parliament", "Manchester",
           "Edinburgh", "BAE Systems"],
    "FR": ["Paris", "ANSSI", "Thales", "Airbus", "Lyon", "Marseille"],
    "JP": ["Tokyo", "Osaka", "Mitsubishi", "Sony", "NEC", "NTT"],
    "AU": ["Canberra", "Sydney", "Melbourne", "ASD", "ACSC"],
    "CA": ["Ottawa", "Toronto", "Montreal", "CSE", "RCMP"],
    "IL": ["Tel Aviv", "Jerusalem", "IDF", "Mossad", "Unit 8200"],
    "UA": ["Kyiv", "Odessa", "Kharkiv", "CERT-UA"],
    "NO": ["Oslo", "Bergen", "Equinor", "Telenor", "NSM"],
    "FI": ["Helsinki", "Nokia", "F-Secure"],
    "DK": ["Copenhagen", "Maersk", "Novo Nordisk"],
    "NL": ["Amsterdam", "The Hague", "NCSC-NL", "Philips"],
    "PL": ["Warsaw", "Krakow", "CERT Polska"],
    "KR": ["Seoul", "Samsung", "LG", "KISA"],
    "IN": ["New Delhi", "Mumbai", "Bangalore", "CERT-In"],
    "TW": ["Taipei", "TSMC", "Foxconn"],
}


def _print_drill_report(r):
    """Print one threat report in drill-down format."""
    print(f"  [{r.get('published', '?')}] {r['title'][:72]}")
    print(f"    source: {r.get('source', '?')}")
    if r.get("url"):
        print(f"    url: {r['url']}")
    rpt_actors = ", ".join(a["name"] for a in r.get("actors", []) if a.get("name"))
    if rpt_actors:
        print(f"    actors: {rpt_actors}")
    malware = r.get("malware", []) + r.get("tools", [])
    if malware:
        print(f"    malware/tools: {', '.join(malware[:8])}")
    rpt_cves = r.get("cves", [])
    if rpt_cves:
        print(f"    CVEs: {', '.join(rpt_cves[:8])}")
    summary = r.get("summary", "")
    if summary:
        print(f"    {summary[:120]}")
    print()


def _cmd_profile_drill(db, code, region_label, actors, drill):
    """Drill into a specific industry for a region profile."""
    # --- Filter actors targeting this industry ---
    drill_re = re.compile(re.escape(drill), re.IGNORECASE)
    matched = [a for a in actors if any(drill_re.search(s) for s in a.get("targeted_sectors", []))]

    print(f"{'='*60}")
    print(f"  {region_label} ({code}) — {drill} Drill-Down")
    print(f"{'='*60}")

    # --- Section A: Matching actors ---
    catalog = _load_mitre_catalog(db)

    print(f"\n  --- Actors Targeting {drill} ({len(matched)}/{len(actors)}) ---\n")
    if not matched:
        print(f"  No actors targeting both {region_label} and {drill}")
    else:
        for actor in matched:
            suffix = []
            c = actor.get("country") or "??"
            if actor.get("mitre_id"):
                suffix.append(f"MITRE:{actor['mitre_id']}")
            if actor.get("motivation"):
                suffix.append(actor["motivation"])
            tag = f"  [{', '.join(suffix)}]" if suffix else ""
            # Dark web indicators
            dw = actor.get("darkweb")
            dw_str = ""
            if dw:
                parts = []
                n_onion = len(dw.get("onion_urls", []))
                n_tg = len(dw.get("telegram", []))
                if n_onion:
                    parts.append(f"{n_onion} onion")
                if n_tg:
                    parts.append(f"{n_tg} telegram")
                attacks = dw.get("attack_types", [])
                if attacks:
                    parts.append(", ".join(attacks))
                dw_str = f"  \u2620 {', '.join(parts)}" if parts else "  \u2620"
            print(f"  {actor['name']} ({c}){tag}{dw_str}")
            # Aliases
            aliases = [a for a in actor.get("aliases", []) if a != actor["name"]][:5]
            if aliases:
                print(f"    aka: {', '.join(aliases)}")

        # Union of techniques
        techniques = {}
        for a in matched:
            for t in a.get("mitre_techniques", []):
                techniques.setdefault(t, []).append(a["name"])
        if techniques:
            top = sorted(techniques.items(), key=lambda x: -len(x[1]))[:15]
            print(f"\n  MITRE Techniques ({len(techniques)} total):")
            for ttp, names in top:
                ttp_name = catalog.get(ttp, "")
                label = f"{ttp} {ttp_name}" if ttp_name else ttp
                print(f"    {len(names):>2}x  {label}")
                print(f"         {', '.join(sorted(names))}")

        # Union of software
        software = {}
        for a in matched:
            for s in a.get("mitre_software", []):
                software.setdefault(s, []).append(a["name"])
        if software:
            top = sorted(software.items(), key=lambda x: -len(x[1]))[:10]
            print(f"\n  MITRE Software ({len(software)} total):")
            for sw, names in top:
                sw_name = catalog.get(sw, "")
                label = f"{sw} {sw_name}" if sw_name else sw
                print(f"    {len(names):>2}x  {label}")
                print(f"         {', '.join(sorted(names))}")

        # Union of CVEs
        cves = {}
        for a in matched:
            for c in a.get("cves", []):
                cves.setdefault(c, []).append(a["name"])
        if cves:
            top = sorted(cves.items(), key=lambda x: -len(x[1]))[:10]
            print(f"\n  CVEs ({len(cves)} total):")
            for cve, names in top:
                print(f"    {len(names):>2}x  {cve}  ({', '.join(sorted(names))})")

    # --- Section B: Threat reports ---
    actor_names = {a["name"] for a in matched}
    # Also include all aliases to widen the net
    actor_aliases = set()
    for a in matched:
        actor_aliases.update(a.get("aliases", []))
    all_names = actor_names | actor_aliases

    region_re = re.compile(re.escape(region_label), re.IGNORECASE)
    report_query = {"$and": [
        {"targeted_industries": drill_re},
        {"$or": [
            {"targeted_regions": region_re},
            {"actors.name": {"$in": list(actor_names)}},
        ]},
    ]}
    _report_fields = {"title": 1, "url": 1, "source": 1, "published": 1,
                       "actors": 1, "targeted_regions": 1, "malware": 1,
                       "tools": 1, "cves": 1, "summary": 1, "_id": 0}
    reports = list(db.threat_reports.find(
        report_query, _report_fields,
    ).sort("published", -1).limit(20))

    # If no targeted_industries match, try broader: just region + industry in summary
    if not reports:
        report_query = {"$and": [
            {"$or": [
                {"targeted_industries": drill_re},
                {"summary": drill_re},
            ]},
            {"$or": [
                {"targeted_regions": region_re},
                {"actors.name": {"$in": list(actor_names)}},
                {"summary": region_re},
            ]},
        ]}
        reports = list(db.threat_reports.find(
            report_query, _report_fields,
        ).sort("published", -1).limit(20))

    # Classify each report: does it mention the region directly, or only via actor?
    direct = []   # report mentions region in targeted_regions or summary
    indirect = [] # report matched only because an actor targets this region
    for r in reports:
        regions = r.get("targeted_regions", [])
        summary = r.get("summary", "") or ""
        if any(region_re.search(reg) for reg in regions) or region_re.search(summary):
            direct.append(r)
        else:
            indirect.append(r)

    print(f"\n  --- Threat Reports ({len(reports)}) ---\n")
    if not reports:
        print(f"  No reports matching {drill} + {region_label}")
    else:
        if direct:
            print(f"  Reports mentioning {region_label} directly ({len(direct)}):\n")
            for r in direct:
                _print_drill_report(r)
        if indirect:
            if direct:
                print()
            print(f"  Reports via actors known to target {region_label} ({len(indirect)}):")
            print(f"  (actor targets {region_label} per catalog, but report may cover other regions)\n")
            for r in indirect:
                _print_drill_report(r)

    # --- Section C: Entity mentions ---
    country_name = COUNTRY_NAMES.get(code, region_label)
    keywords = [country_name, region_label] if region_label != country_name else [country_name]
    keywords.extend(_COUNTRY_ENTITIES.get(code, []))
    # Deduplicate
    keywords = list(dict.fromkeys(keywords))

    # Search report summaries for entity keywords
    entity_hits = []
    for r in reports:
        summary = r.get("summary", "")
        if not summary:
            continue
        for kw in keywords:
            if re.search(re.escape(kw), summary, re.IGNORECASE):
                entity_hits.append((kw, r.get("published", "?"), r["title"][:60], summary))
                break  # one hit per report is enough

    # Search MISP events for drill term + region
    event_query = {"$and": [
        {"Event.info": drill_re},
        {"$or": [
            {"Event.info": region_re},
            {"Event.Tag.name": region_re},
        ]},
    ]}
    events = list(db.events.find(
        event_query,
        {"Event.info": 1, "Event.date": 1, "_feed.name": 1, "_id": 0},
    ).sort("Event.date", -1).limit(10))

    if entity_hits or events:
        print(f"  --- Entity Mentions ---\n")
        if entity_hits:
            print(f"  Report summaries mentioning {region_label} entities:")
            for kw, date, title, summary in entity_hits:
                print(f"    [{date}] {title}")
                print(f"      keyword: {kw}")
            print()
        if events:
            print(f"  MISP events matching {drill} + {region_label}:")
            for e in events:
                ev = e.get("Event", {})
                feed = e.get("_feed", {}).get("name", "?")
                print(f"    [{ev.get('date', '?')}] {ev.get('info', '?')[:72]}")
                print(f"      feed: {feed}")
            print()


def cmd_profile(code, drill=None):
    """Region threat profile: actors by origin, industries, motivations, TTPs."""
    db = get_db()
    coll = db["threat_actors"]
    code = code.upper()
    region_label = _REGION_NAMES.get(code) or COUNTRY_NAMES.get(code, code)

    actors = _find_actors_targeting(coll, code)
    if not actors:
        print(f"No actors targeting {region_label} ({code})")
        return

    if drill:
        _cmd_profile_drill(db, code, region_label, actors, drill)
        return

    # --- Header ---
    origins = {}
    for a in actors:
        c = a.get("country")
        if c:
            origins.setdefault(c, []).append(a["name"])
    n_origins = len(origins)
    print(f"{'='*60}")
    print(f"  Threat Profile: {region_label} ({code})")
    print(f"  {len(actors)} threat actors from {n_origins} countries")
    print(f"{'='*60}")

    # --- Actors by origin ---
    print(f"\n  --- Actors by Origin ---\n")
    # Sort origins by count desc
    attributed = []
    unattributed = []
    for a in actors:
        if a.get("country"):
            attributed.append(a)
        else:
            unattributed.append(a)

    def _actor_line(actor):
        """Format one actor line with MITRE ID, motivation, and dark web indicators."""
        suffix = []
        if actor.get("mitre_id"):
            suffix.append(f"MITRE:{actor['mitre_id']}")
        if actor.get("motivation"):
            suffix.append(actor["motivation"])
        tag = f"  [{', '.join(suffix)}]" if suffix else ""
        # Dark web indicators
        dw = actor.get("darkweb")
        if dw:
            parts = []
            n_onion = len(dw.get("onion_urls", []))
            n_tg = len(dw.get("telegram", []))
            n_tw = len(dw.get("twitter", []))
            if n_onion:
                parts.append(f"{n_onion} onion site{'s' if n_onion > 1 else ''}")
            if n_tg:
                parts.append(f"{n_tg} telegram")
            if n_tw:
                parts.append(f"{n_tw} twitter")
            attacks = dw.get("attack_types", [])
            if attacks:
                parts.append(", ".join(attacks))
            tag += f"  \u2620 {', '.join(parts)}" if parts else "  \u2620"
        return f"    {actor['name']}{tag}"

    for origin_code, names in sorted(origins.items(), key=lambda x: -len(x[1])):
        origin_label = COUNTRY_NAMES.get(origin_code, origin_code)
        print(f"  {origin_code:<4} {origin_label} ({len(names)})")
        for a in sorted(names):
            actor = next((x for x in actors if x["name"] == a), None)
            if actor:
                print(_actor_line(actor))
            else:
                print(f"    {a}")
        print()

    if unattributed:
        print(f"  ??   Unknown origin ({len(unattributed)})")
        for a in sorted(unattributed, key=lambda x: x["name"]):
            print(_actor_line(a))
        print()

    # --- Targeted industries ---
    sectors = {}
    for a in actors:
        for s in a.get("targeted_sectors", []):
            sectors.setdefault(s, []).append(a["name"])

    if sectors:
        print(f"  --- Targeted Industries ({len(sectors)}) ---\n")
        for sector, names in sorted(sectors.items(), key=lambda x: -len(x[1])):
            pct = 100 * len(names) / len(actors)
            bar = "#" * int(pct / 4)
            print(f"  {len(names):>3}  {sector:<28} {bar} {pct:.0f}%")
        print()

    # --- Load MITRE catalog for ID→name resolution ---
    catalog = _load_mitre_catalog(db)

    # --- Top MITRE techniques ---
    techniques = {}
    for a in actors:
        for t in a.get("mitre_techniques", []):
            techniques.setdefault(t, []).append(a["name"])

    if techniques:
        top_ttps = sorted(techniques.items(), key=lambda x: -len(x[1]))[:15]
        print(f"  --- Top MITRE Techniques ({len(techniques)} total) ---\n")
        for ttp, names in top_ttps:
            ttp_name = catalog.get(ttp, "")
            label = f"{ttp} {ttp_name}" if ttp_name else ttp
            print(f"  {len(names):>3}x  {label}")
            print(f"       {', '.join(sorted(names))}")
        print()

    # --- Top malware/software ---
    software = {}
    for a in actors:
        for s in a.get("mitre_software", []):
            software.setdefault(s, []).append(a["name"])

    if software:
        top_sw = sorted(software.items(), key=lambda x: -len(x[1]))[:10]
        print(f"  --- Top MITRE Software ({len(software)} total) ---\n")
        for sw, names in top_sw:
            sw_name = catalog.get(sw, "")
            label = f"{sw} {sw_name}" if sw_name else sw
            print(f"  {len(names):>3}x  {label}")
            print(f"       {', '.join(sorted(names))}")
        print()

    # --- CVEs ---
    cves = {}
    for a in actors:
        for c in a.get("cves", []):
            cves.setdefault(c, []).append(a["name"])

    if cves:
        top_cves = sorted(cves.items(), key=lambda x: -len(x[1]))[:10]
        print(f"  --- Top CVEs ({len(cves)} total) ---\n")
        for cve, names in top_cves:
            print(f"  {len(names):>3}x  {cve}")
            print(f"       {', '.join(sorted(names))}")
        print()

    # --- Threat reports mentioning this region ---
    region_re = re.compile(re.escape(region_label), re.IGNORECASE)
    reports = list(db.threat_reports.find(
        {"$or": [
            {"targeted_regions": region_re},
            {"summary": region_re},
        ]},
        {"title": 1, "source": 1, "published": 1, "actors": 1,
         "targeted_industries": 1, "_id": 0},
    ).sort("published", -1).limit(10))

    if reports:
        print(f"  --- Recent Threat Reports ---\n")
        for r in reports:
            actor_names = ", ".join(
                a["name"] for a in r.get("actors", []) if a.get("name"))
            industries = ", ".join(r.get("targeted_industries", []))
            print(f"  [{r.get('published', '?')}] {r['title'][:72]}")
            if actor_names:
                print(f"    actors: {actor_names}")
            if industries:
                print(f"    industries: {industries}")
        print()


def cmd_show(query):
    db = get_db()

    # Try exact match first, then alias match, then regex
    actor = db.threat_actors.find_one({"name": query})
    if not actor:
        actor = db.threat_actors.find_one({"aliases": query})
    if not actor:
        pattern = re.compile(query, re.IGNORECASE)
        actor = db.threat_actors.find_one({"$or": [
            {"name": pattern},
            {"aliases": pattern},
        ]})

    if not actor:
        print(f"No actor found matching: {query}")
        return

    country = actor.get("country") or "?"
    mitre_id = actor.get("mitre_id") or "—"

    print(f"{'='*60}")
    print(f"  {actor['name']} ({country})  [{mitre_id}]")
    print(f"{'='*60}")

    aliases = actor.get("aliases", [])
    if aliases:
        print(f"\n  Aliases: {', '.join(aliases[:15])}")
        if len(aliases) > 15:
            print(f"    ... and {len(aliases) - 15} more")

    if actor.get("motivation"):
        print(f"\n  Motivation: {actor['motivation']}")

    desc = actor.get("description", "")
    if desc:
        # Truncate long descriptions
        if len(desc) > 500:
            desc = desc[:500] + "..."
        print(f"\n  Description:\n    {desc}")

    sectors = actor.get("targeted_sectors", [])
    if sectors:
        print(f"\n  Targeted sectors: {', '.join(sectors[:10])}")

    countries = actor.get("targeted_countries", [])
    if countries:
        print(f"  Targeted countries: {', '.join(countries[:10])}")

    techniques = actor.get("mitre_techniques", [])
    if techniques:
        print(f"\n  MITRE techniques ({len(techniques)}):")
        # Show in rows of 8
        for i in range(0, min(len(techniques), 24), 8):
            row = techniques[i:i+8]
            print(f"    {', '.join(row)}")
        if len(techniques) > 24:
            print(f"    ... and {len(techniques) - 24} more")

    software = actor.get("mitre_software", [])
    if software:
        print(f"\n  MITRE software ({len(software)}): {', '.join(software[:10])}")

    cves = actor.get("cves", [])
    if cves:
        print(f"\n  CVEs ({len(cves)}): {', '.join(cves[:10])}")

    sources = actor.get("sources", [])
    print(f"\n  Sources: {', '.join(sources)}")

    # Dark web intel
    dw = actor.get("darkweb")
    if dw:
        print(f"\n  --- Dark Web ---")
        for u in dw.get("onion_urls", [])[:5]:
            label = f" ({u['label']})" if u.get("label") else ""
            print(f"    .onion: {u['url'][:70]}{label}  [{u.get('status', '?')}]")
        for u in dw.get("clearnet_urls", [])[:3]:
            print(f"    web:    {u['url'][:70]}  [{u.get('status', '?')}]")
        for u in dw.get("telegram", [])[:3]:
            print(f"    tg:     {u['url']}  [{u.get('status', '?')}]")
        for u in dw.get("twitter", [])[:3]:
            print(f"    x:      {u['url']}")
        if dw.get("tox_ids"):
            print(f"    tox:    {dw['tox_ids'][0][:32]}...")
        attacks = dw.get("attack_types", [])
        if attacks:
            print(f"    attacks: {', '.join(attacks)}")

    refs = actor.get("refs", [])
    if refs:
        print(f"\n  References ({len(refs)}):")
        for ref in refs[:5]:
            print(f"    {ref}")
        if len(refs) > 5:
            print(f"    ... and {len(refs) - 5} more")
    print()


def main():
    if len(sys.argv) < 2:
        print("Usage: actors_cli.py <status|search|show|list|profile>")
        sys.exit(1)

    action = sys.argv[1]
    if action == "status":
        cmd_status()
    elif action == "search":
        if len(sys.argv) < 3:
            print('Usage: actors_cli.py search "APT28"')
            sys.exit(1)
        cmd_search(sys.argv[2])
    elif action == "show":
        if len(sys.argv) < 3:
            print('Usage: actors_cli.py show "APT28"')
            sys.exit(1)
        cmd_show(sys.argv[2])
    elif action == "list":
        if len(sys.argv) < 3:
            print("Usage: actors_cli.py list <origin|region|industry> [CODE]")
            sys.exit(1)
        filter_code = sys.argv[3] if len(sys.argv) > 3 else None
        cmd_list(sys.argv[2], filter_code)
    elif action == "profile":
        if len(sys.argv) < 3:
            print("Usage: actors_cli.py profile <CODE> [--drill <industry>]")
            sys.exit(1)
        code = sys.argv[2]
        drill = None
        if "--drill" in sys.argv:
            idx = sys.argv.index("--drill")
            drill = " ".join(sys.argv[idx + 1:])
        cmd_profile(code, drill=drill)
    else:
        print(f"Unknown action: {action}")
        sys.exit(1)


if __name__ == "__main__":
    main()
