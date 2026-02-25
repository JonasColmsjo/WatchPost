# Nordic & Northern European Threat Intelligence

A curated collection of OSINT threat intelligence sources for the Nordic and Northern European region.

## National CERT/CSIRT Organizations

### Sweden — CERT-SE
- **Website:** https://www.cert.se/en/
- **Parent org:** Swedish Civil Contingencies Agency (MSB), transitioning under FRA
- **RSS Feed:** `https://www.cert.se/feed.rss` (Swedish)
- **Advisory archive:** https://www.cert.se/arkiv
- **FIRST member:** https://www.first.org/members/teams/cert-se

### Finland — NCSC-FI
- **Website:** https://www.kyberturvallisuuskeskus.fi/en/homepage
- **Parent org:** Traficom (Finnish Transport and Communications Agency)
- **RSS Feeds:**
  - Main (English): `https://www.kyberturvallisuuskeskus.fi/feed/rss/en`
  - Vulnerabilities: `https://www.kyberturvallisuuskeskus.fi/sites/default/files/rss/vulns.xml`
  - News: `https://www.kyberturvallisuuskeskus.fi/sites/default/files/rss/news.xml`
  - Security Now: `https://www.kyberturvallisuuskeskus.fi/feed/rss/en/399`
- **Newsletter:** https://www.kyberturvallisuuskeskus.fi/en/ncsc-news/subscribe-our-newsletters
- **GitHub (tools):** https://github.com/ncsc-fi
- **ISAC program:** ~20 sector-specific groups (energy, finance, healthcare, logistics, IT, defense)
- **FIRST member:** https://www.first.org/members/teams/ncsc-fi

### Norway — NCSC-NO / NorCERT
- **Website:** https://nsm.no/areas-of-expertise/cyber-security/norwegian-national-cyber-security-centre-ncsc/
- **Parent org:** NSM (Norwegian National Security Authority)
- **RSS Feed:** `https://nsm.no/fagomrader/digital-sikkerhet/nasjonalt-cybersikkerhetssenter/varsler-fra-ncsc/rss/` (Norwegian)
- **VDI sensor network:** National IDS deployed at critical infrastructure; shares indicator sets with participants
- **FIRST member:** https://www.first.org/members/teams/ncsc-no

### Denmark — CFCS (Centre for Cyber Security)
- **Website:** https://www.cfcs.dk/en/
- **Parent org:** Danish Defence Intelligence Service (DDIS/FE)
- **Threat assessments (English PDFs):**
  - All reports: https://www.cfcs.dk/en/cybertruslen/threat-assessments/
  - Additional reports: https://www.cfcs.dk/en/cybertruslen/reports/
- **Sector-specific assessments:** Energy, railways, research/universities

### Denmark — DKCERT (Research/Education)
- **Website:** https://www.cert.dk/en
- **Parent org:** DeiC (Danish e-Infrastructure Consortium)
- **RSS Feed:** `https://www.cert.dk/news/rss` (Danish)
- **FIRST member:** https://www.first.org/members/teams/dkcert

### Iceland — CERT-IS
- **Website:** https://cert.is/
- **RFC-2350:** https://cert.is/um-okkur/rfc-2350/
- **Role:** National CERT, 24/7 for critical infrastructure
- **FIRST member:** https://www.first.org/members/teams/cert-is

### Estonia — CERT-EE (Baltic neighbor)
- **RSS Feed:** `https://www.ria.ee/et/news-feed/all/feed` (Estonian)

### Latvia — CERT.LV (Baltic neighbor)
- **RSS Feed:** `https://cert.lv/en/feed/rss/all` (English)

---

## MISP Communities

### Danish MISP Community
- **Instance:** https://dk.ecrimelabs.net
- **Operator:** eCrimeLabs
- **Requirements:** Organization with Danish CVR number
- **Contact:** misp@ecrimelabs.dk
- **Details:** https://www.ecrimelabs.com/danish-misp-user-group

### CIRCL MISPPRIV (International)
- **Website:** https://www.circl.lu/misp/
- **Members:** 1100+ international organizations
- **Sectors:** Private companies, financial, IT security
- **Contact:** info@circl.lu

### CIRCL n/g CSIRT Community
- **Website:** https://www.circl.lu/misp/
- **Access:** National/governmental CSIRTs in the EEA
- **Contact:** info@circl.lu

### NATO MISP Community
- **Instance:** https://misp.ncirc.nato.int
- **Access:** Official government cyber defense entities from NATO nations (all Nordics are NATO members)
- **Contact:** mispsupport@ncia.nato.int

### X-ISAC
- **Website:** https://www.x-isac.org/
- **Role:** Supporting ISACs and information sharing communities across sectors

---

## Regional Cooperation Initiatives

### Nordic CERT Cooperation (NCC)
- **Members:** CERT-SE, NCSC-FI, NCSC-NO, CFCS, CERT-IS
- **Purpose:** Information sharing between Nordic national CERTs

### Nordic Financial CERT (NFCERT)
- **Website:** https://www.nfcert.org
- **FIRST member:** https://www.first.org/members/teams/nordic_financial_cert
- **Trusted Introducer:** https://www.trusted-introducer.org/trusted-introducer/directory/teams/nfcert-no/
- **Key output:** Annual "Cyber Threat Landscape" report (TLP:CLEAR, freely downloadable)
- **Membership:** Nordic financial sector organizations

### Nordic-Baltic Cyber Consortium (NBCC)
- **HQ:** Copenhagen, Denmark
- **Members:** Denmark, Estonia, Finland, Iceland, Latvia, Lithuania, Norway
- **Timeline:** 2026–2029
- **Funding:** ~EUR 14 million (EU Digital Europe Programme)
- **Features:**
  - Regional data-sharing platform
  - Shared commercial threat intel procurement
  - AI-based threat analysis
  - Cross-national Cyber-Hub for real-time situational awareness

### NORDUnet CERT (Research/Education)
- **Website:** https://nordu.net/network-operations/cert/
- **Members:** SUNET (SE), Sikt (NO), RHnet (IS), DeiC (DK), FUNET (FI)

### CERT-EU
- **Website:** https://cert.europa.eu/
- **Publications:** https://cert.europa.eu/publications/threat-intelligence/2025
- **Relevance:** Sweden, Finland, Denmark as EU members

---

## Free OSINT Feeds (for MISP ingestion)

### CIRCL OSINT Feed (default in every MISP install)
- **URL:** `https://www.circl.lu/doc/misp/feed-osint`

### eCrimeLabs Metasploit CVE Feed
- **URL:** `https://feeds.ecrimelabs.net/data/metasploit-cve`

### MISP Default Feeds
- **Full list:** https://www.misp-project.org/feeds/
- **Feed metadata JSON:** https://github.com/MISP/MISP/blob/2.4/app/files/feed-metadata/defaults.json
- **Includes 80+ feeds:** abuse.ch (SSL blocklist, Feodo, URLhaus, MalwareBazaar, ThreatFox), Bambenek DGA, PhishTank, AlienVault OTX, and many more

### Curated CERT Feed Lists
- **Pulsedive CertRSS:** https://github.com/pulsedive/certrss
- **crypto-cypher CERT-Alerts:** https://github.com/crypto-cypher/CERT-Alerts

---

## RSS Feed Quick Reference

| Country   | Source    | Feed URL                                                          | Lang    |
|-----------|-----------|-------------------------------------------------------------------|---------|
| Sweden    | CERT-SE   | `https://www.cert.se/feed.rss`                                    | Swedish |
| Finland   | NCSC-FI   | `https://www.kyberturvallisuuskeskus.fi/feed/rss/en`              | English |
| Finland   | NCSC-FI   | `https://www.kyberturvallisuuskeskus.fi/sites/default/files/rss/vulns.xml` | Finnish |
| Norway    | NCSC-NO   | `https://nsm.no/.../varsler-fra-ncsc/rss/`                       | Norwegian |
| Denmark   | DKCERT    | `https://www.cert.dk/news/rss`                                    | Danish  |
| Estonia   | CERT-EE   | `https://www.ria.ee/et/news-feed/all/feed`                       | Estonian |
| Latvia    | CERT.LV   | `https://cert.lv/en/feed/rss/all`                                | English |

---

## Nordic-Origin Threat Intel Tools & Companies

### Arctic Security (Oulu, Finland)
- **Website:** https://www.arcticsecurity.com/
- **Products:**
  - Arctic NCSC Feed — pre-vetted threat data for NCSCs/CSIRTs
  - Arctic Hub — national cyber defense aggregation platform
  - Arctic Node — automated security alert distribution

### Badrap (Finland)
- **Website:** https://badrap.io/
- **Role:** Free threat intel for network exposure/abuse
- **Integrates with:** NCSC-FI via Traficom app
- **Docs:** https://docs.badrap.io/apps/traficom.html

### eCrimeLabs (Denmark)
- **Website:** https://www.ecrimelabs.com
- **Services:** Hosted/managed MISP instances, Danish MISP community, Metasploit CVE feed
- **Managed MISP:** https://www.ecrimelabs.com/hosted-and-managed-misp

---

## Public Threat Reports (English, freely downloadable)

| Report | Source | URL |
|--------|--------|-----|
| Cyber Threat Against Denmark (Annual) | CFCS | https://www.cfcs.dk/en/cybertruslen/threat-assessments/ |
| Nordic Financial Sector CTL (Annual) | NFCERT | https://www.nfcert.org |
| Risiko (Annual) | NSM Norway | https://nsm.no/ |
| National Security Overview | Supo Finland | https://supo.fi/en/frontpage |

---

## No Public Nordic TAXII/STIX Endpoints

Nordic threat sharing primarily uses:
- MISP federated sync between instances
- RSS/Atom advisory feeds
- TLP:CLEAR PDF reports
- Bilateral sharing within NCC
- Sector-specific ISACs (especially Finland's ~20 groups)

For STIX/TAXII, Nordic organizations typically use AlienVault OTX (free) or Anomali STAXX, or ingest STIX data via MISP's built-in import/export.

---

## Getting Started

### Immediate (no membership needed)
1. Subscribe to all Nordic CERT RSS feeds listed above
2. Download CFCS and NFCERT annual threat reports
3. Install MISP and enable the 80+ default OSINT feeds
4. Enable CIRCL OSINT feed for curated IoCs

### With organizational membership
1. Join Danish MISP Community (requires Danish CVR)
2. Apply for CIRCL MISPPRIV (international, open to companies)
3. Explore NFCERT membership (Nordic financial sector)
4. Contact national CERT for sector-specific ISAC membership (especially Finland)

### Coming soon (2026–2029)
- Nordic-Baltic Cyber Consortium (NBCC) shared platform and threat intel procurement
