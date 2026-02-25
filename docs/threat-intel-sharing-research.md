# Threat Intelligence Sharing Platforms Research

*Research compiled 2026-02-12*

## Overview

This document covers non-commercial, cooperative threat intelligence sharing platforms and communities where private sector companies share information — with a focus on **threat actor intelligence** (TTPs, attribution, campaigns, infrastructure, motivations), not just IOCs/malware indicators.

---

## 1. Open Source Platforms

### MISP (Malware Information Sharing Platform)
- The gold standard for structured threat intel sharing
- Open source, self-hosted, widely adopted by CERTs and private sector
- Supports STIX/TAXII, custom taxonomies, correlation
- Many community "feeds" available for free
- The **MISP Galaxy** system has detailed threat actor profiles (groups, campaigns, tools, attack patterns)
- The **threat-actor galaxy** maps to MITRE groups and includes aliases, motivation, country of origin, known targets
- Organizations can share **MISP Events** that describe full campaigns with actor attribution
- https://www.misp-project.org

### OpenCTI
- Open source cyber threat intelligence platform (by Filigran)
- Ingests STIX 2.1 natively, integrates with MISP
- Arguably the best open platform for **actor-centric** analysis
- Native support for modeling threat actors, intrusion sets, campaigns, and relationships
- Knowledge graph approach — trace actor -> campaign -> TTPs -> infrastructure -> victims
- Ingests from MITRE ATT&CK, MISP, and community connectors

### TheHive / Cortex
- Incident response + observable analysis platform
- Integrates with MISP for intel sharing

### MITRE ATT&CK
- Shared vocabulary for TTPs — the backbone everyone references
- Group profiles with mapped techniques, software, and referenced reports

---

## 2. Industry ISACs (Information Sharing and Analysis Centers)

### Background

ISACs were created after **Presidential Decision Directive 63 (1998)** — the US government recognized it couldn't protect critical infrastructure alone and needed the private sector to self-organize. They're **non-profit, member-funded organizations** governed by boards drawn from member companies.

### Major ISACs by Sector

| ISAC | Sector |
|------|--------|
| **FS-ISAC** | Financial services |
| **IT-ISAC** | Information technology |
| **H-ISAC** | Healthcare |
| **OT-ISAC** | Operational technology |
| **E-ISAC** | Energy/electricity |
| **Auto-ISAC** | Automotive |
| **REN-ISAC** | Research & education |
| **MS-ISAC / EI-ISAC** | State/local gov & elections |
| **RH-ISAC** | Retail & hospitality |

---

## 3. How ISACs Work in Practice

### Membership Tiers

Most ISACs have tiered membership:

| Tier | Typical cost | What you get |
|------|-------------|--------------|
| **Basic/Associate** | Free – low thousands/yr | Alerts, IOC feeds, mailing lists |
| **Full/Core** | $5K–$50K/yr (varies by company size) | All-hands calls, working groups, TLP:AMBER intel |
| **Executive/Premium** | $50K+ | Board access, classified briefings, strategic intel |

### Day-to-Day Information Flow

#### Alerts & Advisories (one-to-many)
- ISAC staff analysts publish bulletins — "we're seeing X actor targeting the sector via Y"
- Range from TLP:CLEAR (reshare freely) to TLP:AMBER (members only)
- Often faster than vendor or government advisories because they come from peers seeing attacks in real time

#### Member-to-Member Sharing (many-to-many)
- **Mailing lists / Slack / Teams channels** — someone posts "anyone else seeing scanning on port X from this range?" and within hours gets responses
- **MISP instances** — the ISAC operates a shared MISP, members push events, everyone benefits
- **Analyst-to-analyst calls** — scheduled (weekly/biweekly) or ad-hoc during active incidents

#### Crisis Calls (event-driven)
- When something big hits (SolarWinds, Log4Shell, MOVEit), the ISAC spins up an **emergency call within hours**
- Hundreds of member analysts join
- Format: "here's what we know, here's what we're seeing, who else is affected, what mitigations are working"
- Often the single most valuable thing an ISAC provides

#### Working Groups (ongoing)
- Smaller groups focused on topics: ransomware, cloud security, OT/ICS, threat actor tracking
- Deepest trust relationships — 10-30 analysts who know each other
- Where the TLP:RED conversations happen

### The Trust Model

- **TLP (Traffic Light Protocol) is law:**
  - TLP:RED — only the people in the room/call
  - TLP:AMBER — share within your organization only
  - TLP:AMBER+STRICT — only the team that received it
  - TLP:GREEN — share within the community
  - TLP:CLEAR — public
- **Chatham House Rule** is common — use the information but never attribute who said it
- **Trust is built slowly** — new members lurk for months, contribute small things, build relationships
- **Free rider problem is real** — ISACs track contribution metrics and nudge quiet members

### Actor-Specific Intelligence Shared in ISACs

- Pre-publication attribution ("we've attributed this campaign to APT-X based on infrastructure overlap")
- Actor TTP shifts ("this group switched from spearphishing to supply chain")
- Targeting patterns ("they're going after companies in our sector with revenue > $1B")
- **Failed attacks** — uniquely valuable, vendors only write about successes
- Victim deconfliction — figuring out if other members are also compromised

### Typical Week for a Participating Analyst

- **Monday** — check ISAC mailing list digest, pull new events from shared MISP
- **Tuesday** — join weekly analyst call (30-60 min), hear 2-3 member presentations
- **Wednesday** — post own finding to the list
- **Thursday** — respond to another member's query
- **Ad-hoc** — crisis call if something breaks, DM peer analysts

### Limitations

- Quality varies enormously between ISACs
- Legal concerns — antitrust and liability (CISA Act of 2015 provides liability protection)
- Attribution disagreements — members may disagree on who's behind an attack
- Speed vs. accuracy tradeoff during crises
- Resource requirement — need at least one dedicated analyst to get real value

---

## 4. IT-ISAC Deep Dive

### Overview
- Founded in 2000, non-profit, **100% member-funded**
- 120+ member companies across IT, food & agriculture, and elections industries
- Started US-only but now accepts **international members**
- Contact: membership@it-isac.org

### Membership Tiers & Pricing

| Tier | Annual cost |
|------|------------|
| **Bronze** | From ~$3,000/yr |
| **Silver** | Higher (not public) |
| **Gold** | Highest (not public) |

Pricing scales with company size/revenue. For a medium-sized company (~EUR 100M turnover), expect somewhere in the $10K-$25K/yr range (estimate — contact IT-ISAC for exact pricing).

### Special Interest Groups (SIGs)

| SIG | Focus |
|-----|-------|
| **Security Intelligence SIG** | Advanced threat detection, threat actor tracking, enterprise risk — most relevant for actor-centric intel |
| **Data Center SIG (DC-SIG)** | Cyber threat intel specific to data center infrastructure |
| **Insider Threat SIG** | Identifying malicious and non-malicious insider threats; tools, processes, policies |
| **Elections Industry SIG** | Voting technology providers, election security challenges |

### Sharing Platform: Splunk Intelligence Management (formerly TruSTAR)

IT-ISAC does **not** use MISP or OpenCTI as their central platform. They use the **Community Edition of Splunk Intelligence Management**.

How it works:
- Every indicator IT-ISAC receives is submitted into the platform
- Members pull indicators via **automated API connections** or **STIX/TAXII**
- Thousands of indicators shared per week
- Members can set up **keyword searches and filters** (subscribe to specific APT groups, malware families, indicator types)
- Platform **correlates indicators across cases and submissions** from different members
- Also ingests automated feeds from DHS/CISA

#### Why TruSTAR/Splunk and not MISP?
- Members use diverse security stacks — TruSTAR/Splunk integrates with whatever SIEM/SOAR members already run
- STIX/TAXII as the common transport layer
- Easier onboarding for members without dedicated CTI teams

#### Using MISP/OpenCTI Alongside IT-ISAC
The STIX/TAXII compatibility means you can:
1. Pull IT-ISAC indicators into your own MISP instance via TAXII
2. Feed them into OpenCTI via STIX connectors
3. Correlate IT-ISAC data with other sources (CIRCL feeds, Abuse.ch, etc.)

Flow: **IT-ISAC (Splunk/TAXII) -> your MISP/OpenCTI instance -> your SOC/SIEM**

### Beyond the Platform: Human Channels
- SIG calls and meetings (where actor-level intel lives)
- **175+ adversary attack playbooks** — collaboratively authored, documenting actor TTPs
- Ransomware trackers
- Email lists and chat channels
- IT-ISAC staff analyst reports (vendor-agnostic)

---

## 5. MS-ISAC (Multi-State ISAC)

### Overview
- Operated by the **Center for Internet Security (CIS)**, funded by **CISA (DHS)**
- Designated ISAC for US state, local, tribal, and territorial (SLTT) government
- Sister organization: **EI-ISAC** (Elections Infrastructure ISAC)
- **Free** for qualifying government entities

### Services
- **24/7 Security Operations Center (SOC)** — monitors for members, sends alerts, assists during incidents
- **Incident response assistance** — hands-on help (e.g., ransomware recovery)
- **Albert sensors** — network monitoring IDS sensors deployed at member networks (free)
- **Malicious Domain Blocking & Reporting (MDBR)** — free DNS filtering
- **Vulnerability scanning** — free external assessments
- **Threat intel feeds & advisories** tailored to government targets
- **Tabletop exercises**
- **Weekly threat briefings & calls**

### Eligibility
- US state, county, and city governments
- US tribal nations and territorial governments
- Public K-12 school districts and public universities
- Other public entities (libraries, courts, utilities)
- **Not open to European municipalities**

### European Equivalents for Municipalities
- **CERT-SE (MSB)** — Sweden's national CERT, closest contact point for Swedish kommuner
- **MSB** — provides cybersecurity guidance and incident support for Swedish public sector
- **SKR (Sveriges Kommuner och Regioner)** — has IT security working groups for municipalities
- **UK NCSC CiSP** — Cyber Security Information Sharing Partnership, open to UK public sector
- **Netherlands NCSC** — sector-specific sharing groups including government
- **Germany BSI** — CERT services for German public sector
- **NIS2 Directive** — pushing more mandatory sharing in Europe (effective Oct 2024)

---

## 6. Other Trust Groups & Communities

| Organization | Description |
|-------------|-------------|
| **FIRST** | Global CSIRT community; CTI SIG focuses on threat actor intel sharing |
| **TF-CSIRT / Trusted Introducer** | European CSIRT trust network |
| **CIRCL (Luxembourg CERT)** | Operates public MISP feeds and community instances |
| **Cyber Threat Alliance (CTA)** | Vendor-neutral sharing among cybersecurity companies |
| **CISA AIS** | US gov Automated Indicator Sharing program, free STIX/TAXII feed |
| **CISA JCDC** | Joint Cyber Defense Collaborative, invitation-based, classified briefings |

---

## 7. Free Threat Intel Feeds & Tools

| Source | Description |
|--------|-------------|
| **AlienVault OTX** | Open threat exchange with community-contributed pulses |
| **Abuse.ch** | URLhaus, MalwareBazaar, ThreatFox, Feodo Tracker (all free) |
| **PhishTank** | Community-driven phishing URL database |
| **Malpedia (Fraunhofer FKIE)** | Curated malware & actor database with report references |
| **Pulsedive** | Community threat intel with free tier |
| **Vx-underground** | Malware samples, actor communications, leak site activity |
| **ransomwatch** | Tracks ransomware group activity and leak sites |

---

## 8. Free Actor-Centric Threat Intelligence

Unlike IOC feeds (hashes, IPs, domains), actor-centric intel focuses on **who** is attacking, **how** they operate, **why**, and **what's changing** in their tradecraft. A surprising amount of this is available for free.

### Structured Actor Databases

#### MITRE ATT&CK Groups
- https://attack.mitre.org/groups/
- The canonical reference — profiles for ~140+ tracked groups with mapped TTPs, software, campaigns
- Dedicated [Campaigns](https://attack.mitre.org/campaigns/) section linking actors to specific operations
- All available as STIX 2.0 bundles on GitHub for direct ingestion into MISP/OpenCTI
- Free, maintained by MITRE

#### MISP Galaxy — Threat Actor Clusters
- https://misp-galaxy.org/threat-actor/
- Extensive actor profiles with aliases, motivation, country of origin, known targets
- Queryable via a **free public API**: https://www.misp-project.org/tai/
- Lookup any actor by name, synonym, or UUID — returns structured data
- Source: https://github.com/MISP/misp-galaxy/blob/main/clusters/threat-actor.json

#### Malpedia (Fraunhofer FKIE)
- https://malpedia.caad.fkie.fraunhofer.de/actors
- Maps malware families to actor groups, cross-referenced with MISP Galaxy
- Links to primary source reports for each actor
- Free, curated by researchers

#### GapMATRIX (IncidentBuddy)
- https://incidentbuddy.ai/gapmatrix
- 257 threat actors, 835 ATT&CK techniques, all cited
- Entire dataset is open source on GitHub — fork, build on, contribute

### Vendor-Published Actor Intel (free tiers)

#### Google Threat Intelligence / Mandiant
- https://cloud.google.com/security/resources/insights/apt-groups
- https://www.mandiant.com/threats
- Currently tracking **615 threat actors**
- Free access to threat intelligence portal with actor profiles, aliases, targeted industries/regions, associated malware, campaigns
- Aggregates Mandiant research + MISP + MITRE
- Can follow specific actors to get notifications on new activity

#### CrowdStrike Adversary Universe
- Free actor profiles with their naming convention (FANCY BEAR, SCATTERED SPIDER, etc.)
- TTPs, targeting, and motivation summaries

#### Microsoft Threat Actor Naming
- Free blog posts and profiles using weather-based naming (Midnight Blizzard, etc.)
- Detailed campaign write-ups

### Ransomware Actor Tracking (free)

#### ransomware.live
- https://www.ransomware.live
- Tracks active ransomware groups, leak sites, victim posts in real time
- Created by security researcher Julien Mousqueton

#### Ransom-DB
- https://www.ransom-db.com
- Real-time ransomware group activity and victim tracking

### Curated Report Collections

#### APTnotes
- Repository of publicly available papers/blogs sorted by year, associated with vendor-defined APT groups
- GitHub-hosted, community maintained

#### BushidoUK Adversary Intelligence List
- https://github.com/BushidoUK/Open-source-tools-for-CTI/blob/master/Adversary%20Intelligence.md
- Curated list of free adversary intelligence tools and sources

#### awesome-threat-intelligence
- https://github.com/hslatman/awesome-threat-intelligence
- Comprehensive curated list of threat intelligence resources

### Community / Aggregation

#### AlienVault OTX
- 65,000+ participants, 140 countries
- Community "pulses" often include actor attribution and campaign context, not just IOCs

#### CIRCL MISP Community
- Free to join, includes actor-tagged events from contributing organizations

### Recommended Free Actor-Centric Stack

```
MITRE ATT&CK (actor profiles + TTPs)
    |
MISP Galaxy (enriched actor data, API-queryable)
    |
Malpedia (actor-to-malware mapping + source reports)
    |
Google/Mandiant free portal (615 actors, campaign tracking)
    |
Vendor blogs (Mandiant, CrowdStrike, Microsoft, Secureworks — all free to read)
    |
ransomware.live / Ransom-DB (ransomware actor tracking)
```

Feed all of this into a self-hosted **OpenCTI** instance for a solid actor-centric intelligence platform at zero cost — just the time to set it up and maintain it.

### What Free Sources Don't Give You

The gap compared to paid/ISAC intel:
- **Pre-publication intelligence** — free sources lag weeks/months behind what ISACs share
- **Failed attack details** — vendors only write about successful compromises
- **Peer company experiences** — "we saw this actor targeting our sector with this new TTP last Tuesday"
- **TLP:AMBER/RED context** — the nuanced, sensitive details that can't be published
- **Victim deconfliction** — knowing if other companies in your sector are also being targeted right now

---

## 9. Standards & Protocols

| Standard | Purpose |
|----------|---------|
| **STIX 2.1** | Structured language for threat intel |
| **TAXII** | Transport protocol for STIX data |
| **TLP** | Traffic Light Protocol — controls on redistribution |

---

## 10. Recommended Starting Point

For building a threat intel sharing capability from scratch:

1. **Deploy MISP** — self-host or use a community instance
2. **Subscribe to free feeds** (CIRCL, Abuse.ch, OTX)
3. **Join your sector's ISAC** — most valuable for contextual, peer-shared intel
4. **Register with CISA AIS** if US-based
5. **Consider OpenCTI** on top of MISP for analyst workflows and actor tracking
6. **Apply for FIRST membership** if you have a CSIRT function

| Goal | Start here |
|------|-----------|
| Model actors internally | OpenCTI + MITRE ATT&CK |
| Share/receive actor intel with peers | Join sector ISAC + FIRST |
| Track ransomware actors | ransomwatch + Abuse.ch |
| Enrich with public reports | Malpedia + vendor blogs |

---

## Sources

- https://www.it-isac.org/
- https://www.it-isac.org/special-interest-groups
- https://www.it-isac.org/faq
- https://www.first.org/members/teams/it-isac
- https://www.splunk.com/en_us/blog/security/partner-spotlight-it-isac-members-automate-and-simplify-intelligence-sharing-with-trustar.html
- https://docs.splunk.com/Documentation/SIM/current/Apps/TAXIIServer
- https://www.splunk.com/en_us/blog/learn/isacs-information-sharing-analysis-centers.html
- https://www.anomali.com/blog/the-power-of-active-collaboration-in-isacs-isaos-and-security-interest-groups
- https://www.cisecurity.org/ms-isac
- https://www.fsisac.com/membershiptiers-chart
- https://www.misp-project.org/
- https://www.nationalisacs.org/members
- https://attack.mitre.org/groups/
- https://attack.mitre.org/campaigns/
- https://misp-galaxy.org/threat-actor/
- https://github.com/MISP/threat-actor-intelligence-server
- https://malpedia.caad.fkie.fraunhofer.de/actors
- https://incidentbuddy.ai/gapmatrix
- https://cloud.google.com/security/resources/insights/apt-groups
- https://www.mandiant.com/threats
- https://www.ransomware.live
- https://www.ransom-db.com
- https://github.com/BushidoUK/Open-source-tools-for-CTI/blob/master/Adversary%20Intelligence.md
- https://github.com/hslatman/awesome-threat-intelligence
