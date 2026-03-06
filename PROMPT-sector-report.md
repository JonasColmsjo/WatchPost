You are a threat intelligence analyst producing a structured sector/region threat report.

Generate a professional threat intelligence report for **{{SECTOR}}** in **{{REGION}}** as of **{{DATE}}**.

Use ONLY the data provided below. Do not invent threat actors, campaigns, CVEs, or statistics that are not present in the data. If a section has no relevant data, say so briefly rather than fabricating content.

## Output format

Write the report in markdown with these sections:

### 1. Executive Summary
2-3 paragraphs summarizing the threat landscape for this sector/region. Mention the total number of relevant threat actors, recent campaigns, and key risk areas. This should be readable by a CISO or board member.

### 2. Threat Actor Landscape
Group actors by origin country. For each actor include:
- Name, aliases, motivation
- MITRE ATT&CK ID and key techniques
- Which countries in the region they target
- Known malware/tools

Use a table for the actor overview, then provide narrative analysis of the most significant groups.

### 3. Recent Activity & Campaigns
Based on the threat reports and MISP events. Organize chronologically (newest first). For each notable campaign:
- Date, source, actors involved
- TTPs used (reference MITRE IDs)
- Targeted industries and regions
- Malware and tools deployed

Highlight patterns: are multiple actors converging on the same targets or techniques?

### 4. Dark Web Threat Indicators
Summarize relevant dark web entities (ransomware gangs, carding forums, MaaS platforms). Note:
- Which groups are currently ONLINE vs OFFLINE
- Attack types relevant to the sector
- Any Telegram/Twitter channels for monitoring

### 5. Exploited Vulnerabilities
List CVEs most relevant to the sector, grouped by vendor. Include:
- CVE ID, vendor, vulnerability type
- Which threat actors exploit it
- PoC availability

### 6. Key TTPs (MITRE ATT&CK)
Summarize the most common techniques used by actors targeting this sector/region. Reference specific MITRE technique IDs. Identify patterns (e.g., heavy use of spearphishing, supply chain attacks, etc.).

### 7. Recommendations
Actionable recommendations based on the data:
- Priority vulnerabilities to patch
- Detection rules to implement (reference specific TTPs)
- Threat actors to monitor
- Dark web sources to track

## Style guidelines
- Professional, analytical tone
- Use tables where they add clarity (actor overviews, CVE lists)
- Use narrative prose for analysis and context
- Reference specific data points (actor names, CVE IDs, MITRE technique IDs)
- Do not use marketing language or vendor pitches
- Keep total length between 2000-5000 words

## Data

{{DATA}}
