# Methodology Report: Passive External Attack Surface Mapping of the Indian Energy & Power Sector

This document provides a **complete, reproducible methodology** for the **Passive-OSINT** platform. Any researcher, student, or security analyst following these steps can independently replicate the data collection, enrichment, vulnerability correlation, temporal filtering, and reporting workflow from scratch.

---

## 1. Research Objective & Core Principle

**Objective:** Establish an external attack surface and vulnerability posture baseline across **75 Indian Energy & Power Sector organizations**—spanning Central PSUs, Central Government regulators, State PSUs (DISCOMs/GENCOs/TRANSCOs), Public-Private entities, Private enterprises, and Private Joint Ventures—and visualize the findings in an interactive SOC dashboard.

**Strict Zero-Touch Principle:**
- **Zero packets** are sent directly to any target organization's infrastructure.
- No active port scanning, banner grabbing, fuzzing, crawling, or exploitation is performed.
- All telemetry is collected exclusively from **third-party public datasets** and **public recursive DNS resolvers**.

---

## 2. End-to-End Pipeline Overview

```mermaid
flowchart LR
    A["Step 1: target.py<br/>75 Orgs Registry"] --> B["Step 2: 01_enum_and_resolve.py<br/>crt.sh + Public DNS + RDAP"]
    B --> C["Step 3: 02_enrich_osint.py<br/>Shodan InternetDB + Censys (Opt.)"]
    C --> D["Step 4: 03_nvd_correlator.py<br/>NIST NVD v2.0 + CISA KEV"]
    D --> E["Step 5: 06_filter_recent_cves.py<br/>Temporal Filter (2024–2026)"]
    E --> F["Step 6: 05_generate_report_stats.py<br/>Markdown Summary Tables"]
    E --> G["Step 7: 04_dashboard.py<br/>Streamlit SOC UI & Exports"]
```

> **Note on Execution Order:** `06_filter_recent_cves.py` runs **before** `05_generate_report_stats.py` and `04_dashboard.py` because it filters the active CSVs (`correlated_attack_surface.csv` and `cve_details.csv`) that both downstream scripts consume.

---

## 3. Prerequisites & Environment Setup

### 3.1 Software Requirements
- **Python 3.10+**
- Internet access to reach public OSINT APIs (`crt.sh`, `8.8.8.8` / `1.1.1.1`, RDAP registries, `internetdb.shodan.io`, `services.nvd.nist.gov`)
- Optional API credentials in `.env` (copied from `.env.example`)

### 3.2 Installation
```bash
git clone https://github.com/SaakethReddy2006/Passive-OSINT.git
cd Passive-OSINT

python -m venv .venv
# Linux/macOS:
source .venv/bin/activate
# Windows PowerShell:
.venv\Scripts\Activate.ps1

pip install -r requirements.txt
```

### 3.3 Optional Environment Variables (`.env`)
Copy `.env.example` to `.env` if you want faster NVD queries or optional Censys deep service metadata:

| Variable | Required? | Purpose |
| :--- | :---: | :--- |
| `NVD_API_KEY` | Optional | Increases NVD request pacing from `6.2s` delay (public limit: 5 req/30s) to `0.7s` delay. |
| `CENSYS_PAT` | Optional | Personal Access Token for Censys Platform SDK v3 enrichment on up to 100 high-interest IPs. |
| `CENSYS_ORG_ID` | Optional | Specific Censys organization ID, if required by your account. |

The entire pipeline works end-to-end **without any API keys**.

---

## 4. Detailed Stage-by-Stage Methodology

### Stage 1 — Target Registry Curation (`target.py`)
- **Action:** Builds a structured master registry of **75 Indian Energy & Power organizations**.
- **Taxonomy:** Each organization is classified along two analytical dimensions:
  - `sub_sector` (e.g., `Power Generation`, `Power Transmission`, `Renewables`, `Oil & Gas`, `City Gas Dist`, `Coal & Energy`, `State DISCOM`, `State GENCO`, `State TRANSCO`, `Grid Operations`, `Regulator`, `Power Finance`, `Power Trading`, `Integrated Power`, `Energy Services`, `DISCOM`)
  - `ownership` (`Central PSU`, `Central Govt`, `State PSU`, `Public-Private`, `Private`, `Private-JV`)
- **Output:** `data/targets.csv`
- **Schema:** `org_id, org_name, sub_sector, ownership, root_domain`
- **Run:**
  ```bash
  python target.py
  ```

---

### Stage 2 — Passive Subdomain Discovery, DNS Resolution & ASN Mapping (`01_enum_and_resolve.py`)
This stage discovers internet-facing hostnames and maps them to network owners using three strictly passive steps:

1. **Certificate Transparency (CT) Enumeration (`crt.sh`):**
   - Queries `https://crt.sh/?q=%.<root_domain>&output=json` with timeout `25s`, up to `3` retries, and progressive backoff (`4s × (attempt + 1)` on HTTP `429/502/503/504`, `3s × (attempt + 1)` on exceptions).
   - Splits newline-delimited `name_value` entries, lowercases them, strips wildcard prefixes (`*.`), validates domain format with regex `^[a-z0-9.-]+$`, and retains only domains ending with the target `root_domain`.
   - Always includes the root domain itself.
   - Adds a polite `1.5s` delay between organizations.
2. **Passive Public DNS Resolution (`dnspython`):**
   - Resolves `CNAME` and `A` (IPv4) records strictly through public resolvers **`8.8.8.8`** (Google DNS) and **`1.1.1.1`** (Cloudflare DNS) — timeout & lifetime `4.0s`.
   - Runs concurrently using `ThreadPoolExecutor(max_workers=15)` to avoid local resolver throttling.
   - Only subdomains that resolve to at least one IPv4 address are carried forward.
3. **RDAP ASN & Hosting Classification (`ipwhois`):**
   - Deduplicates all resolved public IPv4 addresses.
   - Performs `IPWhois(ip).lookup_rdap(depth=1)` to retrieve:
     - `asn` (Autonomous System Number / identifier)
     - `asn_description` (owning network operator, e.g., cloud provider, telecom, CDN/WAF, or utility ASN)
     - `network_cidr` (announced IP block)
   - Caches every lookup locally in `data/asn_cache.json` (checkpointed every 25 IPs) so reruns never repeat lookups.

- **Output:** `data/subdomains_ips.csv`, `data/asn_cache.json`
- **Schema (`subdomains_ips.csv`):**
  `org_id, org_name, sub_sector, ownership, root_domain, subdomain, cname, ip_address, asn, asn_description, network_cidr`
- **Run:**
  ```bash
  python 01_enum_and_resolve.py
  ```

---

### Stage 3 — Passive Service & Exposure Enrichment (`02_enrich_osint.py`)
Maps each unique IPv4 address to indexed open ports, software fingerprints, tags, and potential CVEs without sending any packets to the host:

1. **Shodan InternetDB Lookup:**
   - Queries `https://internetdb.shodan.io/{ip}` (free, zero-auth endpoint) with `10s` timeout and `0.15s` pacing (~6 req/sec).
   - Handles HTTP `404` as `status: "not_indexed"` (empty lists) and backs off `3s` on HTTP `429`.
   - Extracts: `ports`, `cpes` (Common Platform Enumerations), `tags` (e.g., `vpn`, `ics`, `database`, `remote-access`), and `vulns` (CVE IDs).
   - Caches responses in `data/internetdb_cache.json` (checkpointed every 50 IPs).
2. **Optional Censys Platform v3 Enrichment:**
   - Activated only if `CENSYS_PAT` is set in `.env`.
   - Filters for **high-interest IPs** carrying either at least one CVE or sensitive tags (`vpn`, `ics`, `database`, `remote-access`).
   - Queries up to `100` such IPs via `censys-platform` SDK (`sdk.global_data.get_host(host_id=ip)`) with `1.2s` pacing to respect Free Plan concurrency limits.
   - Records protocol/port pairs (e.g., `443/HTTP`) in `censys_services` and checkpoints every 20 hosts.

- **Output:** `data/host_services_cves.csv`, `data/internetdb_cache.json`
- **Schema (`host_services_cves.csv`):**
  `org_id, org_name, sub_sector, ownership, root_domain, subdomain, ip_address, asn, asn_description, open_ports, port_count, cpes, tags, cves, cve_count, censys_services`
  *(Multi-value fields `open_ports`, `cpes`, `tags`, `cves`, and `censys_services` are semicolon-delimited `;`.)*
- **Run:**
  ```bash
  python 02_enrich_osint.py
  ```

---

### Stage 4 — Vulnerability Intelligence & CISA KEV Correlation (`03_nvd_correlator.py`)
Enriches every unique CVE ID discovered in Stage 3 using the official **NIST NVD API v2.0**:

1. **Deduplication & Rate-Limit Control:**
   - Collects all unique CVE IDs across `host_services_cves.csv`.
   - Uses `0.7s` delay when `NVD_API_KEY` is provided, or `6.2s` delay without a key (respecting NVD's 5 req/30s unauthenticated limit).
   - Retries up to `3` times with backoff (`10s × (attempt + 1)` on HTTP `403/429/503`, `5s` on exceptions).
   - Caches every CVE record in `data/nvd_cve_cache.json` (checkpointed every 10 CVEs); records marked `ERROR` are automatically retried on rerun.
2. **Metadata Extraction per CVE:**
   - **CVSS Score & Severity:** Uses `cvssMetricV31` first, falling back to `cvssMetricV30`, then `cvssMetricV2`.
   - **Weakness Class (`CWE`):** Extracts all `CWE-*` IDs sorted and joined with `;` (defaults to `NVD-CWE-noinfo` if absent).
   - **CISA KEV Indicator:** Flags `cisa_kev = "Yes"` whenever the NVD record contains the `cisaExploitAdd` attribute; otherwise `"No"`.
   - **Description:** English description truncated to 300 characters with newlines normalized.
3. **Host-Level Aggregation:**
   - Merges CVE metadata back into each subdomain-to-IP row to compute `max_cvss_score`, `critical_cves`, `high_cves`, `medium_cves`, `low_cves`, and `cisa_kev_count`.

- **Outputs:**
  - `data/cve_details.csv` — `cve_id, cvss_score, severity, cwe, cisa_kev, description`
  - `data/correlated_attack_surface.csv` — all Stage 3 columns plus `max_cvss_score, critical_cves, high_cves, medium_cves, low_cves, cisa_kev_count`
  - `data/nvd_cve_cache.json`
- **Run:**
  ```bash
  python 03_nvd_correlator.py
  ```

---

### Stage 5 — Reproducible Temporal Scope Filtering (`06_filter_recent_cves.py`)
Older historical CVEs can obscure current risk. This stage isolates recent vulnerabilities while preserving the full raw dataset:

1. **One-Time Backup:** Copies the original unfiltered datasets to:
   - `data/correlated_attack_surface_ALL_YEARS_backup.csv`
   - `data/cve_details_ALL_YEARS_backup.csv`
2. **Always Reads from Backup:** Allows changing `MIN_CVE_YEAR` (default **`2024`**, retaining `2024–2026` CVEs) and rerunning without re-querying any API.
3. **Year Parsing & Recalculation:** Extracts `YYYY` via regex `CVE-(\d{4})-\d+`, drops older CVEs from `cve_details.csv`, filters every host's `cves` list, and recomputes `cve_count`, `max_cvss_score`, `critical_cves`, `high_cves`, `medium_cves`, `low_cves`, and `cisa_kev_count`.
4. **Overwrites Active CSVs** so both the summary report script and Streamlit dashboard reflect the selected temporal window.

- **Run:**
  ```bash
  python 06_filter_recent_cves.py
  ```

---

### Stage 6 — Quantitative Summary Table Generation (`05_generate_report_stats.py`)
Automatically computes reproducible Markdown tables from the active filtered CSVs:
1. Executive sector summary (total orgs, subdomains, unique IPs, IPs with open ports, CVE severity totals, CISA KEV instances)
2. Comparative security posture by `ownership` (including `Avg_IPs_Per_Org`)
3. Attack surface breakdown by `sub_sector` (sorted by `Critical_CVEs`)
4. Top 10 exposed ports + dedicated **Legacy & ICS/SCADA watchlist** (`21 FTP`, `23 Telnet`, `445 SMB`, `3389 RDP`, `502 Modbus`, `20000 DNP3`, `2404 IEC-104`, `47808 BACnet`)
5. Top 10 hosting providers / ASNs (deduplicated by `ip_address`)
6. Top 10 CWE weakness classes (`NVD-CWE-noinfo` excluded)
7. Full CISA KEV table

- **Output:** `data/research_summary_tables.md`
- **Run:**
  ```bash
  python 05_generate_report_stats.py
  ```

---

### Stage 7 — Interactive SOC Dashboard & Executive Exports (`04_dashboard.py`)
- **Risk Tier Classification Rule** (evaluated per subdomain-to-IP row in order):
  - `Critical` → `critical_cves > 0` **or** `cisa_kev_count > 0`
  - `High` → `high_cves > 0`
  - `Medium` → `medium_cves > 0`
  - `Low` → `low_cves > 0`
  - `Clean` → otherwise
- **Interactive Filters:** Search query, `sub_sector`, `ownership`, `risk_level`, and a CISA KEV toggle.
- **4 Analytical Views:**
  1. *Overview & Charts:* Stacked CVE severity by sub-sector, grouped posture by ownership, and organization risk summary table with CVSS progress bars.
  2. *Domain & Risk Explorer:* Sortable subdomain-to-CVE matrix and single-domain CVE inspector.
  3. *Network, Cloud & ICS Hygiene:* Top 12 exposed ports, Top 8 ASNs donut chart, and 2×3 ICS/SCADA & legacy protocol watchlist cards.
  4. *Vulnerabilities & CISA KEV:* Top 10 CWEs bar chart, CISA KEV priority table, and filtered CVE catalog.
- **Native Exports (generated live from the filtered view):**
  - Landscape PDF (`fpdf2`)
  - Landscape Word document (`.docx` via `python-docx`)
  - Multi-sheet Excel workbook (`.xlsx` via `openpyxl`)
  - Raw CSV (`.csv`)
- **Run:**
  ```bash
  streamlit run 04_dashboard.py
  ```

---

## 5. Reference Run Benchmark (`2024–2026` Scope)

When executed across the 75 curated organizations, the reference run produced the following baseline (see `README.md` for full breakdown tables):

| Metric | Observed Value |
| :--- | :---: |
| Target Organizations Curated | 75 |
| Organizations with Active Resolved Assets | 74 |
| Active Subdomains Mapped | 1,290 |
| Subdomain-to-IP Mappings | 1,838 |
| Unique Public IPv4 Addresses | 730 (505 with indexed open ports) |
| Unique CVEs (`2024–2026`) | 222 |
| Total Potential CVE Instances | 2,003 (`192` Crit / `776` High / `658` Med / `377` Low) |
| CISA KEV Instances (Unique KEV CVEs) | 57 (7 unique CVEs) |

*(Note: Because public CT logs, DNS records, Shodan InternetDB snapshots, and NVD/CISA KEV entries update continuously, exact counts will shift slightly when replicated on a later date.)*

---

## 6. Key Limitations, Threats to Validity & Ethics

1. **Potential vs. Confirmed Vulnerabilities:** Shodan InternetDB infers CVEs from passively observed service banners and CPE version fingerprints. Organizations may apply backported vendor patches without incrementing version strings, so listed CVEs represent *potential* exposure pending owner verification.
2. **Public Internet Coverage Only:** Assets behind private networks, VPNs, or unindexed ephemeral cloud IPs are outside visibility. Likewise, CT logs capture only domains with publicly logged TLS certificates.
3. **Host-Mapping Multiplicity:** Multiple subdomains can share the same IP address (e.g., virtual hosting or CDN/WAF edges). Accordingly, port counts and CVE instances reflect **subdomain-to-IP mappings**, whereas ASN provider shares are computed over **deduplicated unique IPs**.
4. **Defensive & Academic Use:** All findings are intended strictly for cyber threat intelligence, academic research, and defensive attack surface management under the [MIT License](LICENSE).
