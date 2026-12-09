# Passive-OSINT – Indian Energy & Power Sector Attack Surface Intelligence Platform

[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Streamlit Dashboard](https://img.shields.io/badge/Streamlit-SOC%20Console-FF4B4B?logo=streamlit&logoColor=white)](04_dashboard.py)
[![OSINT Mode](https://img.shields.io/badge/Recon-100%25%20Passive%20OSINT-10B981)](ARCHITECTURE.md)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Passive-OSINT** is a zero-touch external attack surface mapping and vulnerability correlation framework built to evaluate the cyber posture of **75 Indian Energy & Power Sector organizations**—spanning Central PSUs, State DISCOMs/GENCOs/TRANSCOs, grid operators, regulators, oil & gas majors, coal enterprises, and renewable energy producers.

By correlating Certificate Transparency (CT) logs, public DNS resolution, RDAP ASN allocations, Shodan InternetDB, Censys Global Data, NIST NVD API v2.0, and the CISA Known Exploited Vulnerabilities (KEV) catalog, the platform builds an end-to-end risk posture baseline and interactive Streamlit SOC dashboard **without sending a single active probe or packet to target infrastructure**.

> **Dataset Notice:** Per repository policy, raw collected CSVs, JSON lookup caches, and generated target artifacts under `data/` are excluded via `.gitignore` (code, methodology, and quantitative report findings only). Running the pipeline locally regenerates the full dataset and powers the Streamlit dashboard.

---

## 🎬 Dashboard Walkthrough Video

A sample walkthrough demonstrating the Streamlit SOC dashboard (`04_dashboard.py`)—including global filters, sub-sector & ownership analytics, single-domain CVE inspection, ICS/SCADA hygiene checks, and PDF/Word/Excel exports—is included in this repository:

- **View on GitHub:** [DEMO_VIDEO.mp4](DEMO_VIDEO.mp4)
- **Direct Stream / Download (Raw MP4):** [Download DEMO_VIDEO.mp4](https://github.com/SaakethReddy2006/Passive-OSINT/raw/main/DEMO_VIDEO.mp4)

---

## ⚡ Key Capabilities & Architecture

### 1. Zero-Touch Asset Discovery (`01_enum_and_resolve.py`)
- **Certificate Transparency Enumeration:** Queries `crt.sh` CT logs for each organization's root domain, strips wildcard prefixes, and validates domain formatting.
- **Passive Public DNS Resolution:** Resolves `A` (IPv4) and `CNAME` records concurrently (15-thread pool) strictly through public resolvers (`8.8.8.8`, `1.1.1.1`).
- **RDAP ASN & Network Mapping:** Enriches unique public IPv4 addresses via `ipwhois` RDAP lookups to classify ASNs, hosting providers, cloud vs. on-premises infrastructure, and network CIDRs with local JSON caching (`asn_cache.json`).

### 2. Passive Service & Exposure Enrichment (`02_enrich_osint.py`)
- **Shodan InternetDB Integration:** Queries `internetdb.shodan.io` for open ports, Common Platform Enumerations (CPEs), service tags (`vpn`, `ics`, `database`, `remote-access`), and associated CVEs.
- **Optional Censys Platform v3 Enrichment:** Uses `censys-platform` SDK (`CENSYS_PAT`) to inspect up to 100 high-interest IPs (hosts carrying CVEs or sensitive tags) for protocol-level service metadata.

### 3. Threat Intelligence & Temporal CVE Correlation (`03_nvd_correlator.py`, `06_filter_recent_cves.py`)
- **NIST NVD API v2.0 Enrichment:** Fetches CVSS v3.1 (with v3.0/v2.0 fallback) base scores, severity ratings, CWE classifications, English descriptions, and CISA KEV indicators (`cisaExploitAdd`).
- **Temporal Window Filtering (`MIN_CVE_YEAR = 2024`):** Isolates recent `2024–2026` CVEs while preserving unfiltered backups (`*_ALL_YEARS_backup.csv`), then recalculates host-level `max_cvss_score`, severity counts, and CISA KEV matches.

### 4. Interactive SOC Dashboard & Multi-Format Reporting (`04_dashboard.py`, `05_generate_report_stats.py`)
- **Dark-Themed Streamlit Operations Console:** Real-time filtering by search query, sub-sector, ownership model, risk tier (`Critical`, `High`, `Medium`, `Low`, `Clean`), and CISA KEV toggle.
- **4 Analytical Views:**
  - *Overview & Charts:* Stacked CVE severity by sub-sector, grouped posture by ownership model, and organization risk summary with CVSS progress bars.
  - *Domain & Risk Explorer:* Sortable subdomain-to-CVE matrix and a single-domain CVE inspector.
  - *Network, Cloud & ICS Hygiene:* Top 12 exposed ports, ASN/hosting distribution donut chart, and dedicated ICS/SCADA & legacy protocol watchlist (`Modbus 502`, `DNP3 20000`, `IEC-104 2404`, `FTP 21`, `SMB 445`, `RDP 3389`).
  - *Vulnerabilities & CISA KEV:* Top 10 CWE categories, CISA KEV priority table, and full filtered CVE catalog.
- **Native Executive Exports:** One-click export of the active filtered view to **Landscape PDF** (`fpdf2`), **Landscape Word Document** (`.docx` via `python-docx`), **Multi-Tab Excel Workbook** (`.xlsx` via `openpyxl`), **CSV**, and **Markdown quantitative tables** (`05_generate_report_stats.py`).

---

## 📊 Detailed Project Report & Quantitative Findings (`2024–2026` Scope)

### 1. Executive Sector Summary
Across the **75 targeted Indian Energy & Power organizations** curated in `target.py`, passive CT-log and DNS discovery resolved active public infrastructure for **74 organizations** (`1,838` subdomain-to-IP mappings):

| Metric | Observed Value |
| :--- | :---: |
| **Target Organizations Curated** | 75 |
| **Organizations with Active Resolved Assets** | 74 |
| **Active Subdomains Mapped** | 1,290 |
| **Unique Public IPv4 Addresses** | 730 |
| **IPs with Indexed Open Ports (InternetDB)** | 505 |
| **Unique CVEs (`2024–2026` Scope)** | 222 |
| **Total Potential CVE Instances** | 2,003 |
| **Critical / High / Medium / Low Instances** | 192 / 776 / 658 / 377 |
| **CISA KEV Instances (Unique KEV CVEs)** | 57 (7 unique CVEs) |

---

### 2. Comparative Security Posture by Ownership Model
Private energy enterprises exhibit the largest average external footprint (`16.10` unique IPs per organization) and account for the highest volume of CISA KEV instances (`38` of `57`), whereas Central PSUs exhibit significant concentration in Critical (`72`) and High (`266`) CVEs across `224` unique IPs:

| Ownership Model | Orgs | Subdomains | Unique IPs | Avg IPs / Org | Critical CVEs | High CVEs | CISA KEV |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Private** | 21 | 837 | 338 | 16.10 | 77 | 364 | 38 |
| **Central PSU** | 23 | 216 | 224 | 9.74 | 72 | 266 | 8 |
| **State PSU** | 21 | 194 | 154 | 7.33 | 28 | 101 | 8 |
| **Public-Private** | 4 | 13 | 11 | 2.75 | 11 | 42 | 2 |
| **Central Govt** | 3 | 26 | 14 | 4.67 | 4 | 3 | 1 |
| **Private-JV** | 2 | 4 | 4 | 2.00 | 0 | 0 | 0 |

---

### 3. Sub-Sector Attack Surface Breakdown
Renewables, Power Generation, Coal & Energy, and State DISCOM & GENCO segments concentrate the majority of critical and high-severity vulnerability instances:

| Sub-Sector | Orgs | Unique IPs | Total Open Ports | Critical CVEs | High CVEs | Medium CVEs |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Renewables** | 9 | 152 | 5,151 | 77 | 370 | 420 |
| **Power Generation** | 13 | 94 | 313 | 44 | 160 | 56 |
| **Coal & Energy** | 2 | 110 | 234 | 28 | 100 | 43 |
| **State DISCOM & GENCO** | 2 | 38 | 669 | 24 | 52 | 34 |
| **City Gas Dist** | 4 | 11 | 139 | 11 | 53 | 42 |
| **Regulator** | 3 | 14 | 8 | 4 | 3 | 4 |
| **State DISCOM** | 13 | 64 | 190 | 3 | 22 | 32 |
| **State GENCO** | 1 | 13 | 42 | 1 | 13 | 12 |
| **Oil & Gas** | 9 | 44 | 299 | 0 | 3 | 15 |
| **Integrated Power** | 3 | 140 | 4,495 | 0 | 0 | 0 |
| **State TRANSCO** | 2 | 22 | 87 | 0 | 0 | 0 |
| **DISCOM** | 3 | 17 | 18 | 0 | 0 | 0 |
| **Power Trading** | 2 | 16 | 47 | 0 | 0 | 0 |
| **Power Transmission** | 2 | 9 | 39 | 0 | 0 | 0 |
| **Power Finance** | 2 | 8 | 8 | 0 | 0 | 0 |
| **State Power Holding** | 1 | 5 | 67 | 0 | 0 | 0 |
| **Energy Services** | 1 | 3 | 1 | 0 | 0 | 0 |
| **Power Generation & Dist** | 1 | 3 | 0 | 0 | 0 | 0 |
| **Grid Operations** | 1 | 2 | 1 | 0 | 0 | 0 |

---

### 4. Exposed Ports, Protocol Hygiene & ICS/SCADA Watchlist
While HTTPS (`443`) and HTTP (`80`) dominate public mappings, passive indexing surfaced notable exposure of management ports, cleartext FTP, remote access services, and industrial control protocols:

<details>
<summary><b>Top 10 Exposed Ports & Legacy / ICS-SCADA Protocol Breakdown</b></summary>

| Rank | Port | Exposed Host Mappings |
| :---: | :---: | :---: |
| 1 | `443` (HTTPS) | 1,454 |
| 2 | `80` (HTTP) | 1,070 |
| 3 | `1000` | 138 |
| 4 | `123` (NTP) | 133 |
| 5 | `1701` (L2TP) | 118 |
| 6 | `8443` (Alt HTTPS) | 82 |
| 7 | `2087` (WHM SSL) | 79 |
| 8 | `8080` (HTTP Proxy/Alt) | 75 |
| 9 | `465` (SMTPS) | 74 |
| 10 | `587` (SMTP Submission) | 74 |

**Legacy Remote Access & ICS/SCADA Watchlist:**
- **Port 21 (`FTP` — Unencrypted File Transfer):** `60` host mappings
- **Port 20000 (`DNP3` — ICS/SCADA):** `13` host mappings
- **Port 2404 (`IEC 60870-5-104` — Power Grid SCADA):** `13` host mappings
- **Port 502 (`Modbus` — ICS/SCADA):** `12` host mappings
- **Port 445 (`SMB` — Windows File Sharing):** `12` host mappings
- **Port 3389 (`RDP` — Remote Desktop Protocol):** `12` host mappings
- **Port 23 (`Telnet`):** `0` host mappings
- **Port 47808 (`BACnet`):** `0` host mappings

</details>

---

### 5. Hosting & Cloud Infrastructure Distribution (Top 10 ASNs)
Public energy sector infrastructure is heavily concentrated in hyperscale cloud providers (`AMAZON-02` and `MICROSOFT-CORP-MSN-AS-BLOCK` together account for **280 unique IPs**, or **38.4%** of all 730 unique IPs), alongside major Indian telecom backbones, utility-owned ASNs, and cloud WAF/CDN edge networks:

| ASN Description | Unique IPs |
| :--- | :---: |
| `AMAZON-02 - Amazon.com, Inc., US` | 219 |
| `MICROSOFT-CORP-MSN-AS-BLOCK - Microsoft Corporation, US` | 61 |
| `TPCL-AS-AP - THE TATA POWER COMPANY LIMITED, IN` | 51 |
| `BBIL-AP - BHARTI Airtel Ltd., IN` | 40 |
| `BSNL-NIB - National Internet Backbone, IN` | 35 |
| `TATACOMM-AS - TATA Communications formerly VSNL is Leading ISP, IN` | 33 |
| `radware - Radware Ltd, IL` | 29 |
| `CTRLS-AS-IN - CtrlS, IN` | 16 |
| `NETPLUS-AS - Netplus Broadband Services Private Limited, IN` | 16 |
| `NICNET-VSNL-BOARDER-AP - National Informatics Centre, IN` | 14 |

---

### 6. Weakness Categories (CWEs) & CISA KEV Findings
Memory-safety, resource management, and web/input-validation flaws represent the leading weakness classes across the `222` unique CVEs:

- **Top 10 CWEs:** `CWE-476` (14), `CWE-416` (13), `CWE-787` (12), `CWE-125` (12), `CWE-770` (11), `CWE-20` (10), `CWE-79` (8), `CWE-502` (7), `CWE-122` (6), `CWE-116` (6).
- **7 Unique CISA KEV CVEs Detected (`57` total host instances):**

| CVE ID | CVSS | Severity | CWE | Summary |
| :--- | :---: | :---: | :--- | :--- |
| `CVE-2024-4577` | 9.8 | CRITICAL | `CWE-78` | PHP-CGI on Windows Best-Fit encoding argument injection |
| `CVE-2026-109618` | 9.8 | CRITICAL | `CWE-1325;CWE-416;CWE-755;CWE-824` | PHP OOM `longjmp()` uninitialized request cleanup UAF |
| `CVE-2024-38475` | 9.1 | CRITICAL | `CWE-116` | Apache HTTP Server `mod_rewrite` output escaping flaw |
| `CVE-2026-109619` | 8.1 | HIGH | `CWE-1325;CWE-416;CWE-755;CWE-824` | PHP global state dangling pointer across request memory |
| `CVE-2026-119977` | 8.1 | HIGH | `CWE-367` | WordPress Core predictable staging paths RCE during upgrades |
| `CVE-2026-123158` | 8.1 | HIGH | `CWE-394` | OpenSSH `sshd` musl libc without PAM authentication bypass |
| `CVE-2026-87902` | 8.1 | HIGH | `CWE-98` | WordPress `get_page_template()` local `.php` inclusion RCE |

---

## 🛠️ Tech Stack
- **Language:** Python 3.10+
- **DNS & Network Intelligence:** `dnspython`, `ipwhois`, `requests`, `censys-platform`
- **Data Processing:** `pandas`, `tabulate`
- **Interactive Dashboard:** `streamlit`, `plotly`
- **Reporting & Exports:** `fpdf2` (PDF), `python-docx` (Word), `openpyxl` (Excel)

---

## 📁 Repository Structure

```text
Passive-OSINT/
├── target.py                     # Step 1: Generates the 75-org target registry
├── 01_enum_and_resolve.py        # Step 2: crt.sh CT enumeration, public DNS, RDAP ASN mapping
├── 02_enrich_osint.py            # Step 3: Shodan InternetDB & optional Censys enrichment
├── 03_nvd_correlator.py          # Step 4: NIST NVD API v2.0 & CISA KEV correlation
├── 06_filter_recent_cves.py      # Step 5: Temporal CVE filter (default MIN_CVE_YEAR=2024)
├── 05_generate_report_stats.py   # Step 6: Quantitative Markdown summary generator
├── 04_dashboard.py               # Step 7: Streamlit SOC dashboard & PDF/DOCX/XLSX/CSV export
├── .streamlit/config.toml        # Dark SOC theme configuration
├── DEMO_VIDEO.mp4                # Sample walkthrough of the Streamlit SOC dashboard
├── ARCHITECTURE.md               # Pipeline diagram & design principles
├── .env.example                  # Optional API token template (CENSYS_PAT, NVD_API_KEY)
├── requirements.txt              # Python dependencies
└── LICENSE                       # MIT License
```

---

## 🚀 Quickstart Guide

### 1. Installation & Environment Setup
```bash
# Clone the repository
git clone https://github.com/SaakethReddy2006/Passive-OSINT.git
cd Passive-OSINT

# Create and activate a virtual environment (recommended)
python -m venv .venv
source .venv/bin/activate  # Windows PowerShell: .venv\Scripts\Activate.ps1

# Install dependencies
pip install -r requirements.txt
```

### 2. Optional API Configuration
Copy `.env.example` to `.env` if you want faster NVD queries (`NVD_API_KEY`) or Censys deep service checks (`CENSYS_PAT`). The pipeline also runs without keys using Shodan InternetDB and public rate-limited NVD endpoints:
```bash
cp .env.example .env
```

### 3. Run the Passive OSINT Pipeline
```bash
python target.py
python 01_enum_and_resolve.py
python 02_enrich_osint.py
python 03_nvd_correlator.py
python 06_filter_recent_cves.py
python 05_generate_report_stats.py
```

### 4. Launch the Streamlit SOC Dashboard
```bash
streamlit run 04_dashboard.py
```
Open [http://localhost:8501](http://localhost:8501) in your browser to explore sector risk metrics, inspect per-domain CVEs, check ICS/SCADA port exposure, and export PDF/DOCX/XLSX/CSV reports.

---

## ⚠️ Methodology Scope & Ethical Disclaimer
- **Passive Intelligence Only:** All telemetry is derived exclusively from third-party public datasets (`crt.sh`, public DNS `8.8.8.8`/`1.1.1.1`, RDAP, Shodan InternetDB, Censys Global Data, and NIST NVD). No active port scanning, banner grabbing, vulnerability exploitation, or fuzzing is performed against any target host.
- **CVE Attribution Caveat:** Vulnerability mappings inferred from Shodan InternetDB reflect version/CPE fingerprints observed by internet-wide passive crawlers and represent *potential* exposure pending vendor patch verification (e.g., backported security patches).
- **Research & Defensive Purpose:** Released under the [MIT License](LICENSE) strictly for academic research, cyber threat intelligence, and defensive attack surface management.
