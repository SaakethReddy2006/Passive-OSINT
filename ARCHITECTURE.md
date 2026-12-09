# Architecture & Pipeline Design

## Passive OSINT Pipeline

```
     Target Registry (target.py)
        75 Energy & Power Orgs
                  │
                  ▼
  Passive Subdomain & DNS Discovery (01_enum_and_resolve.py)
   crt.sh CT Logs ──▶ Public DNS (8.8.8.8 / 1.1.1.1) ──▶ RDAP ASN Lookup
                  │
                  ▼
   Service & Threat Enrichment (02_enrich_osint.py)
    Shodan InternetDB (Ports, CPEs, Tags, CVEs)
    Censys Platform SDK (Optional Deep Service Metadata)
                  │
                  ▼
   Vulnerability Intelligence Correlation (03_nvd_correlator.py)
    NIST NVD API v2.0 (CVSS v3.1/v3.0/v2.0, CWE, CISA KEV Flag)
                  │
                  ▼
   Temporal Scope Filtering (06_filter_recent_cves.py)
    Isolate 2024–2026 CVEs & Recalculate Host Risk Metrics
                  │
        ┌─────────┴──────────┐
        ▼                    ▼
 Quantitative Report    Interactive SOC Dashboard
(05_generate_report_stats.py)    (04_dashboard.py)
  Markdown Tables          Streamlit + Plotly + PDF/DOCX/XLSX/CSV
```

## Design Principles

- **Strictly Zero-Touch Reconnaissance:** Target infrastructure is never actively probed, port-scanned, or fuzzed; all host telemetry comes from Certificate Transparency logs, public DNS resolvers, RDAP registries, Shodan InternetDB, Censys Global Data, and NIST NVD.
- **Stage-Decoupled CSV & Cache Artifacts:** Each stage persists normalized CSV outputs and JSON lookup caches (`asn_cache.json`, `internetdb_cache.json`, `nvd_cve_cache.json`) under `data/` so pipeline runs are resumable and rate-limit resilient.
- **Environment-Driven Credentials:** Optional API tokens (`CENSYS_PAT`, `CENSYS_ORG_ID`, `NVD_API_KEY`) are read from environment variables or a gitignored `.env` file.
- **Reproducible Temporal Filtering:** `06_filter_recent_cves.py` retains a full unfiltered backup (`*_ALL_YEARS_backup.csv`) before applying `MIN_CVE_YEAR` filtering so cutoff windows can be adjusted without re-querying APIs.
- **Multi-Format Executive Reporting:** Analytical views export directly to PDF (`fpdf2`), Word (`python-docx`), multi-sheet Excel (`openpyxl`), CSV, and Markdown summary tables.
