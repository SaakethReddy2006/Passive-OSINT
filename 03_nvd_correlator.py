import csv
import json
import os
import time
import requests

# ==============================================================================
# OPTIONAL: Configure via environment variable (or local .env) for 10x faster queries:
#   NVD_API_KEY=<your_nvd_api_key>
# ==============================================================================
def _load_local_env(env_path=".env"):
    if os.path.exists(env_path):
        with open(env_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


_load_local_env()
NVD_API_KEY = os.environ.get("NVD_API_KEY", "")
# ==============================================================================

INPUT_CSV = os.path.join("data", "host_services_cves.csv")
NVD_CACHE_FILE = os.path.join("data", "nvd_cve_cache.json")
CVE_DETAILS_CSV = os.path.join("data", "cve_details.csv")
FINAL_DATASET_CSV = os.path.join("data", "correlated_attack_surface.csv")

def load_cache(filepath):
    if os.path.exists(filepath):
        with open(filepath, "r", encoding="utf-8") as f:
            return json.load(f)
    return {}

def save_cache(filepath, data):
    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)

def fetch_nvd_cve(cve_id, api_key=""):
    """Queries NIST NVD API 2.0 for CVSS score, severity, CWE, description, and CISA KEV status."""
    url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve_id}"
    headers = {"User-Agent": "Academic-Research-India-Energy-OSINT"}
    if api_key:
        headers["apiKey"] = api_key

    for attempt in range(3):
        try:
            resp = requests.get(url, headers=headers, timeout=15)
            if resp.status_code == 200:
                data = resp.json()
                vulns = data.get("vulnerabilities", [])
                if not vulns:
                    return {"cve_id": cve_id, "cvss_score": 0.0, "severity": "UNKNOWN", "cwe": "N/A", "cisa_kev": "No", "description": "Not found in NVD"}

                cve_item = vulns[0].get("cve", {})

                # Extract English description
                descriptions = cve_item.get("descriptions", [])
                desc_text = next((d["value"] for d in descriptions if d.get("lang") == "en"), "No description")
                desc_text = desc_text.replace("\n", " ").replace("\r", " ")[:300]

                # Extract CVSS v3.1 (fallback to v3.0 or v2.0)
                metrics = cve_item.get("metrics", {})
                cvss_score = 0.0
                severity = "UNKNOWN"

                if "cvssMetricV31" in metrics and metrics["cvssMetricV31"]:
                    cvss_data = metrics["cvssMetricV31"][0].get("cvssData", {})
                    cvss_score = cvss_data.get("baseScore", 0.0)
                    severity = cvss_data.get("baseSeverity", "UNKNOWN")
                elif "cvssMetricV30" in metrics and metrics["cvssMetricV30"]:
                    cvss_data = metrics["cvssMetricV30"][0].get("cvssData", {})
                    cvss_score = cvss_data.get("baseScore", 0.0)
                    severity = cvss_data.get("baseSeverity", "UNKNOWN")
                elif "cvssMetricV2" in metrics and metrics["cvssMetricV2"]:
                    m2 = metrics["cvssMetricV2"][0]
                    cvss_score = m2.get("cvssData", {}).get("baseScore", 0.0)
                    severity = m2.get("baseSeverity", "UNKNOWN")

                # Extract CWE ID
                weaknesses = cve_item.get("weaknesses", [])
                cwes = []
                for w in weaknesses:
                    for desc in w.get("description", []):
                        val = desc.get("value", "")
                        if val.startswith("CWE-"):
                            cwes.append(val)
                cwe_str = ";".join(sorted(set(cwes))) if cwes else "NVD-CWE-noinfo"

                # Check if listed in CISA Known Exploited Vulnerabilities (KEV)
                cisa_kev = "Yes" if cve_item.get("cisaExploitAdd") else "No"

                return {
                    "cve_id": cve_id,
                    "cvss_score": cvss_score,
                    "severity": severity.upper(),
                    "cwe": cwe_str,
                    "cisa_kev": cisa_kev,
                    "description": desc_text
                }
            elif resp.status_code in (403, 429, 503):
                # Back off when hitting NVD rate limit
                time.sleep(10 * (attempt + 1))
        except Exception:
            time.sleep(5)

    return {"cve_id": cve_id, "cvss_score": 0.0, "severity": "ERROR", "cwe": "N/A", "cisa_kev": "No", "description": "API timeout"}

def main():
    if not os.path.exists(INPUT_CSV):
        print(f"[-] Error: {INPUT_CSV} not found. Run Step 3 first.")
        return

    with open(INPUT_CSV, mode="r", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))

    # Gather all unique CVEs across the sector
    unique_cves = set()
    for row in rows:
        if row.get("cves"):
            for cve in row["cves"].split(";"):
                if cve.strip():
                    unique_cves.add(cve.strip())

    sorted_cves = sorted(unique_cves)
    print(f"[*] Found {len(sorted_cves)} unique CVEs across {len(rows)} host records.")

    cache = load_cache(NVD_CACHE_FILE)
    # Set delay based on whether an NVD API key is present
    delay = 0.7 if NVD_API_KEY else 6.2

    if not NVD_API_KEY:
        est_mins = round((len([c for c in sorted_cves if c not in cache]) * delay) / 60, 1)
        print(f"[!] Running without NVD API key (5 req/30s limit). Estimated time: ~{est_mins} minutes.")

    for idx, cve_id in enumerate(sorted_cves, 1):
        if cve_id not in cache or cache[cve_id].get("severity") == "ERROR":
            cache[cve_id] = fetch_nvd_cve(cve_id, NVD_API_KEY)
            time.sleep(delay)

        if idx % 10 == 0 or idx == len(sorted_cves):
            save_cache(NVD_CACHE_FILE, cache)
            print(f"    -> Enriched {idx}/{len(sorted_cves)} unique CVEs...")

    # Save CVE Details Table
    cve_fields = ["cve_id", "cvss_score", "severity", "cwe", "cisa_kev", "description"]
    with open(CVE_DETAILS_CSV, mode="w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=cve_fields)
        writer.writeheader()
        for cve_id in sorted_cves:
            writer.writerow(cache[cve_id])

    # Merge severity metrics back into the master host dataset
    master_fields = list(rows[0].keys()) + [
        "max_cvss_score", "critical_cves", "high_cves", "medium_cves", "low_cves", "cisa_kev_count"
    ]

    severity_totals = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    kev_total = 0

    with open(FINAL_DATASET_CSV, mode="w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=master_fields)
        writer.writeheader()

        for row in rows:
            cves = [c.strip() for c in row.get("cves", "").split(";") if c.strip()]
            scores = []
            crit = high = med = low = kev = 0

            for c in cves:
                info = cache.get(c, {})
                score = float(info.get("cvss_score", 0.0))
                sev = info.get("severity", "UNKNOWN")
                scores.append(score)

                if sev == "CRITICAL":
                    crit += 1
                    severity_totals["CRITICAL"] += 1
                elif sev == "HIGH":
                    high += 1
                    severity_totals["HIGH"] += 1
                elif sev == "MEDIUM":
                    med += 1
                    severity_totals["MEDIUM"] += 1
                elif sev == "LOW":
                    low += 1
                    severity_totals["LOW"] += 1

                if info.get("cisa_kev") == "Yes":
                    kev += 1
                    kev_total += 1

            row["max_cvss_score"] = max(scores) if scores else 0.0
            row["critical_cves"] = crit
            row["high_cves"] = high
            row["medium_cves"] = med
            row["low_cves"] = low
            row["cisa_kev_count"] = kev
            writer.writerow(row)

    print(f"\n[+] Step 4 Complete!")
    print(f"    -> Unique CVE lookup table saved to: {CVE_DETAILS_CSV}")
    print(f"    -> Master correlated dataset saved to: {FINAL_DATASET_CSV}")
    print(f"    -> Total CVE instances by severity: Critical={severity_totals['CRITICAL']}, High={severity_totals['HIGH']}, Medium={severity_totals['MEDIUM']}, Low={severity_totals['LOW']}")
    print(f"    -> Actively exploited (CISA KEV) CVE instances: {kev_total}")

if __name__ == "__main__":
    main()