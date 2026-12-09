import os
import re
import shutil
import pandas as pd

# ==============================================================================
# SET YOUR CUTOFF YEAR HERE (e.g., 2024 keeps CVE-2024-*, CVE-2025-*, CVE-2026-*)
# ==============================================================================
MIN_CVE_YEAR = 2024
# ==============================================================================

DATA_DIR = "data"
ATTACK_CSV = os.path.join(DATA_DIR, "correlated_attack_surface.csv")
CVE_CSV = os.path.join(DATA_DIR, "cve_details.csv")

def extract_cve_year(cve_id):
    match = re.match(r"CVE-(\d{4})-\d+", str(cve_id).strip(), re.IGNORECASE)
    return int(match.group(1)) if match else 0

def main():
    if not os.path.exists(ATTACK_CSV) or not os.path.exists(CVE_CSV):
        print("[-] Error: Required CSV files not found in 'data/' folder.")
        return

    # 1. Backup original unfiltered files once
    attack_backup = os.path.join(DATA_DIR, "correlated_attack_surface_ALL_YEARS_backup.csv")
    cve_backup = os.path.join(DATA_DIR, "cve_details_ALL_YEARS_backup.csv")

    if not os.path.exists(attack_backup):
        shutil.copy2(ATTACK_CSV, attack_backup)
    if not os.path.exists(cve_backup):
        shutil.copy2(CVE_CSV, cve_backup)

    # Always read from the full backup so you can re-run with different years anytime
    df = pd.read_csv(attack_backup)
    cve_df = pd.read_csv(cve_backup)

    # 2. Filter cve_details.csv to keep only recent CVEs
    cve_df["cve_year"] = cve_df["cve_id"].apply(extract_cve_year)
    recent_cve_df = cve_df[cve_df["cve_year"] >= MIN_CVE_YEAR].drop(columns=["cve_year"]).copy()

    # Build fast lookup dictionary of valid recent CVEs
    valid_cve_info = {}
    for _, row in recent_cve_df.iterrows():
        valid_cve_info[row["cve_id"].strip()] = {
            "cvss_score": float(row.get("cvss_score", 0.0)),
            "severity": str(row.get("severity", "UNKNOWN")).upper(),
            "cisa_kev": str(row.get("cisa_kev", "No")).strip()
        }

    # 3. Filter CVEs per host row and recalculate severity counts
    df["cves"] = df["cves"].fillna("").astype(str)

    updated_cves_col = []
    updated_cve_count = []
    updated_max_cvss = []
    updated_crit = []
    updated_high = []
    updated_med = []
    updated_low = []
    updated_kev = []

    for _, row in df.iterrows():
        raw_cves = [c.strip() for c in row["cves"].split(";") if c.strip()]
        kept_cves = [c for c in raw_cves if c in valid_cve_info]

        scores = []
        crit = high = med = low = kev = 0

        for c in kept_cves:
            info = valid_cve_info[c]
            scores.append(info["cvss_score"])
            sev = info["severity"]

            if sev == "CRITICAL":
                crit += 1
            elif sev == "HIGH":
                high += 1
            elif sev == "MEDIUM":
                med += 1
            elif sev == "LOW":
                low += 1

            if info["cisa_kev"] == "Yes":
                kev += 1

        updated_cves_col.append(";".join(kept_cves))
        updated_cve_count.append(len(kept_cves))
        updated_max_cvss.append(max(scores) if scores else 0.0)
        updated_crit.append(crit)
        updated_high.append(high)
        updated_med.append(med)
        updated_low.append(low)
        updated_kev.append(kev)

    df["cves"] = updated_cves_col
    df["cve_count"] = updated_cve_count
    df["max_cvss_score"] = updated_max_cvss
    df["critical_cves"] = updated_crit
    df["high_cves"] = updated_high
    df["medium_cves"] = updated_med
    df["low_cves"] = updated_low
    df["cisa_kev_count"] = updated_kev

    # 4. Overwrite active CSVs so dashboard and report generator use filtered data
    recent_cve_df.to_csv(CVE_CSV, index=False)
    df.to_csv(ATTACK_CSV, index=False)

    print(f"[+] Filtered dataset to keep only CVEs from {MIN_CVE_YEAR}–2026!")
    print(f"    -> Unique recent CVEs kept: {len(recent_cve_df)} (down from {len(cve_df)})")
    print(f"    -> Total recent CVE instances: {sum(updated_cve_count)}")
    print(f"    -> Severity breakdown: Critical={sum(updated_crit)}, High={sum(updated_high)}, Medium={sum(updated_med)}, Low={sum(updated_low)}")
    print(f"    -> Recent CISA KEV instances: {sum(updated_kev)}")
    print("\n[*] Next: Run 'python3 05_generate_report_stats.py' and refresh your Streamlit dashboard!")

if __name__ == "__main__":
    main()