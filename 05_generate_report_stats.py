import os
import pandas as pd

DATA_FILE = os.path.join("data", "correlated_attack_surface.csv")
CVE_FILE = os.path.join("data", "cve_details.csv")
OUTPUT_MD = os.path.join("data", "research_summary_tables.md")

def main():
    if not os.path.exists(DATA_FILE):
        print(f"[-] Error: {DATA_FILE} not found.")
        return

    df = pd.read_csv(DATA_FILE)
    cve_df = pd.read_csv(CVE_FILE) if os.path.exists(CVE_FILE) else pd.DataFrame()

    df["open_ports"] = df["open_ports"].fillna("").astype(str)
    df["cves"] = df["cves"].fillna("").astype(str)
    df["asn_description"] = df["asn_description"].fillna("Unknown")

    lines = []
    lines.append("# Indian Energy & Power Sector — Quantitative OSINT Findings\n")

    # 1. Overall Sector Metrics
    total_orgs = df["org_name"].nunique()
    total_subs = df["subdomain"].nunique()
    total_ips = df["ip_address"].nunique()
    active_ips = df[df["port_count"] > 0]["ip_address"].nunique()
    total_cve_instances = int(df["cve_count"].sum())
    crit_cves = int(df["critical_cves"].sum())
    high_cves = int(df["high_cves"].sum())
    med_cves = int(df["medium_cves"].sum())
    low_cves = int(df["low_cves"].sum())
    kev_instances = int(df["cisa_kev_count"].sum())

    lines.append("## 1. Executive Sector Summary")
    lines.append(f"- **Total Organizations Analyzed:** {total_orgs}")
    lines.append(f"- **Active Subdomains Mapped:** {total_subs}")
    lines.append(f"- **Unique Public IPv4 Addresses:** {total_ips} ({active_ips} with indexed open ports)")
    lines.append(f"- **Total Potential CVE Instances:** {total_cve_instances} (Critical: {crit_cves}, High: {high_cves}, Medium: {med_cves}, Low: {low_cves})")
    lines.append(f"- **CISA Known Exploited Vulnerabilities (KEV) Instances:** {kev_instances}\n")

    # 2. Comparative Security Posture by Ownership Type
    lines.append("## 2. Comparative Security Posture by Ownership (Central PSU vs. State PSU vs. Private)")
    own_df = (
        df.groupby("ownership")
        .agg(
            Orgs=("org_name", "nunique"),
            Subdomains=("subdomain", "nunique"),
            Unique_IPs=("ip_address", "nunique"),
            Avg_IPs_Per_Org=("ip_address", lambda x: round(x.nunique() / df.loc[x.index, "org_name"].nunique(), 2)),
            Critical_CVEs=("critical_cves", "sum"),
            High_CVEs=("high_cves", "sum"),
            CISA_KEV=("cisa_kev_count", "sum")
        )
        .reset_index()
    )
    lines.append(own_df.to_markdown(index=False))
    lines.append("")

    # 3. Sub-Sector Breakdown
    lines.append("## 3. Sub-Sector Attack Surface Breakdown")
    sub_df = (
        df.groupby("sub_sector")
        .agg(
            Orgs=("org_name", "nunique"),
            Unique_IPs=("ip_address", "nunique"),
            Total_Open_Ports=("port_count", "sum"),
            Critical_CVEs=("critical_cves", "sum"),
            High_CVEs=("high_cves", "sum"),
            Medium_CVEs=("medium_cves", "sum")
        )
        .reset_index()
        .sort_values(by="Critical_CVEs", ascending=False)
    )
    lines.append(sub_df.to_markdown(index=False))
    lines.append("")

    # 4. Top Exposed Ports & Legacy/ICS Protocol Check
    lines.append("## 4. Top 10 Exposed Ports & Protocol Hygiene")
    ports_series = df[df["open_ports"] != ""]["open_ports"].str.split(";").explode()
    top_ports = ports_series.value_counts().head(10).reset_index()
    top_ports.columns = ["Port", "Exposed_Host_Mappings"]
    lines.append(top_ports.to_markdown(index=False))
    lines.append("")

    # Check specific risky / legacy / ICS ports
    risky_port_map = {
        "21": "FTP (Unencrypted File Transfer)",
        "23": "Telnet (Unencrypted Remote Shell)",
        "445": "SMB (Windows File Sharing)",
        "3389": "RDP (Remote Desktop Protocol)",
        "502": "Modbus (ICS/SCADA)",
        "20000": "DNP3 (ICS/SCADA)",
        "2404": "IEC 60870-5-104 (Power Grid SCADA)",
        "47808": "BACnet (Building/Substation Automation)"
    }
    lines.append("### Legacy Remote Access & ICS/SCADA Port Exposure Check")
    port_counts = ports_series.value_counts().to_dict()
    for port, desc in risky_port_map.items():
        count = port_counts.get(port, 0)
        lines.append(f"- **Port {port} ({desc}):** {count} host mappings")
    lines.append("")

    # 5. Hosting & CDN Infrastructure Distribution
    lines.append("## 5. Top 10 Hosting Providers / ASNs")
    asn_df = (
        df.drop_duplicates(subset=["ip_address"])["asn_description"]
        .value_counts()
        .head(10)
        .reset_index()
    )
    asn_df.columns = ["ASN_Description", "Unique_IPs"]
    lines.append(asn_df.to_markdown(index=False))
    lines.append("")

    # 6. Top CWE Categories & CISA KEVs
    if not cve_df.empty:
        lines.append("## 6. Top 10 Weakness Categories (CWEs)")
        cwe_series = cve_df[cve_df["cwe"] != "NVD-CWE-noinfo"]["cwe"].str.split(";").explode()
        top_cwes = cwe_series.value_counts().head(10).reset_index()
        top_cwes.columns = ["CWE_ID", "Unique_CVE_Count"]
        lines.append(top_cwes.to_markdown(index=False))
        lines.append("")

        kev_df = cve_df[cve_df["cisa_kev"] == "Yes"][["cve_id", "cvss_score", "severity", "cwe", "description"]]
        lines.append(f"## 7. CISA Known Exploited Vulnerabilities (KEVs) Detected ({len(kev_df)} Unique CVEs)")
        if not kev_df.empty:
            lines.append(kev_df.to_markdown(index=False))
        else:
            lines.append("No CISA KEV entries detected in unique CVE set.")

    report_text = "\n".join(lines)
    with open(OUTPUT_MD, "w", encoding="utf-8") as f:
        f.write(report_text)

    print(report_text)
    print(f"\n[+] Saved all formatted tables to {OUTPUT_MD}")

if __name__ == "__main__":
    main()