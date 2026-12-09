import csv
import json
import os
import time
import requests

# ==============================================================================
# Configure via environment variables (or a local .env file):
#   CENSYS_PAT=<your_censys_personal_access_token>
#   CENSYS_ORG_ID=<optional_censys_org_id>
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
CENSYS_PAT = os.environ.get("CENSYS_PAT", "")
CENSYS_ORG_ID = os.environ.get("CENSYS_ORG_ID", "")  # Optional: Leave empty unless using a specific Censys Org ID
# ==============================================================================

INPUT_CSV = os.path.join("data", "subdomains_ips.csv")
INTERNETDB_CACHE = os.path.join("data", "internetdb_cache.json")
HOST_VULNS_CSV = os.path.join("data", "host_services_cves.csv")

def load_cache(filepath):
    if os.path.exists(filepath):
        with open(filepath, "r", encoding="utf-8") as f:
            return json.load(f)
    return {}

def save_cache(filepath, data):
    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)

def query_internetdb(ip):
    """Queries Shodan's free, zero-auth InternetDB API for open ports, CPEs, tags, and CVEs."""
    url = f"https://internetdb.shodan.io/{ip}"
    try:
        resp = requests.get(url, timeout=10)
        if resp.status_code == 200:
            return resp.json()
        elif resp.status_code == 404:
            return {"ip": ip, "ports": [], "cpes": [], "hostnames": [], "tags": [], "vulns": [], "status": "not_indexed"}
        elif resp.status_code == 429:
            time.sleep(3)
    except Exception:
        pass
    return {"ip": ip, "ports": [], "cpes": [], "hostnames": [], "tags": [], "vulns": [], "status": "error"}

def query_censys_host(ip, token, org_id=""):
    """Uses Censys Platform SDK to fetch detailed service/protocol metadata for a host."""
    if not token or token == "PASTE_YOUR_CENSYS_TOKEN_HERE":
        return []
    try:
        from censys_platform import SDK
        sdk_kwargs = {"personal_access_token": token}
        if org_id:
            sdk_kwargs["organization_id"] = org_id

        with SDK(**sdk_kwargs) as sdk:
            res = sdk.global_data.get_host(host_id=ip)
            services = []
            # Navigate the Censys Platform v3 response structure safely
            result_obj = getattr(res, "result", None)
            if result_obj and hasattr(result_obj, "result"):
                result_obj = result_obj.result
            resource = getattr(result_obj, "resource", None)
            
            if resource and getattr(resource, "services", None):
                for svc in resource.services:
                    port = getattr(svc, "port", "")
                    proto = getattr(svc, "protocol", "")
                    if port:
                        services.append(f"{port}/{proto}")
            return services
    except Exception:
        return []

def main():
    if not os.path.exists(INPUT_CSV):
        print(f"[-] Error: {INPUT_CSV} not found. Run 01_enum_and_resolve.py first.")
        return

    with open(INPUT_CSV, mode="r", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))

    unique_ips = sorted({row["ip_address"].strip() for row in rows if row.get("ip_address")})
    print(f"[*] Loaded {len(rows)} mappings across {len(unique_ips)} unique IPs.")

    cache = load_cache(INTERNETDB_CACHE)

    for idx, ip in enumerate(unique_ips, 1):
        if ip not in cache or cache[ip].get("status") == "error":
            cache[ip] = query_internetdb(ip)
            time.sleep(0.15)  # Gentle pacing (~6 req/sec)

        if idx % 50 == 0 or idx == len(unique_ips):
            save_cache(INTERNETDB_CACHE, cache)
            print(f"    -> Enriched {idx}/{len(unique_ips)} unique IPs via InternetDB...")

    # Run Censys Platform enrichment on high-risk IPs if token is provided
    if CENSYS_PAT and CENSYS_PAT != "PASTE_YOUR_CENSYS_TOKEN_HERE":
        risky_ips = [
            ip for ip, info in cache.items()
            if info.get("vulns") or any(t in info.get("tags", []) for t in ["vpn", "ics", "database", "remote-access"])
        ]
        print(f"\n[*] Running Censys Platform enrichment on {min(len(risky_ips), 100)} high-interest IPs...")
        for i, ip in enumerate(risky_ips[:100], 1):
            if "censys_services" not in cache[ip]:
                cache[ip]["censys_services"] = query_censys_host(ip, CENSYS_PAT, CENSYS_ORG_ID)
                time.sleep(1.2)  # Respect 1 concurrent action limit on Free Plan
            if i % 20 == 0 or i == min(len(risky_ips), 100):
                save_cache(INTERNETDB_CACHE, cache)
                print(f"    -> Censys checked {i}/{min(len(risky_ips), 100)} hosts...")
        save_cache(INTERNETDB_CACHE, cache)
    else:
        print("\n[!] No CENSYS_PAT configured—skipping Censys check and using Shodan InternetDB data.")

    # Write combined analytical dataset
    fieldnames = [
        "org_id", "org_name", "sub_sector", "ownership", "root_domain",
        "subdomain", "ip_address", "asn", "asn_description",
        "open_ports", "port_count", "cpes", "tags", "cves", "cve_count", "censys_services"
    ]

    indexed_hosts = 0
    total_cves_found = set()

    with open(HOST_VULNS_CSV, mode="w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()

        for row in rows:
            ip = row["ip_address"].strip()
            intel = cache.get(ip, {})
            ports = intel.get("ports", [])
            cpes = intel.get("cpes", [])
            tags = intel.get("tags", [])
            vulns = intel.get("vulns", [])
            censys_svcs = intel.get("censys_services", [])

            if ports:
                indexed_hosts += 1
            for v in vulns:
                total_cves_found.add(v)

            writer.writerow({
                "org_id": row["org_id"],
                "org_name": row["org_name"],
                "sub_sector": row["sub_sector"],
                "ownership": row["ownership"],
                "root_domain": row["root_domain"],
                "subdomain": row["subdomain"],
                "ip_address": ip,
                "asn": row["asn"],
                "asn_description": row["asn_description"],
                "open_ports": ";".join(map(str, sorted(ports))),
                "port_count": len(ports),
                "cpes": ";".join(cpes),
                "tags": ";".join(tags),
                "cves": ";".join(sorted(vulns)),
                "cve_count": len(vulns),
                "censys_services": ";".join(censys_svcs)
            })

    print(f"\n[+] Step 3 Complete!")
    print(f"    -> Saved full dataset to: {HOST_VULNS_CSV}")
    print(f"    -> Domain mappings with active indexed ports: {indexed_hosts}/{len(rows)}")
    print(f"    -> Unique CVEs discovered across sector: {len(total_cves_found)}")

if __name__ == "__main__":
    main()