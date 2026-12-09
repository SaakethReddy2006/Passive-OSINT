import csv
import json
import os
import re
import time
import urllib.parse
import requests
import dns.resolver
from concurrent.futures import ThreadPoolExecutor, as_completed
from ipwhois import IPWhois

INPUT_CSV = os.path.join("data", "targets.csv")
SUBDOMAINS_CSV = os.path.join("data", "subdomains_ips.csv")
ASN_CACHE_FILE = os.path.join("data", "asn_cache.json")

# Configure public DNS resolvers (completely passive to target infra)
resolver = dns.resolver.Resolver()
resolver.nameservers = ["8.8.8.8", "1.1.1.1"]
resolver.timeout = 4.0
resolver.lifetime = 4.0

def load_asn_cache():
    if os.path.exists(ASN_CACHE_FILE):
        with open(ASN_CACHE_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    return {}

def save_asn_cache(cache):
    with open(ASN_CACHE_FILE, "w", encoding="utf-8") as f:
        json.dump(cache, f, indent=2)

def fetch_crtsh_subdomains(root_domain, retries=3):
    """Queries crt.sh Certificate Transparency logs for passive subdomain discovery."""
    url = f"https://crt.sh/?q=%25.{urllib.parse.quote(root_domain)}&output=json"
    headers = {"User-Agent": "Mozilla/5.0 (Academic Research; India Energy Attack Surface Mapping)"}
    subdomains = set([root_domain.lower()])

    for attempt in range(retries):
        try:
            resp = requests.get(url, headers=headers, timeout=25)
            if resp.status_code == 200:
                data = resp.json()
                for entry in data:
                    names = entry.get("name_value", "").split("\n")
                    for name in names:
                        clean = name.strip().lower()
                        # Strip wildcard prefix and validate domain format
                        if clean.startswith("*."):
                            clean = clean[2:]
                        if clean.endswith(root_domain.lower()) and re.match(r"^[a-z0-9.-]+$", clean):
                            subdomains.add(clean)
                return sorted(subdomains)
            elif resp.status_code in (429, 502, 503, 504):
                time.sleep(4 * (attempt + 1))
        except Exception:
            time.sleep(3 * (attempt + 1))
    return sorted(subdomains)

def resolve_domain(domain):
    """Resolves A (IPv4) and CNAME records for a given subdomain."""
    ips = []
    cname = ""
    try:
        cname_ans = resolver.resolve(domain, "CNAME")
        cname = str(cname_ans[0].target).rstrip(".")
    except Exception:
        pass

    try:
        a_ans = resolver.resolve(domain, "A")
        ips = [rdata.address for rdata in a_ans]
    except Exception:
        pass

    return domain, ips, cname

def lookup_asn(ip, asn_cache):
    """Maps an IPv4 address to its ASN and Organization/Cloud Provider."""
    if ip in asn_cache:
        return asn_cache[ip]
    try:
        obj = IPWhois(ip)
        res = obj.lookup_rdap(depth=1)
        info = {
            "asn": res.get("asn", "Unknown"),
            "asn_description": res.get("asn_description", "Unknown"),
            "network_cidr": res.get("asn_cidr", "Unknown")
        }
    except Exception:
        info = {"asn": "Unknown", "asn_description": "Unknown", "network_cidr": "Unknown"}
    
    asn_cache[ip] = info
    return info

def main():
    if not os.path.exists(INPUT_CSV):
        print(f"[-] Error: {INPUT_CSV} not found. Run target.py first.")
        return

    asn_cache = load_asn_cache()
    all_rows = []
    unique_ips = set()

    with open(INPUT_CSV, mode="r", encoding="utf-8") as f:
        targets = list(csv.DictReader(f))

    print(f"[*] Starting passive enumeration for {len(targets)} organizations...\n")

    for idx, org in enumerate(targets, 1):
        org_id = org["org_id"]
        org_name = org["org_name"]
        sub_sector = org["sub_sector"]
        ownership = org["ownership"]
        root_domain = org["root_domain"].strip()

        print(f"[{idx}/{len(targets)}] Enumerating {org_name} ({root_domain})...")
        subdomains = fetch_crtsh_subdomains(root_domain)
        print(f"    -> Found {len(subdomains)} unique subdomains in CT logs. Resolving DNS...")

        # Resolve DNS concurrently (max 15 threads to avoid local resolver throttling)
        resolved_count = 0
        with ThreadPoolExecutor(max_workers=15) as executor:
            futures = {executor.submit(resolve_domain, sub): sub for sub in subdomains}
            for future in as_completed(futures):
                sub, ips, cname = future.result()
                if ips:
                    resolved_count += 1
                    for ip in ips:
                        unique_ips.add(ip)
                        all_rows.append({
                            "org_id": org_id,
                            "org_name": org_name,
                            "sub_sector": sub_sector,
                            "ownership": ownership,
                            "root_domain": root_domain,
                            "subdomain": sub,
                            "cname": cname,
                            "ip_address": ip
                        })

        print(f"    -> {resolved_count} active subdomains resolved to IPs.")
        time.sleep(1.5)  # Polite delay for crt.sh

    print(f"\n[*] Enriching {len(unique_ips)} unique IP addresses with ASN & Hosting Provider info...")
    for i, ip in enumerate(sorted(unique_ips), 1):
        lookup_asn(ip, asn_cache)
        if i % 25 == 0:
            save_asn_cache(asn_cache)
            print(f"    -> Processed {i}/{len(unique_ips)} unique IPs...")

    save_asn_cache(asn_cache)

    # Merge ASN metadata and save final Step 2 dataset
    fieldnames = [
        "org_id", "org_name", "sub_sector", "ownership", "root_domain",
        "subdomain", "cname", "ip_address", "asn", "asn_description", "network_cidr"
    ]

    with open(SUBDOMAINS_CSV, mode="w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for row in all_rows:
            asn_info = asn_cache.get(row["ip_address"], {})
            row["asn"] = asn_info.get("asn", "Unknown")
            row["asn_description"] = asn_info.get("asn_description", "Unknown")
            row["network_cidr"] = asn_info.get("network_cidr", "Unknown")
            writer.writerow(row)

    print(f"\n[+] Step 2 Complete! Saved {len(all_rows)} domain-to-IP mappings to {SUBDOMAINS_CSV}")

if __name__ == "__main__":
    main()