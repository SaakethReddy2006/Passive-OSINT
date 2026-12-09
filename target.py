import csv
import os

# Master dataset of 75 Indian Energy & Power organizations
organizations = [
    (1, "NTPC Limited", "Power Generation", "Central PSU", "ntpc.co.in"),
    (2, "Power Grid Corporation of India", "Power Transmission", "Central PSU", "powergrid.in"),
    (3, "NHPC Limited", "Power Generation", "Central PSU", "nhpcindia.com"),
    (4, "Nuclear Power Corporation of India (NPCIL)", "Power Generation", "Central PSU", "npcil.nic.in"),
    (5, "NLC India Limited", "Power Generation", "Central PSU", "nlcindia.in"),
    (6, "SJVN Limited", "Power Generation", "Central PSU", "sjvn.nic.in"),
    (7, "THDC India Limited", "Power Generation", "Central PSU", "thdc.co.in"),
    (8, "NEEPCO Limited", "Power Generation", "Central PSU", "neepco.co.in"),
    (9, "Damodar Valley Corporation (DVC)", "Power Generation & Dist", "Central PSU", "dvc.gov.in"),
    (10, "Grid Controller of India (Grid-India)", "Grid Operations", "Central PSU", "grid-india.in"),
    (11, "Central Electricity Authority (CEA)", "Regulator", "Central Govt", "cea.nic.in"),
    (12, "Central Electricity Regulatory Commission (CERC)", "Regulator", "Central Govt", "cercind.gov.in"),
    (13, "Bureau of Energy Efficiency (BEE)", "Regulator", "Central Govt", "beeindia.gov.in"),
    (14, "Solar Energy Corporation of India (SECI)", "Renewables", "Central PSU", "seci.co.in"),
    (15, "Power Finance Corporation (PFC)", "Power Finance", "Central PSU", "pfcindia.com"),
    (16, "REC Limited", "Power Finance", "Central PSU", "recindia.nic.in"),
    (17, "Energy Efficiency Services Limited (EESL)", "Energy Services", "Central PSU", "eeslindia.org"),
    (18, "PTC India Limited", "Power Trading", "Public-Private", "ptcindia.com"),
    (19, "Indian Energy Exchange (IEX)", "Power Trading", "Private", "iexindia.com"),
    (20, "Oil and Natural Gas Corporation (ONGC)", "Oil & Gas", "Central PSU", "ongcindia.com"),
    (21, "Indian Oil Corporation Limited (IOCL)", "Oil & Gas", "Central PSU", "iocl.com"),
    (22, "Bharat Petroleum Corporation Limited (BPCL)", "Oil & Gas", "Central PSU", "bharatpetroleum.in"),
    (23, "Hindustan Petroleum Corporation Limited (HPCL)", "Oil & Gas", "Central PSU", "hindustanpetroleum.com"),
    (24, "GAIL (India) Limited", "Oil & Gas", "Central PSU", "gailonline.com"),
    (25, "Oil India Limited", "Oil & Gas", "Central PSU", "oil-india.com"),
    (26, "Mangalore Refinery and Petrochemicals (MRPL)", "Oil & Gas", "Central PSU", "mrpl.co.in"),
    (27, "Chennai Petroleum Corporation (CPCL)", "Oil & Gas", "Central PSU", "cpcl.co.in"),
    (28, "Petronet LNG Limited", "Oil & Gas", "Public-Private", "petronetlng.in"),
    (29, "Indraprastha Gas Limited (IGL)", "City Gas Dist", "Public-Private", "iglonline.net"),
    (30, "Mahanagar Gas Limited (MGL)", "City Gas Dist", "Public-Private", "mahanagargas.com"),
    (31, "Gujarat Gas Limited", "City Gas Dist", "State PSU", "gujaratgas.com"),
    (32, "Coal India Limited", "Coal & Energy", "Central PSU", "coalindia.in"),
    (33, "Singareni Collieries Company (SCCL)", "Coal & Energy", "State PSU", "scclmines.com"),
    (34, "Tata Power Company Limited", "Integrated Power", "Private", "tatapower.com"),
    (35, "Adani Power Limited", "Power Generation", "Private", "adanipower.com"),
    (36, "Adani Green Energy Limited", "Renewables", "Private", "adanigreenenergy.com"),
    (37, "Adani Energy Solutions Limited", "Power Transmission", "Private", "adanienergysolutions.com"),
    (38, "Adani Total Gas Limited", "City Gas Dist", "Private", "adanigas.com"),
    (39, "Reliance Power Limited", "Power Generation", "Private", "reliancepower.co.in"),
    (40, "JSW Energy Limited", "Power Generation", "Private", "jsw.in"),
    (41, "Torrent Power Limited", "Integrated Power", "Private", "torrentpower.com"),
    (42, "CESC Limited", "Integrated Power", "Private", "cesc.co.in"),
    (43, "ReNew Energy Global", "Renewables", "Private", "renew.com"),
    (44, "Greenko Group", "Renewables", "Private", "greenkogroup.com"),
    (45, "Azure Power", "Renewables", "Private", "azurepower.com"),
    (46, "Hero Future Energies", "Renewables", "Private", "herofutureenergies.com"),
    (47, "ACME Solar Holdings", "Renewables", "Private", "acme.in"),
    (48, "Vikram Solar", "Renewables", "Private", "vikramsolar.com"),
    (49, "Suzlon Energy", "Renewables", "Private", "suzlon.com"),
    (50, "Jindal India Thermal Power", "Power Generation", "Private", "jindalpower.com"),
    (51, "Jaiprakash Power Ventures", "Power Generation", "Private", "jppowerventures.com"),
    (52, "RattanIndia Power", "Power Generation", "Private", "rattanindiapower.com"),
    (53, "MSEDCL (Mahadiscom)", "State DISCOM", "State PSU", "mahadiscom.in"),
    (54, "MAHAGENCO", "State GENCO", "State PSU", "mahagenco.in"),
    (55, "MAHATRANSCO", "State TRANSCO", "State PSU", "mahatransco.in"),
    (56, "BESCOM (Bangalore)", "State DISCOM", "State PSU", "bescom.karnataka.gov.in"),
    (57, "KPTCL (Karnataka)", "State TRANSCO", "State PSU", "kptcl.karnataka.gov.in"),
    (58, "TANGEDCO (Tamil Nadu)", "State DISCOM & GENCO", "State PSU", "tangedco.org"),
    (59, "TGSPDCL (Telangana Southern)", "State DISCOM", "State PSU", "tgsouthernpower.org"),
    (60, "TGNPDCL (Telangana Northern)", "State DISCOM", "State PSU", "tgnpdcl.com"),
    (61, "APEPDCL (Andhra Eastern)", "State DISCOM", "State PSU", "apeasternpower.com"),
    (62, "APSPDCL (Andhra Southern)", "State DISCOM", "State PSU", "apspdcl.in"),
    (63, "Kerala State Electricity Board (KSEB)", "State DISCOM & GENCO", "State PSU", "kseb.in"),
    (64, "UPPCL (Uttar Pradesh)", "State DISCOM", "State PSU", "uppcl.org"),
    (65, "PSPCL (Punjab)", "State DISCOM & GENCO", "State PSU", "pspcl.in"),
    (66, "WBSEDCL (West Bengal)", "State DISCOM", "State PSU", "wbsedcl.in"),
    (67, "GUVNL (Gujarat)", "State Power Holding", "State PSU", "guvnl.com"),
    (68, "MGVCL (Madhya Gujarat)", "State DISCOM", "State PSU", "mgvcl.com"),
    (69, "DGVCL (Dakshin Gujarat)", "State DISCOM", "State PSU", "dgvcl.com"),
    (70, "JVVNL (Jaipur Vidyut)", "State DISCOM", "State PSU", "energy.rajasthan.gov.in"),
    (71, "DHBVN (Dakshin Haryana)", "State DISCOM", "State PSU", "dhbvn.org.in"),
    (72, "UHBVN (Uttar Haryana)", "State DISCOM", "State PSU", "uhbvn.org.in"),
    (73, "BSES Rajdhani Power (Delhi)", "DISCOM", "Private-JV", "bsesdelhi.com"),
    (74, "Tata Power Delhi Distribution (TPDDL)", "DISCOM", "Private-JV", "tatapower-ddl.com"),
    (75, "Noida Power Company (NPCL)", "DISCOM", "Private", "noidapower.com"),
]

def main():
    os.makedirs("data", exist_ok=True)
    filepath = os.path.join("data", "targets.csv")
    
    headers = ["org_id", "org_name", "sub_sector", "ownership", "root_domain"]
    
    with open(filepath, mode="w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerow(headers)
        writer.writerows(organizations)
        
    print(f"[+] Successfully saved {len(organizations)} organizations to {filepath}")

if __name__ == "__main__":
    main()