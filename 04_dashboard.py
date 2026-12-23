import io
import os
from datetime import datetime
import pandas as pd
import plotly.express as px
import streamlit as st
from docx import Document
from docx.enum.section import WD_ORIENT
from docx.shared import Inches, Pt
from fpdf import FPDF

st.set_page_config(
    page_title="India Energy Sector — OSINT Attack Surface",
    page_icon=":material/bolt:",
    layout="wide",
    initial_sidebar_state="expanded"
)

st.markdown("""
<style>
    /* Subtle SOC ambient background */
    .stApp {
        background:
            radial-gradient(1200px 500px at 15% -10%, rgba(56, 189, 248, 0.10), transparent 60%),
            radial-gradient(900px 450px at 90% 0%, rgba(16, 185, 129, 0.07), transparent 55%),
            #090D16;
    }
    .block-container {
        padding-top: 4.25rem !important;
        padding-bottom: 1.75rem !important;
        max-width: 1440px;
    }
    /* Make top Streamlit header blend smoothly instead of hard dark bar */
    [data-testid="stHeader"] {
        background: transparent !important;
    }
    h1 {
        font-size: 2.05rem !important;
        font-weight: 700 !important;
        margin-bottom: 0.15rem !important;
        letter-spacing: -0.025em;
        color: #F8FAFC !important;
    }
    h4 {
        font-size: 1.02rem !important;
        font-weight: 600 !important;
        margin-bottom: 0.65rem !important;
        color: #E2E8F0 !important;
        letter-spacing: -0.01em;
    }
    /* Sidebar refinement */
    [data-testid="stSidebar"] {
        background: linear-gradient(180deg, #0D1424 0%, #090D16 100%) !important;
        border-right: 1px solid rgba(148, 163, 184, 0.12);
    }
    /* Elevated bordered cards */
    [data-testid="stVerticalBlockBorderWrapper"] {
        background: rgba(15, 23, 42, 0.68) !important;
        border: 1px solid rgba(148, 163, 184, 0.14) !important;
        border-radius: 12px !important;
        transition: border-color 0.2s ease, background 0.2s ease;
    }
    [data-testid="stVerticalBlockBorderWrapper"]:hover {
        border-color: rgba(56, 189, 248, 0.30) !important;
    }
    /* Crisp KPI metric typography */
    [data-testid="stMetric"] {
        padding: 0.25rem 0.15rem;
    }
    [data-testid="stMetricLabel"] {
        font-size: 0.78rem !important;
        font-weight: 600 !important;
        text-transform: uppercase;
        letter-spacing: 0.04em;
        color: #94A3B8 !important;
    }
    [data-testid="stMetricValue"] {
        font-size: 1.75rem !important;
        font-weight: 700 !important;
        color: #F8FAFC !important;
        font-variant-numeric: tabular-nums;
    }
    [data-testid="stMetricDelta"] {
        font-size: 0.78rem !important;
        font-weight: 600 !important;
    }
    /* Sleek Tab bar */
    button[data-baseweb="tab"] {
        font-weight: 600 !important;
        font-size: 0.90rem !important;
        padding: 0.65rem 1.05rem !important;
        color: #94A3B8 !important;
        border-radius: 8px 8px 0 0 !important;
        transition: color 0.15s ease, background 0.15s ease;
    }
    button[data-baseweb="tab"]:hover {
        color: #E2E8F0 !important;
        background: rgba(56, 189, 248, 0.06) !important;
    }
    button[data-baseweb="tab"][aria-selected="true"] {
        color: #38BDF8 !important;
        background: rgba(56, 189, 248, 0.08) !important;
    }
    /* Header status pills */
    .soc-pill-row {
        display: flex;
        flex-wrap: wrap;
        gap: 8px;
        margin-bottom: 0.45rem;
    }
    .soc-pill {
        display: inline-flex;
        align-items: center;
        gap: 6px;
        padding: 3px 10px;
        border-radius: 999px;
        font-size: 0.73rem;
        font-weight: 600;
        letter-spacing: 0.04em;
        text-transform: uppercase;
        border: 1px solid rgba(56, 189, 248, 0.30);
        background: rgba(56, 189, 248, 0.10);
        color: #38BDF8;
    }
    .soc-pill.green {
        border-color: rgba(16, 185, 129, 0.35);
        background: rgba(16, 185, 129, 0.10);
        color: #34D399;
    }
    .soc-pill.amber {
        border-color: rgba(245, 158, 11, 0.35);
        background: rgba(245, 158, 11, 0.10);
        color: #FBBF24;
    }
    /* Subtle scrollbar for tables */
    ::-webkit-scrollbar { width: 8px; height: 8px; }
    ::-webkit-scrollbar-track { background: #090D16; }
    ::-webkit-scrollbar-thumb { background: #1E293B; border-radius: 4px; }
    ::-webkit-scrollbar-thumb:hover { background: #334155; }
</style>
""", unsafe_allow_html=True)

CHART_LAYOUT_DEFAULTS = dict(
    paper_bgcolor="rgba(0,0,0,0)",
    plot_bgcolor="rgba(0,0,0,0)",
    font=dict(color="#CBD5E1", size=12),
    hoverlabel=dict(bgcolor="#0F172A", bordercolor="#334155", font=dict(color="#F8FAFC")),
)

DATA_FILE = os.path.join("data", "correlated_attack_surface.csv")
CVE_FILE = os.path.join("data", "cve_details.csv")

@st.cache_data
def load_data():
    df = pd.read_csv(DATA_FILE)
    cve_df = pd.read_csv(CVE_FILE) if os.path.exists(CVE_FILE) else pd.DataFrame()

    df["open_ports"] = df["open_ports"].fillna("").astype(str)
    df["cves"] = df["cves"].fillna("").astype(str)
    df["asn_description"] = df["asn_description"].fillna("Unknown")

    def classify_risk(row):
        if row["critical_cves"] > 0 or row["cisa_kev_count"] > 0:
            return "Critical"
        elif row["high_cves"] > 0:
            return "High"
        elif row["medium_cves"] > 0:
            return "Medium"
        elif row["low_cves"] > 0:
            return "Low"
        return "Clean"

    df["risk_level"] = df.apply(classify_risk, axis=1)
    return df, cve_df

# ------------------------------------------------------------------------------
# NATIVE REPORT GENERATORS (PDF, WORD DOCX, EXCEL XLSX)
# ------------------------------------------------------------------------------
def build_pdf_report(domain_df, sector_label, owner_label, risk_label):
    pdf = FPDF(orientation="L", unit="mm", format="A4")
    pdf.set_auto_page_break(auto=True, margin=12)
    pdf.add_page()

    # Title & Metadata
    pdf.set_font("Helvetica", "B", 15)
    pdf.set_text_color(15, 23, 42)
    pdf.cell(0, 8, "Indian Energy & Power Sector - External Attack Surface Report", new_x="LMARGIN", new_y="NEXT")

    pdf.set_font("Helvetica", "", 9)
    pdf.set_text_color(100, 116, 139)
    meta = (
        f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M')}  |  "
        f"Filters: Sub-Sector={sector_label}, Ownership={owner_label}, Risk={risk_label}  |  "
        f"Scope: 2024-2026 CVEs"
    )
    pdf.cell(0, 6, meta, new_x="LMARGIN", new_y="NEXT")
    pdf.ln(3)

    # KPI Summary Strip
    orgs = domain_df["org_name"].nunique()
    subs = domain_df["subdomain"].nunique()
    ips = domain_df["ip_address"].nunique()
    crit = int(domain_df["critical_cves"].sum())
    kev = int(domain_df["cisa_kev_count"].sum())

    kpis = [
        ("Organizations", str(orgs)),
        ("Active Subdomains", f"{subs:,}"),
        ("Unique Public IPs", f"{ips:,}"),
        ("Critical CVEs (9.0+)", str(crit)),
        ("CISA KEV Matches", str(kev)),
    ]
    col_w = 53
    for label, val in kpis:
        pdf.set_fill_color(241, 245, 249)
        pdf.set_draw_color(203, 213, 225)
        x_start, y_start = pdf.get_x(), pdf.get_y()
        pdf.rect(x_start, y_start, col_w, 15, style="FD")
        pdf.set_xy(x_start + 3, y_start + 2)
        pdf.set_font("Helvetica", "", 7.5)
        pdf.set_text_color(71, 85, 105)
        pdf.cell(col_w - 6, 4, label)
        pdf.set_xy(x_start + 3, y_start + 7)
        pdf.set_font("Helvetica", "B", 11)
        pdf.set_text_color(15, 23, 42)
        pdf.cell(col_w - 6, 6, val)
        pdf.set_xy(x_start + col_w + 2, y_start)

    pdf.ln(19)

    # Table Header
    pdf.set_font("Helvetica", "B", 10)
    pdf.set_text_color(15, 23, 42)
    pdf.cell(0, 6, f"Domain & Vulnerability Summary (Top {min(len(domain_df), 150)} Records)", new_x="LMARGIN", new_y="NEXT")
    pdf.ln(1)

    headers = ["Subdomain", "Organization", "Risk", "CVSS", "IP Address", "Ports", "CVEs (2024-2026)"]
    widths = [54, 48, 18, 13, 28, 28, 88]

    pdf.set_fill_color(30, 41, 59)
    pdf.set_text_color(255, 255, 255)
    pdf.set_font("Helvetica", "B", 8)
    for h, w in zip(headers, widths):
        pdf.cell(w, 7, h, border=1, fill=True)
    pdf.ln()

    # Table Rows
    pdf.set_font("Helvetica", "", 7.5)
    pdf.set_text_color(30, 41, 59)
    for idx, (_, row) in enumerate(domain_df.head(150).iterrows()):
        if idx % 2 == 1:
            pdf.set_fill_color(248, 250, 252)
        else:
            pdf.set_fill_color(255, 255, 255)

        vals = [
            str(row["subdomain"])[:34],
            str(row["org_name"])[:28],
            str(row["risk_level"]),
            f"{float(row['max_cvss_score']):.1f}",
            str(row["ip_address"]),
            str(row["open_ports"])[:18],
            str(row["cves"]).replace(";", ", ")[:55],
        ]
        for val, w in zip(vals, widths):
            safe_val = val.encode("latin-1", "replace").decode("latin-1")
            pdf.cell(w, 6, safe_val, border=1, fill=True)
        pdf.ln()

    return bytes(pdf.output())

def build_docx_report(domain_df, sector_label, owner_label, risk_label):
    doc = Document()
    section = doc.sections[0]

    # Switch to Landscape (11.69 x 8.27 in) so wide tables fit cleanly
    section.orientation = WD_ORIENT.LANDSCAPE
    section.page_width, section.page_height = section.page_height, section.page_width
    section.left_margin = Inches(0.5)
    section.right_margin = Inches(0.5)
    section.top_margin = Inches(0.5)
    section.bottom_margin = Inches(0.5)

    doc.add_heading("Indian Energy & Power Sector — Attack Surface Report", level=1)
    p_meta = doc.add_paragraph(
        f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M')} | "
        f"Filters: Sub-Sector={sector_label}, Ownership={owner_label}, Risk={risk_label} | Scope: 2024–2026 CVEs"
    )
    p_meta.runs[0].font.size = Pt(9)

    # Summary Bullets
    doc.add_heading("Executive Summary", level=2)
    summary_items = [
        f"Organizations Analyzed: {domain_df['org_name'].nunique()}",
        f"Active Subdomains Mapped: {domain_df['subdomain'].nunique():,}",
        f"Unique Public IPv4 Addresses: {domain_df['ip_address'].nunique():,}",
        f"Critical CVEs (CVSS 9.0+): {int(domain_df['critical_cves'].sum())}",
        f"CISA Known Exploited Vulnerabilities (KEV) Matches: {int(domain_df['cisa_kev_count'].sum())}",
    ]
    for item in summary_items:
        doc.add_paragraph(item, style="List Bullet")

    # Domain Table with Explicit Column Widths (Total = 10.69 inches)
    doc.add_heading(f"Mapped Domains & Risk Posture (Top {min(len(domain_df), 100)} Records)", level=2)
    cols = ["Subdomain", "Organization", "Risk", "CVSS", "IP Address", "Ports", "CVE IDs (2024–2026)"]
    col_widths = [Inches(2.1), Inches(1.8), Inches(0.75), Inches(0.65), Inches(1.2), Inches(1.1), Inches(3.09)]

    table = doc.add_table(rows=1, cols=len(cols))
    table.style = "Light Grid Accent 1"
    table.autofit = False

    # Format Header Row
    for i, (col_name, width) in enumerate(zip(cols, col_widths)):
        cell = table.rows[0].cells[i]
        cell.width = width
        cell.text = col_name
        for p in cell.paragraphs:
            for r in p.runs:
                r.font.size = Pt(8.5)
                r.font.bold = True

    # Populate Data Rows
    for _, row in domain_df.head(100).iterrows():
        cells = table.add_row().cells
        row_vals = [
            str(row["subdomain"]),
            str(row["org_name"]),
            str(row["risk_level"]),
            f"{float(row['max_cvss_score']):.1f}",
            str(row["ip_address"]),
            str(row["open_ports"]).replace(";", ", "),
            str(row["cves"]).replace(";", ", "),
        ]
        for cell, val, width in zip(cells, row_vals, col_widths):
            cell.width = width
            cell.text = val
            for p in cell.paragraphs:
                for r in p.runs:
                    r.font.size = Pt(8)

    buf = io.BytesIO()
    doc.save(buf)
    return buf.getvalue()

def build_excel_report(domain_df, org_df):
    output = io.BytesIO()
    with pd.ExcelWriter(output, engine="openpyxl") as writer:
        org_df.to_excel(writer, sheet_name="Organization Summary", index=False)
        domain_df.to_excel(writer, sheet_name="Domain & CVE Details", index=False)
    return output.getvalue()

if not os.path.exists(DATA_FILE):
    st.error("`data/correlated_attack_surface.csv` not found. Ensure your filtered CSV files are inside the `data/` folder.")
    st.stop()

df, cve_df = load_data()

# ------------------------------------------------------------------------------
# SIDEBAR: GLOBAL FILTERS ONLY
# ------------------------------------------------------------------------------
with st.sidebar:
    st.header("Filters", divider=True)
    search_query = st.text_input(
        "Search domain, org, IP, or CVE",
        placeholder="e.g., ntpc.co.in, Tata, CVE-2024..."
    )
    sector_filter = st.selectbox(
        "Sub-sector",
        ["All"] + sorted(df["sub_sector"].dropna().unique().tolist())
    )
    owner_filter = st.selectbox(
        "Ownership model",
        ["All"] + sorted(df["ownership"].dropna().unique().tolist())
    )
    risk_filter = st.selectbox(
        "Risk level",
        ["All", "Critical", "High", "Medium", "Low", "Clean"]
    )
    st.space("small")
    only_kev = st.toggle("Only CISA KEV exploited assets", value=False)
    st.divider()
    st.caption("Scope: 2024–2026 CVEs | Passive OSINT Only")

# Apply Global Filters
filtered = df.copy()
if search_query:
    mask = (
        filtered["subdomain"].str.contains(search_query, case=False, na=False) |
        filtered["org_name"].str.contains(search_query, case=False, na=False) |
        filtered["ip_address"].str.contains(search_query, case=False, na=False) |
        filtered["cves"].str.contains(search_query, case=False, na=False)
    )
    filtered = filtered[mask]
if sector_filter != "All":
    filtered = filtered[filtered["sub_sector"] == sector_filter]
if owner_filter != "All":
    filtered = filtered[filtered["ownership"] == owner_filter]
if risk_filter != "All":
    filtered = filtered[filtered["risk_level"] == risk_filter]
if only_kev:
    filtered = filtered[filtered["cisa_kev_count"] > 0]

org_summary = (
    filtered.groupby(["org_name", "sub_sector", "ownership"])
    .agg(
        Subdomains=("subdomain", "nunique"),
        Unique_IPs=("ip_address", "nunique"),
        Open_Ports=("port_count", "sum"),
        Critical=("critical_cves", "sum"),
        High=("high_cves", "sum"),
        CISA_KEV=("cisa_kev_count", "sum"),
        Max_CVSS=("max_cvss_score", "max")
    )
    .reset_index()
    .sort_values(by=["Critical", "High", "Unique_IPs"], ascending=False)
)

# ------------------------------------------------------------------------------
# HEADER & TOP KPI ROW
# ------------------------------------------------------------------------------
st.markdown("""
<div class="soc-pill-row">
    <span class="soc-pill green">● 100% Passive OSINT</span>
    <span class="soc-pill">2024–2026 CVE Scope</span>
    <span class="soc-pill amber">Indian Energy & Power Sector</span>
</div>
""", unsafe_allow_html=True)
st.title("Indian Energy & Power Sector — Attack Surface Dashboard")
st.caption("Passive OSINT correlation of domains, public IPs, hosting ASNs, network services, and 2024–2026 CVEs.")

k1, k2, k3, k4, k5 = st.columns(5, border=True)
k1.metric("Organizations", filtered["org_name"].nunique(), help="Organizations matching active filters")
k2.metric("Active Subdomains", f"{filtered['subdomain'].nunique():,}")
k3.metric("Unique Public IPs", f"{filtered['ip_address'].nunique():,}")
k4.metric("Critical CVEs (9.0+)", int(filtered["critical_cves"].sum()))
k5.metric("CISA KEV Matches", int(filtered["cisa_kev_count"].sum()))

# ------------------------------------------------------------------------------
# ORGANIZED SECTIONS (TABS)
# ------------------------------------------------------------------------------
tab_overview, tab_domains, tab_network, tab_vulns = st.tabs([
    "Overview & Charts",
    "Domain & Risk Explorer",
    "Network, Cloud & ICS Hygiene",
    "Vulnerabilities & CISA KEV"
])

# ==============================================================================
# SECTION 1: OVERVIEW & CHARTS
# ==============================================================================
with tab_overview:
    col1, col2 = st.columns(2, border=True)

    with col1:
        st.markdown("#### CVE Severity by Sub-Sector")
        sev_df = (
            filtered.groupby("sub_sector")[["critical_cves", "high_cves", "medium_cves", "low_cves"]]
            .sum()
            .reset_index()
        )
        sev_df["total"] = sev_df[["critical_cves", "high_cves", "medium_cves", "low_cves"]].sum(axis=1)
        sev_df = sev_df.sort_values("total", ascending=True).tail(10)
        sev_melted = sev_df.melt(
            id_vars="sub_sector",
            value_vars=["critical_cves", "high_cves", "medium_cves", "low_cves"],
            var_name="Severity",
            value_name="Count"
        )
        sev_melted["Severity"] = sev_melted["Severity"].str.replace("_cves", "").str.upper()

        fig_sev = px.bar(
            sev_melted,
            y="sub_sector",
            x="Count",
            color="Severity",
            orientation="h",
            barmode="stack",
            color_discrete_map={"CRITICAL": "#EF4444", "HIGH": "#F59E0B", "MEDIUM": "#3B82F6", "LOW": "#10B981"},
            labels={"sub_sector": "", "Count": "CVE Instances"}
        )
        fig_sev.update_layout(
            **CHART_LAYOUT_DEFAULTS,
            margin=dict(l=10, r=10, t=35, b=10),
            height=340,
            legend=dict(orientation="h", yanchor="bottom", y=1.02, xanchor="right", x=1, title=""),
            xaxis=dict(gridcolor="rgba(148,163,184,0.12)", zeroline=False),
            yaxis=dict(gridcolor="rgba(0,0,0,0)")
        )
        st.plotly_chart(fig_sev, width="stretch")

    with col2:
        st.markdown("#### Posture by Ownership Model")
        own_df = (
            filtered.groupby("ownership")
            .agg(
                Unique_IPs=("ip_address", "nunique"),
                Critical_CVEs=("critical_cves", "sum"),
                High_CVEs=("high_cves", "sum")
            )
            .reset_index()
            .melt(id_vars="ownership", var_name="Metric", value_name="Count")
        )
        fig_own = px.bar(
            own_df,
            x="ownership",
            y="Count",
            color="Metric",
            barmode="group",
            color_discrete_map={"Unique_IPs": "#3B82F6", "Critical_CVEs": "#EF4444", "High_CVEs": "#F59E0B"},
            labels={"ownership": "", "Count": "Count"}
        )
        fig_own.update_layout(
            **CHART_LAYOUT_DEFAULTS,
            margin=dict(l=10, r=10, t=35, b=10),
            height=340,
            legend=dict(orientation="h", yanchor="bottom", y=1.02, xanchor="right", x=1, title=""),
            yaxis=dict(gridcolor="rgba(148,163,184,0.12)", zeroline=False),
            xaxis=dict(gridcolor="rgba(0,0,0,0)")
        )
        st.plotly_chart(fig_own, width="stretch")

    with st.container(border=True):
        st.markdown("#### Organization Risk Summary")
        st.dataframe(
            org_summary,
            width="stretch",
            hide_index=True,
            column_config={
                "org_name": "Organization",
                "sub_sector": "Sub-Sector",
                "ownership": "Ownership",
                "Max_CVSS": st.column_config.ProgressColumn("Max CVSS", min_value=0, max_value=10, format="%.1f")
            }
        )

# ==============================================================================
# SECTION 2: DOMAIN & RISK EXPLORER (PDF, WORD, EXCEL, CSV EXPORT)
# ==============================================================================
with tab_domains:
    with st.container(border=True):
        header_col, btn_col = st.columns([2.8, 1.2], vertical_alignment="bottom")
        header_col.markdown(f"#### Mapped Domains & Risk Posture ({len(filtered):,} records)")

        sorted_domains = filtered.sort_values(
            by=["critical_cves", "cisa_kev_count", "high_cves", "max_cvss_score"],
            ascending=False
        )

        with btn_col:
            with st.popover("Export / Generate Report", icon=":material/download:", width="stretch"):
                st.caption("Generate report from filtered view:")

                # 1. PDF Report
                pdf_bytes = build_pdf_report(sorted_domains, sector_filter, owner_filter, risk_filter)
                st.download_button(
                    label="PDF Report (.pdf)",
                    icon=":material/picture_as_pdf:",
                    data=pdf_bytes,
                    file_name="india_energy_osint_report.pdf",
                    mime="application/pdf",
                    width="stretch"
                )

                # 2. Word Document
                docx_bytes = build_docx_report(sorted_domains, sector_filter, owner_filter, risk_filter)
                st.download_button(
                    label="Word Document (.docx)",
                    icon=":material/description:",
                    data=docx_bytes,
                    file_name="india_energy_osint_report.docx",
                    mime="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                    width="stretch"
                )

                # 3. Excel Multi-Tab Workbook
                xlsx_bytes = build_excel_report(sorted_domains, org_summary)
                st.download_button(
                    label="Excel Workbook (.xlsx)",
                    icon=":material/table_view:",
                    data=xlsx_bytes,
                    file_name="india_energy_osint_report.xlsx",
                    mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                    width="stretch"
                )

                # 4. Raw CSV
                st.download_button(
                    label="Raw CSV Data (.csv)",
                    icon=":material/csv:",
                    data=sorted_domains.to_csv(index=False).encode("utf-8"),
                    file_name="filtered_domain_risk.csv",
                    mime="text/csv",
                    width="stretch"
                )

        st.dataframe(
            sorted_domains[[
                "subdomain", "org_name", "ownership", "sub_sector",
                "risk_level", "max_cvss_score", "ip_address",
                "asn_description", "open_ports", "cve_count", "cisa_kev_count", "cves"
            ]],
            width="stretch",
            hide_index=True,
            height=440,
            column_config={
                "subdomain": st.column_config.TextColumn("Domain / Subdomain", width="medium"),
                "org_name": st.column_config.TextColumn("Organization", width="medium"),
                "ownership": "Ownership",
                "sub_sector": "Sub-Sector",
                "risk_level": "Risk Level",
                "max_cvss_score": st.column_config.NumberColumn("Max CVSS", format="%.1f"),
                "ip_address": "IP Address",
                "asn_description": st.column_config.TextColumn("Hosting / ASN", width="medium"),
                "open_ports": "Open Ports",
                "cve_count": "CVEs",
                "cisa_kev_count": "KEV",
                "cves": st.column_config.TextColumn("CVE IDs", width="large"),
            }
        )

    if not sorted_domains.empty and not cve_df.empty:
        with st.container(border=True):
            st.markdown("#### Single-Domain CVE Inspector")
            selected_domain = st.selectbox(
                "Select a domain to inspect its matched vulnerability descriptions:",
                options=sorted_domains["subdomain"].unique().tolist()
            )
            domain_rows = sorted_domains[sorted_domains["subdomain"] == selected_domain]
            raw_cves = ";".join(domain_rows["cves"].tolist())
            domain_cve_list = sorted({c.strip() for c in raw_cves.split(";") if c.strip()})

            if domain_cve_list:
                matched_cves = cve_df[cve_df["cve_id"].isin(domain_cve_list)].sort_values("cvss_score", ascending=False)
                st.dataframe(matched_cves, width="stretch", hide_index=True)
            else:
                st.info("No 2024–2026 CVEs recorded for this domain.")

# ==============================================================================
# SECTION 3: NETWORK, CLOUD & ICS HYGIENE
# ==============================================================================
with tab_network:
    n1, n2 = st.columns(2, border=True)

    ports_series = (
        filtered[filtered["open_ports"] != ""]["open_ports"]
        .str.split(";")
        .explode()
    )

    with n1:
        st.markdown("#### Top 12 Exposed Network Ports")
        top_ports = ports_series.value_counts().head(12).reset_index()
        top_ports.columns = ["Port", "Mappings"]
        top_ports["Port"] = "Port " + top_ports["Port"].astype(str)
        fig_ports = px.bar(
            top_ports.sort_values("Mappings", ascending=True),
            y="Port",
            x="Mappings",
            orientation="h",
            text="Mappings",
            color="Mappings",
            color_continuous_scale=["#0EA5E9", "#2DD4BF"],
            labels={"Port": "", "Mappings": "Host Mappings"}
        )
        fig_ports.update_traces(textposition="outside", cliponaxis=False)
        fig_ports.update_layout(
            **CHART_LAYOUT_DEFAULTS,
            coloraxis_showscale=False,
            margin=dict(l=10, r=36, t=20, b=10),
            height=350,
            xaxis=dict(gridcolor="rgba(148,163,184,0.12)", zeroline=False),
            yaxis=dict(gridcolor="rgba(0,0,0,0)")
        )
        st.plotly_chart(fig_ports, width="stretch")

    with n2:
        st.markdown("#### Top Hosting Providers & ASNs")
        top_asns = (
            filtered.drop_duplicates(subset=["ip_address"])["asn_description"]
            .value_counts()
            .head(8)
            .reset_index()
        )
        top_asns.columns = ["ASN", "Unique_IPs"]
        top_asns["ASN"] = top_asns["ASN"].str.slice(0, 35)
        fig_asn = px.pie(
            top_asns,
            names="ASN",
            values="Unique_IPs",
            hole=0.52,
            color_discrete_sequence=["#38BDF8", "#0EA5E9", "#14B8A6", "#10B981", "#6366F1", "#8B5CF6", "#F59E0B", "#64748B"]
        )
        fig_asn.update_traces(textposition="inside", textinfo="percent", marker=dict(line=dict(color="#0F172A", width=2)))
        fig_asn.update_layout(
            **CHART_LAYOUT_DEFAULTS,
            margin=dict(l=10, r=10, t=20, b=10),
            height=350,
            legend=dict(font=dict(size=11))
        )
        st.plotly_chart(fig_asn, width="stretch")

    with st.container(border=True):
        st.markdown("#### ICS / SCADA & Legacy Protocol Exposure Check")
        port_counts = ports_series.value_counts().to_dict() if not ports_series.empty else {}

        watchlist = [
            ("Port 502", "Modbus (ICS)", port_counts.get("502", 0), "ICS / SCADA"),
            ("Port 20000", "DNP3 (SCADA)", port_counts.get("20000", 0), "ICS / SCADA"),
            ("Port 2404", "IEC-104 (Grid)", port_counts.get("2404", 0), "Grid Control"),
            ("Port 21", "FTP (Cleartext)", port_counts.get("21", 0), "Legacy Unencrypted"),
            ("Port 445", "SMB (File Share)", port_counts.get("445", 0), "File Sharing"),
            ("Port 3389", "RDP (Remote)", port_counts.get("3389", 0), "Remote Access"),
        ]
        for row_start in (0, 3):
            p_cols = st.columns(3, border=True)
            for col, (p_label, p_desc, count, tag) in zip(p_cols, watchlist[row_start:row_start + 3]):
                status_text = f"{tag} • Exposed" if count > 0 else f"{tag} • Clear"
                col.metric(
                    label=f"{p_label} • {p_desc}",
                    value=f"{count} hosts",
                    delta=status_text,
                    delta_color="inverse" if count > 0 else "normal"
                )

# ==============================================================================
# SECTION 4: VULNERABILITIES & CISA KEV
# ==============================================================================
with tab_vulns:
    if not cve_df.empty:
        v1, v2 = st.columns([1, 1.4], border=True)

        with v1:
            st.markdown("#### Top 10 Weakness Classes (CWE)")
            cwe_series = cve_df[cve_df["cwe"] != "NVD-CWE-noinfo"]["cwe"].str.split(";").explode()
            top_cwes = cwe_series.value_counts().head(10).reset_index()
            top_cwes.columns = ["CWE", "CVEs"]
            fig_cwe = px.bar(
                top_cwes.sort_values("CVEs", ascending=True),
                y="CWE",
                x="CVEs",
                orientation="h",
                text="CVEs",
                color="CVEs",
                color_continuous_scale=["#F59E0B", "#EF4444"],
                labels={"CWE": "", "CVEs": "Unique CVEs"}
            )
            fig_cwe.update_traces(textposition="outside", cliponaxis=False)
            fig_cwe.update_layout(
                **CHART_LAYOUT_DEFAULTS,
                coloraxis_showscale=False,
                margin=dict(l=10, r=30, t=20, b=10),
                height=350,
                xaxis=dict(gridcolor="rgba(148,163,184,0.12)", zeroline=False),
                yaxis=dict(gridcolor="rgba(0,0,0,0)")
            )
            st.plotly_chart(fig_cwe, width="stretch")

        with v2:
            st.markdown("#### CISA Known Exploited Vulnerabilities (KEV)")
            kev_df = cve_df[cve_df["cisa_kev"] == "Yes"].sort_values("cvss_score", ascending=False)
            st.dataframe(
                kev_df[["cve_id", "cvss_score", "severity", "cwe", "description"]],
                width="stretch",
                hide_index=True,
                height=350
            )

        with st.container(border=True):
            st.markdown(f"#### Filtered CVE Catalog ({len(cve_df)} unique CVEs)")
            st.dataframe(
                cve_df.sort_values("cvss_score", ascending=False),
                width="stretch",
                hide_index=True
            )
    else:
        st.info("`data/cve_details.csv` not found.")