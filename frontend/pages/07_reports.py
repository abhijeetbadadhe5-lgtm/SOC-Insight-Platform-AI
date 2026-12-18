
import sys, os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))
import streamlit as st
from frontend.components.theme import configure_page, page_header, COLORS
from frontend.components.sidebar import render_sidebar
from frontend.pages._auth import require_auth, require_permission, api_get, api_post
from app.config import settings
from datetime import datetime

configure_page("Reports", "📄")
require_auth()
require_permission("view_reports")
render_sidebar()
page_header("Reports", "Generate and download SOC reports", "📄")

can_generate = "generate_reports" in st.session_state.get("permissions", [])

REPORT_META = {
    "quarterly_ir":       {"label": "Quarterly Incident Response",  "icon": "📊", "desc": "Full Q-over-Q incident breakdown with trends, top threats, and analyst performance."},
    "halfyearly_soc":     {"label": "Half-Yearly SOC Report",        "icon": "📈", "desc": "6-month SOC operations summary with maturity assessment and KPI benchmarks."},
    "executive_security": {"label": "Executive Security Briefing",   "icon": "🎯", "desc": "C-suite ready summary of security posture, risk exposure, and strategic recommendations."},
    "risk_assessment":    {"label": "Risk Assessment Report",        "icon": "⚠️",  "desc": "Comprehensive risk scoring, vulnerability mapping, and remediation priorities."},
    "management_dashboard":{"label": "Management Dashboard",         "icon": "🖥️", "desc": "Visual KPI dashboard export with charts, heatmaps, and metric summaries."},
}

tab1, tab2 = st.tabs(["Generate Report", "Report History"])

with tab1:
    col1, col2 = st.columns(2)
    with col1:
        report_type = st.selectbox(
            "Report Type",
            list(REPORT_META.keys()),
            format_func=lambda x: f"{REPORT_META[x]['icon']} {REPORT_META[x]['label']}",
            key="report_type",
        )
    with col2:
        report_format = st.selectbox("Format", ["PDF", "DOCX", "Excel"], key="report_format")

    selected_meta = REPORT_META[report_type]
    st.markdown(f'<div style="background:{COLORS["bg_card"]};border:1px solid {COLORS["border"]};border-radius:8px;padding:1rem 1.25rem;margin:0.75rem 0;font-size:0.875rem;color:{COLORS["text_secondary"]};">{selected_meta["desc"]}</div>', unsafe_allow_html=True)

    col3, col4 = st.columns(2)
    with col3:
        current_year = datetime.now().year
        year = st.selectbox("Year", list(range(current_year, current_year - 5, -1)), key="report_year")
    with col4:
        if "quarterly" in report_type:
            quarter = st.selectbox("Quarter", [1, 2, 3, 4], format_func=lambda x: f"Q{x}", key="report_quarter")
            period_params = {"year": year, "quarter": quarter}
        elif "halfyearly" in report_type:
            half = st.selectbox("Half", [1, 2], format_func=lambda x: f"H{x}", key="report_half")
            period_params = {"year": year, "half": half}
        else:
            period = st.selectbox("Period", ["last_30_days", "last_90_days", "last_180_days", "last_365_days"], format_func=lambda x: x.replace("_"," ").title(), key="report_period")
            period_params = {"period": period}

    include_ai = st.checkbox("Include AI-generated narrative and recommendations", value=True, key="report_ai")
    custom_title = st.text_input("Custom report title (optional)", placeholder=f"{selected_meta['label']}", key="report_title")

    if can_generate:
        if st.button("Generate Report", type="primary", key="btn_generate_report"):
            with st.spinner(f"Generating {selected_meta['label']}…"):
                payload = {
                    "report_type": report_type,
                    "format": report_format.lower(),
                    "include_ai": include_ai,
                    **period_params,
                }
                if custom_title:
                    payload["title"] = custom_title
                result, error = api_post("/reports/generate", payload)

            if error:
                st.error(f"Report generation failed: {error}")
            elif result:
                report_id = result.get("report_id")
                st.success(f"Report generated! ID: `{report_id}`")
                st.session_state["generated_report_id"] = report_id
                st.rerun()
    else:
        st.info("You need the `generate_reports` permission to create reports.")

    if st.session_state.get("generated_report_id"):
        report_id = st.session_state["generated_report_id"]
        report_info = api_get(f"/reports/{report_id}")
        if report_info and report_info.get("download_url"):
            st.markdown(f"""
            <div style="background:{COLORS['bg_card']};border:1px solid {COLORS['success']}44;border-radius:8px;padding:1rem 1.25rem;margin-top:1rem;">
                <div style="font-size:0.875rem;font-weight:600;color:{COLORS['success']};margin-bottom:0.5rem;">✅ Report Ready</div>
                <div style="font-size:0.8rem;color:{COLORS['text_secondary']};">Filename: {report_info.get('filename','')}</div>
                <div style="font-size:0.8rem;color:{COLORS['text_secondary']};">Size: {report_info.get('file_size_mb', 0):.2f} MB</div>
            </div>
            """, unsafe_allow_html=True)
            st.link_button("Download Report", report_info["download_url"])

with tab2:
    reports = api_get("/reports/history", {"limit": 20}) or {}
    report_list = reports.get("reports", [])

    if not report_list:
        st.info("No reports generated yet.")
    else:
        for rpt in report_list:
            meta = REPORT_META.get(rpt.get("report_type", ""), {"icon": "📄", "label": rpt.get("report_type", "")})
            col1, col2, col3, col4 = st.columns([3, 1, 1, 1])
            with col1:
                st.markdown(f'<div style="font-size:0.85rem;font-weight:500;color:{COLORS["text_primary"]};">{meta["icon"]} {rpt.get("title", meta["label"])}</div><div style="font-size:0.72rem;color:{COLORS["text_muted"]};font-family:monospace;">{rpt.get("report_id","")}</div>', unsafe_allow_html=True)
            with col2:
                st.markdown(f'<div style="font-size:0.78rem;color:{COLORS["text_secondary"]};">{rpt.get("format","").upper()}</div>', unsafe_allow_html=True)
            with col3:
                st.markdown(f'<div style="font-size:0.78rem;color:{COLORS["text_secondary"]};">{rpt.get("file_size_mb",0):.2f} MB</div>', unsafe_allow_html=True)
            with col4:
                st.markdown(f'<div style="font-size:0.72rem;color:{COLORS["text_muted"]};">{rpt.get("created_at","")}</div>', unsafe_allow_html=True)
            st.markdown(f'<div style="border-bottom:1px solid {COLORS["border"]};margin:0.35rem 0;"></div>', unsafe_allow_html=True)