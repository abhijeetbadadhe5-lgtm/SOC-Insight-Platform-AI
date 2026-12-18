
import sys, os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))
import streamlit as st
from frontend.components.theme import configure_page, page_header, COLORS
from frontend.components.sidebar import render_sidebar
from frontend.components.severity_badge import severity_select, status_select
from frontend.components.incident_table import render_incident_table, incident_detail_panel
from frontend.components.timeline import incident_timeline
from frontend.pages._auth import require_auth, require_permission, api_get

configure_page("Incidents", "🚨")
require_auth()
require_permission("view_incidents")
render_sidebar()
page_header("Incidents", "Browse and investigate security incidents", "🚨")

with st.sidebar:
    st.markdown(f'<div style="font-size:0.72rem;font-weight:600;letter-spacing:0.06em;text-transform:uppercase;color:{COLORS["text_muted"]};padding:0.5rem 0 0.25rem;">Filters</div>', unsafe_allow_html=True)
    severity_filter = severity_select("sev_filter", "Severity")
    status_filter = status_select("stat_filter", "Status")
    period_filter = st.selectbox("Period", ["last_7_days", "last_30_days", "last_90_days", "all"], key="inc_period", format_func=lambda x: x.replace("_", " ").title())
    analyst_filter = st.text_input("Analyst", placeholder="Filter by analyst", key="inc_analyst")
    fp_filter = st.checkbox("Hide false positives", value=True, key="inc_hide_fp")
    st.markdown("---")
    view_mode = st.radio("View Mode", ["Table", "Cards"], key="inc_view_mode", horizontal=True)

params = {"limit": 100, "period": period_filter}
if severity_filter != "All":
    params["severity"] = severity_filter
if status_filter != "All":
    params["status"] = status_filter
if analyst_filter:
    params["analyst"] = analyst_filter
if fp_filter:
    params["false_positive"] = "false"

data = api_get("/incidents/", params) or {}
incidents = data.get("incidents", [])
total = data.get("total", 0)

col1, col2, col3, col4 = st.columns(4)
counts = data.get("counts", {})
for col, (label, val, color) in zip(
    [col1, col2, col3, col4],
    [("Total", total, COLORS["text_primary"]), ("Critical", counts.get("critical", 0), COLORS["critical"]), ("Open", counts.get("open", 0), COLORS["warning"]), ("Resolved", counts.get("resolved", 0), COLORS["success"])]
):
    with col:
        st.markdown(f'<div style="background:{COLORS["bg_card"]};border:1px solid {COLORS["border"]};border-radius:8px;padding:0.875rem 1rem;"><div style="font-size:0.68rem;font-weight:600;text-transform:uppercase;letter-spacing:0.06em;color:{COLORS["text_muted"]};">{label}</div><div style="font-size:1.5rem;font-weight:700;color:{color};">{val}</div></div>', unsafe_allow_html=True)

st.markdown("<br>", unsafe_allow_html=True)

if "selected_incident_id" not in st.session_state:
    st.session_state["selected_incident_id"] = None

if view_mode == "Table":
    df = render_incident_table(incidents, key="main_table")
    if df is not None and not df.empty:
        selected = st.selectbox("Select incident to inspect", ["—"] + list(df["ID"].values), key="inc_select")
        if selected and selected != "—":
            st.session_state["selected_incident_id"] = selected
else:
    from frontend.components.incident_table import render_incident_cards
    render_incident_cards(incidents)

if st.session_state.get("selected_incident_id"):
    inc_id = st.session_state["selected_incident_id"]
    inc_detail = api_get(f"/incidents/{inc_id}")
    if inc_detail:
        st.markdown("<br>", unsafe_allow_html=True)
        st.markdown(f'<div style="font-size:0.8rem;font-weight:600;color:{COLORS["text_secondary"]};margin-bottom:0.75rem;">INCIDENT DETAIL — {inc_id}</div>', unsafe_allow_html=True)

        detail_tab1, detail_tab2, detail_tab3 = st.tabs(["Overview", "Timeline", "Raw Data"])
        with detail_tab1:
            incident_detail_panel(inc_detail)
        with detail_tab2:
            incident_timeline(inc_detail)
        with detail_tab3:
            st.code(inc_detail.get("raw_data", "No raw data available."), language="json")