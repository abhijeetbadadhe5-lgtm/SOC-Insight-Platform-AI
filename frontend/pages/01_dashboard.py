import sys, os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

import streamlit as st
from frontend.components.theme import configure_page, page_header, COLORS
from frontend.components.sidebar import render_sidebar
from frontend.components.metric_cards import kpi_row, metric_card_with_target
from frontend.components.charts import render_chart, severity_pie_chart, incidents_line_chart, severity_trend_chart, attack_category_bar
from frontend.components.heatmap import temporal_heatmap_chart, render_heatmap
from frontend.components.incident_table import render_incident_cards
from frontend.components.timeline import activity_feed
from frontend.pages._auth import require_auth, api_get_cached


configure_page("Dashboard")
require_auth()
render_sidebar()
page_header("Dashboard", "Security operations overview", "⬛")

user = st.session_state.get("user", {})
st.markdown(f'<div style="font-size:0.9rem;color:{COLORS["text_secondary"]};margin-bottom:1.5rem;">Welcome back, <strong style="color:{COLORS["text_primary"]};">{user.get("full_name") or user.get("username","")}</strong></div>', unsafe_allow_html=True)

period = st.selectbox("Time Period", ["last_7_days", "last_30_days", "last_90_days", "last_365_days"], index=1, format_func=lambda x: x.replace("_", " ").title(), key="dashboard_period")

summary = api_get_cached("/dashboard/summary", {"period": period}) or {}
counts = summary.get("incident_counts", {})
kpis = summary.get("kpi_metrics", {})
metrics_data = {
    "total_incidents": counts.get("total", 0),
    "critical_count": counts.get("critical", 0),
    "open_count": counts.get("open", 0),
    "false_positive_rate": kpis.get("false_positive_rate", 0),
    "avg_mttd": kpis.get("mttd_hours", 0),
    "avg_mttr": kpis.get("mttr_hours", 0),
}

kpi_row([
    {"label": "Total Incidents",    "value": metrics_data.get("total_incidents", 0),          "icon": "🚨", "color": COLORS["text_primary"]},
    {"label": "Critical",           "value": metrics_data.get("critical_count", 0),            "icon": "🔴", "color": COLORS["critical"]},
    {"label": "Open",               "value": metrics_data.get("open_count", 0),                "icon": "🔓", "color": COLORS["warning"]},
    {"label": "False Positives",    "value": f"{metrics_data.get('false_positive_rate', 0):.1f}%", "icon": "❌", "color": COLORS["purple"]},
    {"label": "Avg MTTD",           "value": f"{metrics_data.get('avg_mttd', 0):.1f}h",        "icon": "🔍"},
    {"label": "Avg MTTR",           "value": f"{metrics_data.get('avg_mttr', 0):.1f}h",        "icon": "⚡"},
])

st.markdown("<br>", unsafe_allow_html=True)

col1, col2 = st.columns([1, 2])
with col1:
    st.markdown(f'<div style="font-size:0.8rem;font-weight:600;color:{COLORS["text_secondary"]};margin-bottom:0.5rem;">SEVERITY BREAKDOWN</div>', unsafe_allow_html=True)
    pie_data = api_get_cached("/analytics/severity-distribution", {"period": period}) or {}
    if pie_data:
        render_chart(severity_pie_chart(pie_data), key="sev_pie")
    else:
        st.info("No data available.")

with col2:
    st.markdown(f'<div style="font-size:0.8rem;font-weight:600;color:{COLORS["text_secondary"]};margin-bottom:0.5rem;">INCIDENTS OVER TIME</div>', unsafe_allow_html=True)
    trend_data = api_get_cached("/analytics/incidents-over-time", {"period": period, "group_by": "month"}) or {}
    if trend_data:
        render_chart(incidents_line_chart(trend_data), key="inc_trend")
    else:
        st.info("No data available.")

st.markdown("<br>", unsafe_allow_html=True)

col3, col4 = st.columns(2)
with col3:
    st.markdown(f'<div style="font-size:0.8rem;font-weight:600;color:{COLORS["text_secondary"]};margin-bottom:0.5rem;">TOP ATTACK CATEGORIES</div>', unsafe_allow_html=True)
    cat_data = api_get_cached("/analytics/attack-categories", {"period": period}) or {}
    if cat_data:
        render_chart(attack_category_bar(cat_data, height=280), key="attack_cats")
    else:
        st.info("No data available.")

with col4:
    st.markdown(f'<div style="font-size:0.8rem;font-weight:600;color:{COLORS["text_secondary"]};margin-bottom:0.5rem;">ACTIVITY HEATMAP</div>', unsafe_allow_html=True)
    heatmap_data = api_get_cached("/analytics/temporal-heatmap", {"period": period}) or {}
    if heatmap_data:
        render_heatmap(temporal_heatmap_chart(heatmap_data, height=280), key="temp_heatmap")
    else:
        st.info("No data available.")

st.markdown("<br>", unsafe_allow_html=True)

col5, col6 = st.columns([2, 1])
with col5:
    st.markdown(f'<div style="font-size:0.8rem;font-weight:600;color:{COLORS["text_secondary"]};margin-bottom:0.5rem;">RECENT INCIDENTS</div>', unsafe_allow_html=True)
    recent = api_get_cached("/incidents/", {"limit": 8, "sort_by": "detected_at", "sort_order": "desc"}) or {}
    incidents_list = recent.get("incidents", [])
    if incidents_list:
        for inc in incidents_list[:6]:
            sev = inc.get("severity","info").upper()
            title = inc.get("title","")
            cat = inc.get("attack_category","")
            st.markdown(f"**{sev}** — {title} _{cat}_")
    else:
        st.info("No incidents.")

with col6:
    st.markdown(f'<div style="font-size:0.8rem;font-weight:600;color:{COLORS["text_secondary"]};margin-bottom:0.5rem;">RECENT ACTIVITY</div>', unsafe_allow_html=True)
    st.info("Recent activity feed is not yet available.")