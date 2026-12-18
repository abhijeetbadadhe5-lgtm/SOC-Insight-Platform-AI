import sys, os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))
import streamlit as st
from frontend.components.theme import configure_page, page_header, COLORS
from frontend.components.sidebar import render_sidebar
from frontend.components.metric_cards import kpi_row, metric_card_with_target
from frontend.components.charts import render_chart, severity_pie_chart, severity_trend_chart, attack_category_bar, source_tool_bar, false_positive_trend, mttd_mttr_gauge, risk_score_histogram, geo_bar_chart
from frontend.components.heatmap import temporal_heatmap_chart, severity_source_heatmap, monthly_severity_heatmap_chart, render_heatmap
from frontend.pages._auth import require_auth, require_permission, api_get_cached
from app.config import settings

configure_page("Analytics", "📊")
require_auth()
require_permission("view_analytics")
render_sidebar()
page_header("Analytics", "Deep-dive into SOC metrics and trends", "📊")

with st.sidebar:
    st.markdown(f'<div style="font-size:0.72rem;font-weight:600;letter-spacing:0.06em;text-transform:uppercase;color:{COLORS["text_muted"]};padding:0.5rem 0 0.25rem;">Time Period</div>', unsafe_allow_html=True)
    period = st.selectbox("Period", ["last_7_days", "last_30_days", "last_90_days", "last_180_days", "last_365_days"], index=2, format_func=lambda x: x.replace("_", " ").title(), key="analytics_period", label_visibility="collapsed")
    group_by = st.selectbox("Group By", ["day", "week", "month"], index=2, key="analytics_groupby")

params = {"period": period, "group_by": group_by}
metrics = api_get_cached("/analytics/summary", params) or {}
m = metrics.get("metrics", {})

kpi_row([
    {"label": "Total Incidents",    "value": m.get("total", 0),                                "icon": "🚨"},
    {"label": "True Positive Rate", "value": f"{m.get('tp_rate', 0):.1f}%",                    "icon": "✅", "color": COLORS["success"]},
    {"label": "False Positive Rate","value": f"{m.get('fp_rate', 0):.1f}%",                    "icon": "❌", "color": COLORS["purple"]},
    {"label": "Closure Rate",       "value": f"{m.get('closure_rate', 0):.1f}%",               "icon": "🔒"},
    {"label": "Escalation Rate",    "value": f"{m.get('escalation_rate', 0):.1f}%",            "icon": "⬆️"},
    {"label": "Data Breaches",      "value": m.get("data_breaches", 0),                        "icon": "💾", "color": COLORS["critical"]},
])

st.markdown("<br>", unsafe_allow_html=True)

tab1, tab2, tab3, tab4 = st.tabs(["Trends", "Response Times", "Attack Analysis", "Heatmaps"])

with tab1:
    col1, col2 = st.columns(2)
    with col1:
        trend_data = api_get_cached("/analytics/severity-trend", params) or {}
        render_chart(severity_trend_chart(trend_data), key="sev_trend")
    with col2:
        fp_data = api_get_cached("/analytics/false-positive-trend", params) or {}
        render_chart(false_positive_trend(fp_data), key="fp_trend")

    risk_data = api_get_cached("/analytics/risk-distribution", params) or {}
    col3, col4 = st.columns(2)
    with col3:
        render_chart(risk_score_histogram(risk_data), key="risk_hist")
    with col4:
        geo_data = api_get_cached("/analytics/geo-distribution", params) or {}
        render_chart(geo_bar_chart(geo_data.get("data", []), height=280), key="geo_bar")

with tab2:
    mttd_data = api_get_cached("/analytics/response-times", params) or {}
    mttd = mttd_data.get("mttd", {})
    mttr = mttd_data.get("mttr", {})

    col1, col2 = st.columns(2)
    with col1:
        avg_mttd = mttd.get("avg") or 0
        render_chart(mttd_mttr_gauge(avg_mttd, settings.MTTD_TARGET_HOURS, "Mean Time to Detect (MTTD)"), key="mttd_gauge")
    with col2:
        avg_mttr = mttr.get("avg") or 0
        render_chart(mttd_mttr_gauge(avg_mttr, settings.MTTR_TARGET_HOURS, "Mean Time to Respond (MTTR)"), key="mttr_gauge")

    st.markdown("<br>", unsafe_allow_html=True)
    c1, c2, c3, c4 = st.columns(4)
    for col, (label, val, target, lower) in zip(
        [c1, c2, c3, c4],
        [
            ("Avg MTTD", mttd.get("avg", 0) or 0, settings.MTTD_TARGET_HOURS, True),
            ("Median MTTD", mttd.get("median", 0) or 0, settings.MTTD_TARGET_HOURS, True),
            ("Avg MTTR", mttr.get("avg", 0) or 0, settings.MTTR_TARGET_HOURS, True),
            ("Median MTTR", mttr.get("median", 0) or 0, settings.MTTR_TARGET_HOURS, True),
        ]
    ):
        with col:
            metric_card_with_target(label, float(val), target, "h", lower_is_better=lower)

with tab3:
    col1, col2 = st.columns(2)
    with col1:
        cat_data = api_get_cached("/analytics/attack-categories", params) or {}
        render_chart(attack_category_bar(cat_data), key="attack_cat")
    with col2:
        tool_data = api_get_cached("/analytics/source-tools", params) or {}
        render_chart(source_tool_bar(tool_data), key="source_tool")

    sev_data = api_get_cached("/analytics/severity-distribution", params) or {}
    render_chart(severity_pie_chart(sev_data, height=280), key="sev_pie_analytics")

with tab4:
    heatmap_data = api_get_cached("/analytics/temporal-heatmap", params) or {}
    render_heatmap(temporal_heatmap_chart(heatmap_data), key="temporal_hm")

    st.markdown("<br>", unsafe_allow_html=True)
    sev_src_data = api_get_cached("/analytics/severity-source-heatmap", params) or {}
    render_heatmap(severity_source_heatmap(sev_src_data), key="sev_src_hm")