
import sys, os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))
import streamlit as st
from frontend.components.theme import configure_page, page_header, COLORS
from frontend.components.sidebar import render_sidebar
from frontend.components.metric_cards import metric_card_with_target, score_card
from frontend.components.charts import render_chart, analyst_performance_bar
from frontend.pages._auth import require_auth, require_permission, api_get
from app.config import settings

configure_page("Analyst Performance", "👥")
require_auth()
require_permission("view_analytics")
render_sidebar()
page_header("Analyst Performance", "Individual and team SOC metrics", "👥")

with st.sidebar:
    period = st.selectbox("Period", ["last_30_days", "last_90_days", "last_180_days", "last_365_days"], index=1, format_func=lambda x: x.replace("_"," ").title(), key="ap_period")
    analyst_filter = st.text_input("Filter Analyst", placeholder="Name or username", key="ap_analyst")

params = {"period": period}
if analyst_filter:
    params["analyst"] = analyst_filter

team_data = api_get("/analytics/analyst-performance", params) or {}
analysts = team_data.get("analysts", [])

team_metrics = team_data.get("team_metrics", {})
c1, c2, c3, c4 = st.columns(4)
for col, (label, val, target, unit, lower) in zip(
    [c1, c2, c3, c4],
    [
        ("Team Avg MTTD",    team_metrics.get("avg_mttd", 0) or 0,  settings.MTTD_TARGET_HOURS,         "h",  True),
        ("Team Avg MTTR",    team_metrics.get("avg_mttr", 0) or 0,  settings.MTTR_TARGET_HOURS,         "h",  True),
        ("FP Rate",          team_metrics.get("fp_rate", 0) or 0,   settings.FALSE_POSITIVE_TARGET_PCT, "%",  True),
        ("Closure Rate",     team_metrics.get("closure_rate", 0) or 0, settings.CLOSURE_RATE_TARGET_PCT, "%", False),
    ]
):
    with col:
        metric_card_with_target(label, float(val), target, unit, lower_is_better=lower)

st.markdown("<br>", unsafe_allow_html=True)

render_chart(analyst_performance_bar(team_data), key="analyst_bar")

st.markdown("<br>", unsafe_allow_html=True)
st.markdown(f'<div style="font-size:0.8rem;font-weight:600;color:{COLORS["text_secondary"]};margin-bottom:0.75rem;">ANALYST DETAILS</div>', unsafe_allow_html=True)

if not analysts:
    st.info("No analyst data available for this period.")
else:
    for analyst in analysts:
        name = analyst.get("name", "Unknown")
        total = analyst.get("total_assigned", 0)
        resolved = analyst.get("resolved", 0)
        avg_mttd = analyst.get("avg_mttd_hours")
        avg_mttr = analyst.get("avg_mttr_hours")
        fp_rate = analyst.get("fp_rate", 0)
        resolution_rate = (resolved / total * 100) if total else 0

        mttd_color = COLORS["success"] if (avg_mttd and avg_mttd <= settings.MTTD_TARGET_HOURS) else COLORS["danger"]
        mttr_color = COLORS["success"] if (avg_mttr and avg_mttr <= settings.MTTR_TARGET_HOURS) else COLORS["danger"]
        fp_color = COLORS["success"] if fp_rate <= settings.FALSE_POSITIVE_TARGET_PCT else COLORS["danger"]

        with st.expander(f"👤 {name} — {total} incidents assigned"):
            c1, c2, c3, c4, c5 = st.columns(5)
            with c1:
                st.markdown(f'<div style="font-size:0.7rem;color:{COLORS["text_muted"]};">ASSIGNED</div><div style="font-size:1.3rem;font-weight:700;color:{COLORS["text_primary"]};">{total}</div>', unsafe_allow_html=True)
            with c2:
                st.markdown(f'<div style="font-size:0.7rem;color:{COLORS["text_muted"]};">RESOLVED</div><div style="font-size:1.3rem;font-weight:700;color:{COLORS["success"]};">{resolved}</div>', unsafe_allow_html=True)
            with c3:
                st.markdown(f'<div style="font-size:0.7rem;color:{COLORS["text_muted"]};">RESOLUTION</div><div style="font-size:1.3rem;font-weight:700;color:{COLORS["accent_blue"]};">{resolution_rate:.0f}%</div>', unsafe_allow_html=True)
            with c4:
                val_str = f"{avg_mttd:.1f}h" if avg_mttd else "N/A"
                st.markdown(f'<div style="font-size:0.7rem;color:{COLORS["text_muted"]};">AVG MTTD</div><div style="font-size:1.3rem;font-weight:700;color:{mttd_color};">{val_str}</div>', unsafe_allow_html=True)
            with c5:
                val_str = f"{avg_mttr:.1f}h" if avg_mttr else "N/A"
                st.markdown(f'<div style="font-size:0.7rem;color:{COLORS["text_muted"]};">AVG MTTR</div><div style="font-size:1.3rem;font-weight:700;color:{mttr_color};">{val_str}</div>', unsafe_allow_html=True)

            res_pct = min(resolution_rate, 100)
            st.markdown(f"""
            <div style="margin-top:0.75rem;">
                <div style="font-size:0.7rem;color:{COLORS['text_muted']};margin-bottom:0.25rem;">Resolution rate vs target ({settings.CLOSURE_RATE_TARGET_PCT:.0f}%)</div>
                <div style="background:{COLORS['border']};border-radius:999px;height:6px;">
                    <div style="background:{'#10B981' if resolution_rate >= settings.CLOSURE_RATE_TARGET_PCT else '#F59E0B'};width:{res_pct:.1f}%;height:6px;border-radius:999px;"></div>
                </div>
            </div>
            """, unsafe_allow_html=True)