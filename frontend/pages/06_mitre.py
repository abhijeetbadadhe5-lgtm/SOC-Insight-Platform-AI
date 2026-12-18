
import sys, os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))
import streamlit as st
from frontend.components.theme import configure_page, page_header, COLORS
from frontend.components.sidebar import render_sidebar
from frontend.components.mitre_matrix import mitre_mini_matrix, mitre_technique_table, tactic_coverage_bar
from frontend.components.heatmap import mitre_heatmap_table
from frontend.pages._auth import require_auth, require_permission, api_get
from app.config import MITRE_TACTICS

configure_page("MITRE ATT&CK", "🗺️")
require_auth()
require_permission("view_mitre")
render_sidebar()
page_header("MITRE ATT&CK", "Tactic and technique coverage across your incidents", "🗺️")

with st.sidebar:
    st.markdown(f'<div style="font-size:0.72rem;font-weight:600;letter-spacing:0.06em;text-transform:uppercase;color:{COLORS["text_muted"]};padding:0.5rem 0 0.25rem;">Filters</div>', unsafe_allow_html=True)
    period = st.selectbox("Period", ["last_30_days", "last_90_days", "last_180_days", "last_365_days", "all"], index=1, format_func=lambda x: x.replace("_"," ").title(), key="mitre_period")
    tactic_filter = st.selectbox("Tactic", ["All"] + MITRE_TACTICS, key="mitre_tactic_filter")

params = {"period": period}
mitre_data = api_get("/analytics/mitre-heatmap", params) or {"tactics": [], "total_incidents": 0, "covered_tactics": []}

tab1, tab2, tab3 = st.tabs(["Matrix Overview", "Technique Breakdown", "Detailed Heatmap"])

with tab1:
    tactic_coverage_bar(mitre_data)
    st.markdown(f'<div style="font-size:0.8rem;font-weight:600;color:{COLORS["text_secondary"]};margin-bottom:0.75rem;">TACTIC COVERAGE MATRIX</div>', unsafe_allow_html=True)
    mitre_mini_matrix(mitre_data)

    st.markdown("<br>", unsafe_allow_html=True)
    st.markdown(f"""
    <div style="background:{COLORS['bg_card']};border:1px solid {COLORS['border']};border-radius:8px;padding:1rem 1.25rem;">
        <div style="font-size:0.75rem;font-weight:600;letter-spacing:0.05em;text-transform:uppercase;color:{COLORS['text_muted']};margin-bottom:0.75rem;">Color Legend</div>
        <div style="display:flex;gap:0.75rem;flex-wrap:wrap;align-items:center;">
            <span style="font-size:0.75rem;color:{COLORS['text_secondary']};">No incidents</span>
            {''.join(f'<div style="width:20px;height:20px;border-radius:3px;background:{c};border:1px solid {COLORS["border"]};"></div>' for c in ["#0F1E3D","#1D4ED8","#2563EB","#60A5FA","#BFDBFE"])}
            <span style="font-size:0.75rem;color:{COLORS['text_secondary']};">High volume</span>
        </div>
    </div>
    """, unsafe_allow_html=True)

with tab2:
    tactic_sel = tactic_filter if tactic_filter != "All" else None
    mitre_technique_table(mitre_data, tactic_filter=tactic_sel)

with tab3:
    mitre_heatmap_table(mitre_data)