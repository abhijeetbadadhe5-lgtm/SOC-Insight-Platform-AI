import streamlit as st
from frontend.components.theme import COLORS

MITRE_TACTICS = [
    "Reconnaissance", "Resource Development", "Initial Access", "Execution",
    "Persistence", "Privilege Escalation", "Defense Evasion", "Credential Access",
    "Discovery", "Lateral Movement", "Collection", "Command and Control",
    "Exfiltration", "Impact",
]


def mitre_mini_matrix(data: dict):
    tactics_data = {t["tactic"]: t for t in data.get("tactics", [])}
    cols = st.columns(7)

    for i, tactic in enumerate(MITRE_TACTICS[:14]):
        col = cols[i % 7]
        tactic_info = tactics_data.get(tactic, {"total": 0, "color": COLORS["bg_card"], "techniques": []})
        count = tactic_info["total"]
        cell_bg = tactic_info["color"]
        text_color = COLORS["text_primary"] if count > 0 else COLORS["text_muted"]
        short = tactic[:12] + "…" if len(tactic) > 12 else tactic

        with col:
            st.markdown(f"""
            <div style="
                background-color:{cell_bg};
                border:1px solid {COLORS['border']};
                border-radius:5px;
                padding:0.5rem 0.4rem;
                text-align:center;
                margin-bottom:0.35rem;
                min-height:60px;
                display:flex;
                flex-direction:column;
                justify-content:center;
            ">
                <div style="font-size:1rem;font-weight:700;color:{text_color};">{count}</div>
                <div style="font-size:0.6rem;color:{COLORS['text_muted']};margin-top:0.15rem;line-height:1.3;word-break:break-word;">{short}</div>
            </div>
            """, unsafe_allow_html=True)


def mitre_technique_table(data: dict, tactic_filter: str = None):
    all_techniques = []
    for tactic_data in data.get("tactics", []):
        if tactic_filter and tactic_data["tactic"] != tactic_filter:
            continue
        for tech in tactic_data.get("techniques", []):
            all_techniques.append({
                "tactic": tactic_data["tactic"],
                "technique": tech["name"],
                "count": tech["count"],
            })

    all_techniques.sort(key=lambda x: -x["count"])

    if not all_techniques:
        st.info("No technique data available.")
        return

    header_cols = st.columns([3, 2, 1])
    with header_cols[0]:
        st.markdown(f'<div style="font-size:0.7rem;font-weight:600;letter-spacing:0.06em;text-transform:uppercase;color:{COLORS["text_muted"]};">Technique</div>', unsafe_allow_html=True)
    with header_cols[1]:
        st.markdown(f'<div style="font-size:0.7rem;font-weight:600;letter-spacing:0.06em;text-transform:uppercase;color:{COLORS["text_muted"]};">Tactic</div>', unsafe_allow_html=True)
    with header_cols[2]:
        st.markdown(f'<div style="font-size:0.7rem;font-weight:600;letter-spacing:0.06em;text-transform:uppercase;color:{COLORS["text_muted"]};">Count</div>', unsafe_allow_html=True)

    st.markdown(f'<div style="border-bottom:1px solid {COLORS["border"]};margin-bottom:0.4rem;"></div>', unsafe_allow_html=True)

    for tech in all_techniques[:30]:
        row_cols = st.columns([3, 2, 1])
        with row_cols[0]:
            st.markdown(f'<div style="font-size:0.82rem;color:{COLORS["text_primary"]};padding:0.3rem 0;">{tech["technique"]}</div>', unsafe_allow_html=True)
        with row_cols[1]:
            st.markdown(f'<div style="font-size:0.78rem;color:{COLORS["text_muted"]};padding:0.3rem 0;">{tech["tactic"]}</div>', unsafe_allow_html=True)
        with row_cols[2]:
            bar_pct = min((tech["count"] / all_techniques[0]["count"]) * 100, 100) if all_techniques else 0
            st.markdown(f"""
            <div style="display:flex;align-items:center;gap:0.4rem;padding:0.3rem 0;">
                <div style="background:{COLORS['border']};border-radius:2px;height:4px;width:40px;flex-shrink:0;">
                    <div style="background:{COLORS['accent_blue']};height:4px;width:{bar_pct:.0f}%;border-radius:2px;"></div>
                </div>
                <span style="font-size:0.8rem;font-weight:600;color:{COLORS['text_primary']};">{tech['count']}</span>
            </div>
            """, unsafe_allow_html=True)


def tactic_coverage_bar(data: dict):
    covered = set(t["tactic"] for t in data.get("tactics", []) if t["total"] > 0)
    total_tactics = len(MITRE_TACTICS)
    covered_count = len([t for t in MITRE_TACTICS if t in covered])
    pct = (covered_count / total_tactics * 100) if total_tactics else 0

    st.markdown(f"""
    <div style="background-color:{COLORS['bg_card']};border:1px solid {COLORS['border']};border-radius:8px;padding:1rem 1.25rem;margin-bottom:1rem;">
        <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:0.5rem;">
            <span style="font-size:0.75rem;font-weight:600;letter-spacing:0.05em;text-transform:uppercase;color:{COLORS['text_muted']};">MITRE ATT&CK Coverage</span>
            <span style="font-size:0.875rem;font-weight:700;color:{COLORS['accent_blue']};">{covered_count}/{total_tactics} tactics</span>
        </div>
        <div style="background-color:{COLORS['border']};border-radius:999px;height:8px;">
            <div style="background:linear-gradient(90deg,{COLORS['accent_blue']},{COLORS['cyan']});width:{pct:.1f}%;height:8px;border-radius:999px;"></div>
        </div>
        <div style="font-size:0.72rem;color:{COLORS['text_muted']};margin-top:0.35rem;">{pct:.1f}% of ATT&CK tactics observed in this dataset</div>
    </div>
    """, unsafe_allow_html=True)