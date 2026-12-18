import streamlit as st
import pandas as pd
from frontend.components.theme import COLORS
from frontend.components.severity_badge import severity_badge, status_badge, priority_indicator


def incidents_dataframe(incidents: list) -> pd.DataFrame:
    rows = []
    for inc in incidents:
        rows.append({
            "ID": inc.get("incident_id", ""),
            "Title": inc.get("title", ""),
            "Severity": inc.get("severity", ""),
            "Status": inc.get("status", ""),
            "Category": inc.get("attack_category", ""),
            "Source": inc.get("source_tool", ""),
            "Analyst": inc.get("assigned_analyst", "Unassigned"),
            "MTTD (h)": inc.get("mttd_hours"),
            "MTTR (h)": inc.get("mttr_hours"),
            "Detected": inc.get("detected_at", ""),
        })
    return pd.DataFrame(rows)


def render_incident_table(incidents: list, key: str = "incident_table"):
    if not incidents:
        st.markdown(f"""
        <div style="
            background-color:{COLORS['bg_card']};
            border:1px solid {COLORS['border']};
            border-radius:8px;
            padding:2.5rem;
            text-align:center;
        ">
            <div style="font-size:2rem;margin-bottom:0.5rem;">🔍</div>
            <div style="color:{COLORS['text_secondary']};font-size:0.9rem;">No incidents found matching your filters.</div>
        </div>
        """, unsafe_allow_html=True)
        return None

    df = incidents_dataframe(incidents)
    st.dataframe(
        df,
        use_container_width=True,
        hide_index=True,
        key=key,
        column_config={
            "ID": st.column_config.TextColumn("Incident ID", width="medium"),
            "Title": st.column_config.TextColumn("Title", width="large"),
            "Severity": st.column_config.TextColumn("Severity", width="small"),
            "Status": st.column_config.TextColumn("Status", width="small"),
            "Category": st.column_config.TextColumn("Category", width="medium"),
            "Source": st.column_config.TextColumn("Source Tool", width="small"),
            "Analyst": st.column_config.TextColumn("Analyst", width="medium"),
            "MTTD (h)": st.column_config.NumberColumn("MTTD (h)", format="%.1f", width="small"),
            "MTTR (h)": st.column_config.NumberColumn("MTTR (h)", format="%.1f", width="small"),
            "Detected": st.column_config.TextColumn("Detected At", width="medium"),
        },
    )
    return df


def render_incident_cards(incidents: list, max_display: int = 10):
    if not incidents:
        st.info("No incidents to display.")
        return

    for inc in incidents[:max_display]:
        sev = inc.get("severity", "info")
        stat = inc.get("status", "open")
        title = inc.get("title", "Untitled")
        inc_id = inc.get("incident_id", "")
        category = inc.get("attack_category", "Unknown")
        analyst = inc.get("assigned_analyst", "Unassigned")
        source = inc.get("source_tool", "")
        detected = inc.get("detected_at", "")
        mttr = inc.get("mttr_hours")
        mitre = inc.get("mitre_tactic", "")

        mttr_html = f'<span style="color:{COLORS["text_muted"]};font-size:0.75rem;">MTTR: <b style="color:{COLORS["text_primary"]};">{mttr:.1f}h</b></span>' if mttr else ""
        mitre_html = f'<span style="background:{COLORS["bg_secondary"]};border:1px solid {COLORS["border"]};border-radius:4px;padding:0.1rem 0.4rem;font-size:0.68rem;color:{COLORS["cyan"]};">{mitre}</span>' if mitre else ""
        source_html = f'<span style="font-size:0.72rem;color:{COLORS["text_muted"]};">{source}</span>' if source else ""

        st.markdown(f"""
        <div style="
            background-color:{COLORS['bg_card']};
            border:1px solid {COLORS['border']};
            border-left:3px solid {COLORS.get(sev, COLORS['accent_blue'])};
            border-radius:8px;
            padding:1rem 1.25rem;
            margin-bottom:0.5rem;
        ">
            <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:1rem;">
                <div style="flex:1;min-width:0;">
                    <div style="display:flex;align-items:center;gap:0.5rem;margin-bottom:0.35rem;flex-wrap:wrap;">
                        {severity_badge(sev)}
                        {status_badge(stat)}
                        {mitre_html}
                    </div>
                    <div style="font-size:0.9rem;font-weight:600;color:{COLORS['text_primary']};margin-bottom:0.2rem;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">{title}</div>
                    <div style="font-size:0.75rem;color:{COLORS['text_muted']};">
                        <span style="font-family:monospace;color:{COLORS['cyan']};">{inc_id}</span>
                        &nbsp;·&nbsp;{category}
                        {f"&nbsp;·&nbsp;{source_html}" if source else ""}
                    </div>
                </div>
                <div style="text-align:right;flex-shrink:0;">
                    <div style="font-size:0.75rem;color:{COLORS['text_muted']};">👤 {analyst}</div>
                    <div style="font-size:0.7rem;color:{COLORS['text_muted']};margin-top:0.15rem;">{detected}</div>
                    {mttr_html}
                </div>
            </div>
        </div>
        """, unsafe_allow_html=True)


def incident_detail_panel(inc: dict):
    if not inc:
        return

    sev = inc.get("severity", "info")
    st.markdown(f"""
    <div style="background-color:{COLORS['bg_card']};border:1px solid {COLORS['border']};border-radius:8px;padding:1.5rem;">
        <div style="display:flex;justify-content:space-between;align-items:flex-start;margin-bottom:1rem;">
            <div>
                <div style="font-size:1rem;font-weight:700;color:{COLORS['text_primary']};margin-bottom:0.4rem;">{inc.get('title','')}</div>
                <div style="font-family:monospace;font-size:0.78rem;color:{COLORS['cyan']};">{inc.get('incident_id','')}</div>
            </div>
        </div>
    </div>
    """, unsafe_allow_html=True)

    col1, col2, col3 = st.columns(3)
    fields_left = [("Severity", inc.get("severity", "")), ("Status", inc.get("status", "")), ("Priority", inc.get("priority", ""))]
    fields_mid = [("Attack Category", inc.get("attack_category", "")), ("Source Tool", inc.get("source_tool", "")), ("Assigned Analyst", inc.get("assigned_analyst", ""))]
    fields_right = [("MTTD", f"{inc.get('mttd_hours', 0):.1f}h" if inc.get("mttd_hours") else "N/A"), ("MTTR", f"{inc.get('mttr_hours', 0):.1f}h" if inc.get("mttr_hours") else "N/A"), ("Risk Score", inc.get("risk_score", "N/A"))]

    for col, fields in zip([col1, col2, col3], [fields_left, fields_mid, fields_right]):
        with col:
            for label, val in fields:
                st.markdown(f"""
                <div style="margin-bottom:0.6rem;">
                    <div style="font-size:0.68rem;font-weight:600;letter-spacing:0.06em;text-transform:uppercase;color:{COLORS['text_muted']};">{label}</div>
                    <div style="font-size:0.875rem;color:{COLORS['text_primary']};font-weight:500;">{val or "—"}</div>
                </div>
                """, unsafe_allow_html=True)

    if inc.get("description"):
        st.markdown(f'<div style="font-size:0.75rem;font-weight:600;letter-spacing:0.06em;text-transform:uppercase;color:{COLORS["text_muted"]};margin-top:0.75rem;margin-bottom:0.35rem;">Description</div>', unsafe_allow_html=True)
        st.markdown(f'<div style="font-size:0.875rem;color:{COLORS["text_secondary"]};line-height:1.6;">{inc["description"]}</div>', unsafe_allow_html=True)

    if inc.get("remediation_steps"):
        st.markdown(f'<div style="font-size:0.75rem;font-weight:600;letter-spacing:0.06em;text-transform:uppercase;color:{COLORS["text_muted"]};margin-top:0.75rem;margin-bottom:0.35rem;">Remediation Steps</div>', unsafe_allow_html=True)
        st.markdown(f'<div style="font-size:0.875rem;color:{COLORS["text_secondary"]};line-height:1.6;">{inc["remediation_steps"]}</div>', unsafe_allow_html=True)