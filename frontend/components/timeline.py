import streamlit as st
from frontend.components.theme import COLORS
from frontend.components.severity_badge import severity_badge, status_badge


TIMELINE_ICONS = {
    "detected":   ("🔍", COLORS["accent_blue"]),
    "reported":   ("📋", COLORS["cyan"]),
    "responded":  ("⚡", COLORS["warning"]),
    "contained":  ("🛡️", COLORS["purple"]),
    "resolved":   ("✅", COLORS["success"]),
    "closed":     ("🔒", COLORS["text_muted"]),
    "escalated":  ("🚨", COLORS["danger"]),
    "assigned":   ("👤", COLORS["accent_blue"]),
    "updated":    ("✏️", COLORS["text_secondary"]),
}


def incident_timeline(inc: dict):
    events = []

    if inc.get("detected_at"):
        events.append(("detected", "Incident Detected", inc["detected_at"], f"Detected by {inc.get('source_tool', 'SIEM')}"))
    if inc.get("reported_at"):
        events.append(("reported", "Reported", inc["reported_at"], "Incident logged in SOC platform"))
    if inc.get("responded_at"):
        events.append(("responded", "Response Started", inc["responded_at"], f"Assigned to {inc.get('assigned_analyst', 'analyst')}"))
    if inc.get("contained_at"):
        events.append(("contained", "Threat Contained", inc["contained_at"], "Containment measures applied"))
    if inc.get("resolved_at"):
        events.append(("resolved", "Resolved", inc["resolved_at"], inc.get("closure_notes", "Incident resolved")))
    if inc.get("closed_at"):
        events.append(("closed", "Closed", inc["closed_at"], "Case closed"))

    if not events:
        st.info("No timeline data available for this incident.")
        return

    events.sort(key=lambda e: e[2] or "")

    st.markdown(f'<div style="position:relative;padding-left:2rem;">', unsafe_allow_html=True)

    for i, (event_type, label, timestamp, detail) in enumerate(events):
        icon, color = TIMELINE_ICONS.get(event_type, ("●", COLORS["text_muted"]))
        is_last = i == len(events) - 1
        line_html = "" if is_last else f'<div style="position:absolute;left:0.55rem;top:1.6rem;width:2px;height:calc(100% + 0.5rem);background-color:{COLORS["border"]};"></div>'

        st.markdown(f"""
        <div style="position:relative;padding-bottom:{'0.5' if is_last else '1.25'}rem;">
            {line_html}
            <div style="position:absolute;left:-1.5rem;top:0.1rem;width:1.1rem;height:1.1rem;border-radius:50%;background-color:{color};display:flex;align-items:center;justify-content:center;font-size:0.6rem;z-index:1;">
                {icon}
            </div>
            <div style="background-color:{COLORS['bg_card']};border:1px solid {COLORS['border']};border-radius:6px;padding:0.6rem 0.875rem;">
                <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:0.2rem;">
                    <span style="font-size:0.82rem;font-weight:600;color:{COLORS['text_primary']};">{label}</span>
                    <span style="font-size:0.7rem;color:{COLORS['text_muted']};font-family:monospace;">{timestamp}</span>
                </div>
                <div style="font-size:0.75rem;color:{COLORS['text_secondary']};">{detail}</div>
            </div>
        </div>
        """, unsafe_allow_html=True)

    st.markdown("</div>", unsafe_allow_html=True)


def upload_processing_timeline(upload: dict):
    stages = [
        ("queued",     "Queued",       upload.get("uploaded_at"),           "File received and queued for processing"),
        ("parsing",    "Parsing",      upload.get("processing_started_at"), f"Parsing {upload.get('total_rows', 0)} rows"),
        ("processed",  "Processed",    upload.get("processed_at"),          f"{upload.get('incidents_extracted', 0)} incidents extracted"),
    ]

    status = upload.get("status", "queued")
    status_order = ["queued", "parsing", "normalizing", "processed", "failed"]
    current_idx = status_order.index(status) if status in status_order else 0

    for i, (stage_key, label, timestamp, detail) in enumerate(stages):
        is_done = i < current_idx
        is_current = i == current_idx
        is_pending = i > current_idx
        failed = status == "failed" and i == current_idx

        if failed:
            icon, color = "❌", COLORS["danger"]
        elif is_done:
            icon, color = "✅", COLORS["success"]
        elif is_current:
            icon, color = "⚙️", COLORS["warning"]
        else:
            icon, color = "○", COLORS["text_muted"]

        text_color = COLORS["text_primary"] if (is_done or is_current) else COLORS["text_muted"]
        ts_text = timestamp or ("Pending" if is_pending else "")

        st.markdown(f"""
        <div style="display:flex;align-items:flex-start;gap:0.75rem;padding:0.5rem 0;border-bottom:1px solid {COLORS['border']};">
            <div style="font-size:1rem;margin-top:0.1rem;">{icon}</div>
            <div style="flex:1;">
                <div style="font-size:0.85rem;font-weight:600;color:{text_color};">{label}</div>
                <div style="font-size:0.72rem;color:{COLORS['text_muted']};">{detail}</div>
            </div>
            <div style="font-size:0.7rem;color:{COLORS['text_muted']};font-family:monospace;text-align:right;">{ts_text}</div>
        </div>
        """, unsafe_allow_html=True)


def activity_feed(activities: list, max_items: int = 20):
    if not activities:
        st.markdown(f'<div style="color:{COLORS["text_muted"]};font-size:0.875rem;text-align:center;padding:1.5rem;">No recent activity.</div>', unsafe_allow_html=True)
        return

    for activity in activities[:max_items]:
        action = activity.get("action", "")
        user = activity.get("user", "System")
        timestamp = activity.get("timestamp", "")
        detail = activity.get("detail", "")
        severity = activity.get("severity", "")

        sev_html = severity_badge(severity) if severity else ""

        st.markdown(f"""
        <div style="display:flex;align-items:flex-start;gap:0.6rem;padding:0.5rem 0;border-bottom:1px solid {COLORS['border']};">
            <div style="width:6px;height:6px;border-radius:50%;background-color:{COLORS['accent_blue']};margin-top:0.4rem;flex-shrink:0;"></div>
            <div style="flex:1;min-width:0;">
                <div style="font-size:0.8rem;color:{COLORS['text_primary']};font-weight:500;">{action}</div>
                <div style="font-size:0.72rem;color:{COLORS['text_muted']};margin-top:0.1rem;">
                    <span>👤 {user}</span>
                    {f"&nbsp;·&nbsp;{detail}" if detail else ""}
                    {f"&nbsp;{sev_html}" if sev_html else ""}
                </div>
            </div>
            <div style="font-size:0.68rem;color:{COLORS['text_muted']};font-family:monospace;flex-shrink:0;">{timestamp}</div>
        </div>
        """, unsafe_allow_html=True)