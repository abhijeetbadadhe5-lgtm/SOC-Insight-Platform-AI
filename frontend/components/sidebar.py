import streamlit as st
from frontend.components.theme import COLORS


NAV_ITEMS = [
    {"icon": "⬛", "label": "Dashboard",            "page": "01_dashboard",           "permission": "view_dashboard"},
    {"icon": "📤", "label": "Upload",               "page": "02_upload",              "permission": "upload_files"},
    {"icon": "🚨", "label": "Incidents",            "page": "03_incidents",           "permission": "view_incidents"},
    {"icon": "📊", "label": "Analytics",            "page": "04_analytics",           "permission": "view_analytics"},
    {"icon": "🤖", "label": "AI Insights",          "page": "05_ai_insights",         "permission": "view_ai_insights"},
    {"icon": "🗺️", "label": "MITRE ATT&CK",        "page": "06_mitre",               "permission": "view_mitre"},
    {"icon": "📄", "label": "Reports",              "page": "07_reports",             "permission": "view_reports"},
    {"icon": "👥", "label": "Analyst Performance",  "page": "08_analyst_performance", "permission": "view_analytics"},
    {"icon": "⚙️", "label": "Settings",             "page": "09_settings",            "permission": "view_dashboard"},
]

ROLE_BADGE_COLORS = {
    "admin":              ("#EF4444", "#FEE2E2"),
    "soc_manager":        ("#F97316", "#FFEDD5"),
    "security_engineer":  ("#8B5CF6", "#EDE9FE"),
    "soc_analyst":        ("#3B82F6", "#DBEAFE"),
    "incident_responder": ("#06B6D4", "#CFFAFE"),
    "viewer":             ("#64748B", "#F1F5F9"),
}


def render_sidebar():
    user = st.session_state.get("user", {})
    permissions = st.session_state.get("permissions", [])

    with st.sidebar:
        st.markdown(f"""
        <div style="padding: 1.25rem 0.5rem 1rem; border-bottom: 1px solid {COLORS['border']}; margin-bottom: 0.5rem;">
            <div style="display: flex; align-items: center; gap: 0.6rem;">
                <div style="
                    width: 32px; height: 32px; border-radius: 6px;
                    background: linear-gradient(135deg, {COLORS['accent_blue']}, {COLORS['purple']});
                    display: flex; align-items: center; justify-content: center;
                    font-size: 1rem; font-weight: 700; color: white; flex-shrink: 0;
                ">S</div>
                <div>
                    <div style="font-size: 0.875rem; font-weight: 700; color: {COLORS['text_primary']}; line-height: 1.2;">SOC Insight AI</div>
                    <div style="font-size: 0.7rem; color: {COLORS['text_muted']};">Enterprise Security Platform</div>
                </div>
            </div>
        </div>
        """, unsafe_allow_html=True)

        st.markdown(f'<div style="font-size: 0.65rem; font-weight: 600; letter-spacing: 0.08em; text-transform: uppercase; color: {COLORS["text_muted"]}; padding: 0.5rem 0.25rem 0.35rem;">Navigation</div>', unsafe_allow_html=True)

        for item in NAV_ITEMS:
            if item["permission"] in permissions or not permissions:
                st.page_link(
                    f"pages/{item['page']}.py",
                    label=f"{item['icon']} {item['label']}",
                )

        st.markdown(f'<div style="border-top: 1px solid {COLORS["border"]}; margin: 1rem 0 0.75rem;"></div>', unsafe_allow_html=True)

        if user:
            role = user.get("role", "viewer")
            badge_fg, badge_bg = ROLE_BADGE_COLORS.get(role, ("#64748B", "#F1F5F9"))
            full_name = user.get("full_name") or user.get("username", "User")
            email = user.get("email", "")
            dept = user.get("department", "")

            st.markdown(f"""
            <div style="
                background-color: {COLORS['bg_card']};
                border: 1px solid {COLORS['border']};
                border-radius: 8px;
                padding: 0.875rem;
                margin: 0 0 0.75rem;
            ">
                <div style="display: flex; align-items: center; gap: 0.6rem; margin-bottom: 0.5rem;">
                    <div style="
                        width: 34px; height: 34px; border-radius: 50%;
                        background: linear-gradient(135deg, {COLORS['accent_blue']}, {COLORS['cyan']});
                        display: flex; align-items: center; justify-content: center;
                        font-size: 0.875rem; font-weight: 700; color: white; flex-shrink: 0;
                    ">{full_name[0].upper()}</div>
                    <div style="min-width: 0;">
                        <div style="font-size: 0.8rem; font-weight: 600; color: {COLORS['text_primary']}; white-space: nowrap; overflow: hidden; text-overflow: ellipsis;">{full_name}</div>
                        <div style="font-size: 0.7rem; color: {COLORS['text_muted']}; white-space: nowrap; overflow: hidden; text-overflow: ellipsis;">{email}</div>
                    </div>
                </div>
                <div style="display: flex; align-items: center; gap: 0.4rem; flex-wrap: wrap;">
                    <span style="
                        font-size: 0.65rem; font-weight: 600; padding: 0.2rem 0.5rem;
                        border-radius: 999px; background-color: {badge_bg}; color: {badge_fg};
                        text-transform: uppercase; letter-spacing: 0.04em;
                    ">{role.replace('_', ' ')}</span>
                    {f'<span style="font-size: 0.7rem; color: {COLORS["text_muted"]};">{dept}</span>' if dept else ''}
                </div>
            </div>
            """, unsafe_allow_html=True)

        if st.button("Sign Out", use_container_width=True, key="sidebar_logout"):
            for key in list(st.session_state.keys()):
                del st.session_state[key]
            st.rerun()