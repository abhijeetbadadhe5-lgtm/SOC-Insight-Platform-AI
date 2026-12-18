
import sys, os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))
import streamlit as st
from frontend.components.theme import configure_page, page_header, COLORS
from frontend.components.sidebar import render_sidebar
from frontend.pages._auth import require_auth, require_permission, api_get, api_post, api_put, has_permission

configure_page("Settings", "⚙️")
require_auth()
render_sidebar()
page_header("Settings", "Manage your profile and platform configuration", "⚙️")

user = st.session_state.get("user", {})
is_admin = has_permission("manage_users")

tabs = ["My Profile", "Change Password"]
if is_admin:
    tabs += ["User Management", "Platform"]

active_tabs = st.tabs(tabs)

with active_tabs[0]:
    st.markdown(f'<div style="font-size:0.8rem;font-weight:600;color:{COLORS["text_secondary"]};margin-bottom:1rem;">PROFILE INFORMATION</div>', unsafe_allow_html=True)

    with st.form("profile_form"):
        full_name = st.text_input("Full Name", value=user.get("full_name", ""), key="pf_name")
        email = st.text_input("Email", value=user.get("email", ""), key="pf_email")
        department = st.text_input("Department", value=user.get("department", ""), key="pf_dept")
        avatar_url = st.text_input("Avatar URL (optional)", value=user.get("avatar_url", "") or "", key="pf_avatar")

        if st.form_submit_button("Save Profile", type="primary"):
            result, error = api_put("/auth/me", {
                "full_name": full_name,
                "email": email,
                "department": department,
                "avatar_url": avatar_url or None,
            })
            if error:
                st.error(f"Update failed: {error}")
            else:
                st.session_state["user"].update({"full_name": full_name, "email": email, "department": department})
                st.success("Profile updated.")

    st.markdown("<br>", unsafe_allow_html=True)
    st.markdown(f'<div style="font-size:0.8rem;font-weight:600;color:{COLORS["text_secondary"]};margin-bottom:0.5rem;">ACCOUNT INFO</div>', unsafe_allow_html=True)
    for label, val in [("Username", user.get("username","")), ("Role", user.get("role","").replace("_"," ").title()), ("User ID", user.get("id",""))]:
        st.markdown(f'<div style="display:flex;gap:0.75rem;padding:0.4rem 0;border-bottom:1px solid {COLORS["border"]};"><span style="font-size:0.78rem;color:{COLORS["text_muted"]};width:100px;">{label}</span><span style="font-size:0.82rem;color:{COLORS["text_primary"]};">{val}</span></div>', unsafe_allow_html=True)

with active_tabs[1]:
    with st.form("password_form"):
        current_pw = st.text_input("Current Password", type="password", key="pw_current")
        new_pw = st.text_input("New Password", type="password", key="pw_new")
        confirm_pw = st.text_input("Confirm New Password", type="password", key="pw_confirm")

        if st.form_submit_button("Change Password", type="primary"):
            if not current_pw or not new_pw or not confirm_pw:
                st.error("All fields are required.")
            elif new_pw != confirm_pw:
                st.error("New passwords do not match.")
            elif len(new_pw) < 8:
                st.error("Password must be at least 8 characters.")
            else:
                result, error = api_post("/auth/change-password", {
                    "current_password": current_pw,
                    "new_password": new_pw,
                })
                if error:
                    st.error(f"Failed: {error}")
                else:
                    st.success("Password changed successfully.")

if is_admin and len(active_tabs) > 2:
    with active_tabs[2]:
        st.markdown(f'<div style="font-size:0.8rem;font-weight:600;color:{COLORS["text_secondary"]};margin-bottom:1rem;">USER MANAGEMENT</div>', unsafe_allow_html=True)

        users_data = api_get("/auth/users", {"limit": 50}) or {}
        user_list = users_data.get("users", [])

        if user_list:
            for u in user_list:
                u_active = u.get("is_active", True)
                status_color = COLORS["success"] if u_active else COLORS["text_muted"]
                col1, col2, col3, col4 = st.columns([3, 2, 1, 1])
                with col1:
                    st.markdown(f'<div style="font-size:0.85rem;font-weight:500;color:{COLORS["text_primary"]};">{u.get("full_name") or u.get("username","")}</div><div style="font-size:0.72rem;color:{COLORS["text_muted"]};">{u.get("email","")}</div>', unsafe_allow_html=True)
                with col2:
                    st.markdown(f'<div style="font-size:0.78rem;color:{COLORS["text_secondary"]};">{u.get("role","").replace("_"," ").title()}</div>', unsafe_allow_html=True)
                with col3:
                    st.markdown(f'<span style="font-size:0.72rem;font-weight:600;color:{status_color};">{"Active" if u_active else "Inactive"}</span>', unsafe_allow_html=True)
                with col4:
                    if u.get("id") != user.get("id"):
                        if st.button("Toggle", key=f"toggle_{u['id']}", help="Activate / Deactivate"):
                            api_put(f"/auth/users/{u['id']}/toggle-status")
                            st.rerun()
                st.markdown(f'<div style="border-bottom:1px solid {COLORS["border"]};margin:0.35rem 0;"></div>', unsafe_allow_html=True)

        st.markdown("<br>", unsafe_allow_html=True)
        st.markdown(f'<div style="font-size:0.8rem;font-weight:600;color:{COLORS["text_secondary"]};margin-bottom:0.75rem;">CREATE USER</div>', unsafe_allow_html=True)
        with st.form("create_user_form"):
            col1, col2 = st.columns(2)
            with col1:
                new_username = st.text_input("Username", key="nu_username")
                new_email = st.text_input("Email", key="nu_email")
                new_fullname = st.text_input("Full Name", key="nu_fullname")
            with col2:
                from app.config import ROLE_PERMISSIONS
                new_role = st.selectbox("Role", list(ROLE_PERMISSIONS.keys()), key="nu_role")
                new_dept = st.text_input("Department", key="nu_dept")
                new_password = st.text_input("Initial Password", type="password", key="nu_pw")

            if st.form_submit_button("Create User", type="primary"):
                if not all([new_username, new_email, new_password]):
                    st.error("Username, email, and password are required.")
                else:
                    result, error = api_post("/auth/register", {
                        "username": new_username, "email": new_email,
                        "full_name": new_fullname, "role": new_role,
                        "department": new_dept, "password": new_password,
                    })
                    if error:
                        st.error(f"Failed: {error}")
                    else:
                        st.success(f"User {new_username} created.")
                        st.rerun()

if is_admin and len(active_tabs) > 3:
    with active_tabs[3]:
        st.markdown(f'<div style="font-size:0.8rem;font-weight:600;color:{COLORS["text_secondary"]};margin-bottom:1rem;">PLATFORM CONFIGURATION</div>', unsafe_allow_html=True)

        from app.config import settings
        config_items = [
            ("App Name", settings.APP_NAME),
            ("Version", settings.APP_VERSION),
            ("MTTD Target", f"{settings.MTTD_TARGET_HOURS}h"),
            ("MTTR Target", f"{settings.MTTR_TARGET_HOURS}h"),
            ("FP Target", f"{settings.FALSE_POSITIVE_TARGET_PCT}%"),
            ("Closure Rate Target", f"{settings.CLOSURE_RATE_TARGET_PCT}%"),
            ("Max Upload Size", f"{settings.MAX_UPLOAD_SIZE_MB}MB"),
            ("Allowed Extensions", ", ".join(settings.ALLOWED_EXTENSIONS)),
            ("Debug Mode", str(settings.DEBUG)),
        ]

        for label, val in config_items:
            st.markdown(f'<div style="display:flex;gap:0.75rem;padding:0.4rem 0;border-bottom:1px solid {COLORS["border"]};"><span style="font-size:0.78rem;color:{COLORS["text_muted"]};width:180px;flex-shrink:0;">{label}</span><span style="font-size:0.82rem;color:{COLORS["text_primary"]};">{val}</span></div>', unsafe_allow_html=True)

        st.markdown("<br>", unsafe_allow_html=True)
        db_status = api_get("/health") or {}
        db_ok = db_status.get("database", False)
        st.markdown(f'<div style="display:flex;align-items:center;gap:0.5rem;"><span style="font-size:0.72rem;font-weight:600;color:{"#10B981" if db_ok else "#EF4444"};">{"● Database Connected" if db_ok else "● Database Disconnected"}</span></div>', unsafe_allow_html=True)