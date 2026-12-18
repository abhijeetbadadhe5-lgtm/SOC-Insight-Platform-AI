import streamlit as st
import requests
from frontend.components.theme import COLORS, inject_global_css

import os

API_BASE = os.environ.get("SOC_API_BASE", "http://localhost:8000/api/v1")

st.set_page_config(
    page_title="Sign In | SOC Insight AI",
    page_icon="🛡️",
    layout="centered",
    initial_sidebar_state="collapsed",
)
inject_global_css()

st.markdown("""
<style>
    section[data-testid="stSidebar"] { display: none; }
    [data-testid="collapsedControl"] { display: none; }
</style>
""", unsafe_allow_html=True)


def do_login(username: str, password: str):
    try:
        resp = requests.post(
            f"{API_BASE}/auth/login/json",
            json={"username": username, "password": password},
            timeout=10,
        )
        if resp.status_code == 200:
            data = resp.json()
            st.session_state["token"] = data["access_token"]
            st.session_state["refresh_token"] = data.get("refresh_token")
            st.session_state["user"] = data["user"]
            st.session_state["permissions"] = data["user"].get("permissions", [])
            st.session_state["authenticated"] = True
            return True, None
        elif resp.status_code in (401, 403):
            return False, resp.json().get("detail", "Invalid credentials.")
        else:
            return False, "Unexpected error. Please try again."
    except requests.ConnectionError:
        return False, "Cannot reach the SOC API. Ensure the backend is running."
    except Exception as e:
        return False, str(e)


if st.session_state.get("authenticated"):
    st.switch_page("pages/01_dashboard.py")

st.markdown(f"""
<div style="text-align:center;padding:2.5rem 0 1.5rem;">
    <div style="display:inline-flex;align-items:center;justify-content:center;width:52px;height:52px;border-radius:12px;background:linear-gradient(135deg,{COLORS['accent_blue']},{COLORS['purple']});font-size:1.5rem;font-weight:800;color:white;margin-bottom:1rem;">S</div>
    <div style="font-size:1.5rem;font-weight:700;color:{COLORS['text_primary']};">SOC Insight AI</div>
    <div style="font-size:0.875rem;color:{COLORS['text_secondary']};margin-top:0.3rem;">Enterprise Security Operations Platform</div>
</div>
""", unsafe_allow_html=True)

with st.container():
    st.markdown(f'<div style="background-color:{COLORS["bg_card"]};border:1px solid {COLORS["border"]};border-radius:12px;padding:2rem 2rem 1.5rem;max-width:400px;margin:0 auto;">', unsafe_allow_html=True)

    st.markdown(f'<div style="font-size:1.1rem;font-weight:600;color:{COLORS["text_primary"]};margin-bottom:1.25rem;">Sign in to your account</div>', unsafe_allow_html=True)

    username = st.text_input("Username or Email", placeholder="Enter your username", key="login_username")
    password = st.text_input("Password", type="password", placeholder="Enter your password", key="login_password")

    if "login_error" in st.session_state:
        st.error(st.session_state.pop("login_error"))

    col1, col2 = st.columns([2, 1])
    with col1:
        if st.button("Sign In", use_container_width=True, type="primary"):
            if not username or not password:
                st.error("Please enter both username and password.")
            else:
                with st.spinner("Authenticating…"):
                    success, error = do_login(username, password)
                if success:
                    st.rerun()
                else:
                    st.error(error)

    st.markdown(f'<div style="border-top:1px solid {COLORS["border"]};margin-top:1.25rem;padding-top:0.875rem;font-size:0.75rem;color:{COLORS["text_muted"]};text-align:center;">Contact your SOC administrator to create an account.</div>', unsafe_allow_html=True)
    st.markdown("</div>", unsafe_allow_html=True)

st.markdown(f'<div style="text-align:center;margin-top:2rem;font-size:0.7rem;color:{COLORS["text_muted"]};">SOC Insight AI v1.0 · Secured by Anthropic</div>', unsafe_allow_html=True)
