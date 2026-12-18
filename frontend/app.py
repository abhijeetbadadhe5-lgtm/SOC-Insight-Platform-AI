
import sys, os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))
import streamlit as st

pg = st.navigation([
    st.Page("pages/00_login.py",               title="Login",               icon="🔐"),
    st.Page("pages/01_dashboard.py",           title="Dashboard",           icon="⬛"),
    st.Page("pages/02_upload.py",              title="Upload",              icon="📤"),
    st.Page("pages/03_incidents.py",           title="Incidents",           icon="🚨"),
    st.Page("pages/04_analytics.py",           title="Analytics",           icon="📊"),
    st.Page("pages/05_ai_insights.py",         title="AI Insights",         icon="🤖"),
    st.Page("pages/06_mitre.py",               title="MITRE ATT&CK",        icon="🗺️"),
    st.Page("pages/07_reports.py",             title="Reports",             icon="📄"),
    st.Page("pages/08_analyst_performance.py", title="Analyst Performance", icon="👥"),
    st.Page("pages/09_settings.py",            title="Settings",            icon="⚙️"),
], position="hidden")

pg.run()