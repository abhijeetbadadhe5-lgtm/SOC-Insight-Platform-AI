import sys, os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))
import streamlit as st
from frontend.components.theme import configure_page, page_header, COLORS
from frontend.components.sidebar import render_sidebar
from frontend.pages._auth import require_auth, require_permission, api_get, api_post

configure_page("AI Insights", "🤖")
require_auth()
require_permission("view_ai_insights")
render_sidebar()
page_header("AI Insights", "AI-powered threat intelligence and recommendations", "🤖")

if "ai_chat_history" not in st.session_state:
    st.session_state["ai_chat_history"] = []

tab1, tab2, tab3, tab4 = st.tabs(["NL Query", "Executive Summary", "Threat Intelligence", "Remediation"])

with tab1:
    st.markdown(f'<div style="font-size:0.875rem;color:{COLORS["text_secondary"]};margin-bottom:1rem;">Ask questions about your SOC data in plain English.</div>', unsafe_allow_html=True)

    for msg in st.session_state["ai_chat_history"]:
        role = msg["role"]
        content = msg["content"]
        bg = COLORS["bg_card"] if role == "user" else COLORS["bg_secondary"]
        align = "right" if role == "user" else "left"
        label = "You" if role == "user" else "🤖 SOC AI"
        label_color = COLORS["accent_blue"] if role == "user" else COLORS["success"]
        st.markdown(f"""
        <div style="background:{bg};border:1px solid {COLORS['border']};border-radius:8px;padding:0.875rem 1rem;margin-bottom:0.5rem;">
            <div style="font-size:0.7rem;font-weight:600;color:{label_color};margin-bottom:0.35rem;">{label}</div>
            <div style="font-size:0.875rem;color:{COLORS['text_primary']};line-height:1.6;white-space:pre-wrap;">{content}</div>
        </div>
        """, unsafe_allow_html=True)

    period = st.selectbox("Context Period", ["last_7_days", "last_30_days", "last_90_days"], index=1, format_func=lambda x: x.replace("_"," ").title(), key="ai_period")

    if st.session_state.get("_pending_ai_prompt") is not None:
        st.session_state["ai_query_input"] = st.session_state.pop("_pending_ai_prompt")

    query = st.text_area("Your question", placeholder="e.g. What were the top attack vectors this month? Which analyst resolved the most critical incidents?", height=80, key="ai_query_input")

    col1, col2 = st.columns([1, 4])
    with col1:
        if st.button("Ask", type="primary", key="btn_ask_ai"):
            if query.strip():
                st.session_state["ai_chat_history"].append({"role": "user", "content": query})
                with st.spinner("Analyzing your SOC data…"):
                    result, error = api_post("/ai/query", {"query": query, "period": period, "history": st.session_state["ai_chat_history"][-6:]})
                if error:
                    st.error(f"AI query failed: {error}")
                else:
                    answer = result.get("answer", "No response.")
                    st.session_state["ai_chat_history"].append({"role": "assistant", "content": answer})
                st.rerun()
    with col2:
        if st.button("Clear Chat", key="btn_clear_ai"):
            st.session_state["ai_chat_history"] = []
            st.rerun()

    st.markdown(f'<div style="font-size:0.75rem;font-weight:600;color:{COLORS["text_muted"]};margin-top:1rem;margin-bottom:0.4rem;">QUICK PROMPTS</div>', unsafe_allow_html=True)
    quick_prompts = [
        "Summarize the top threats this period",
        "Which incidents are still unresolved past SLA?",
        "What is our current security posture score?",
        "List all critical incidents with missing analysts",
    ]
    prompt_cols = st.columns(2)
    for i, prompt in enumerate(quick_prompts):
        with prompt_cols[i % 2]:
            if st.button(prompt, key=f"quick_{i}", use_container_width=True):
                st.session_state["_pending_ai_prompt"] = prompt
                st.rerun()

with tab2:
    period2 = st.selectbox("Report Period", ["last_30_days", "last_90_days", "last_180_days", "last_365_days"], index=1, format_func=lambda x: x.replace("_"," ").title(), key="exec_period")
    if st.button("Generate Executive Summary", type="primary", key="btn_exec_summary"):
        with st.spinner("Generating executive summary…"):
            result, error = api_post("/ai/executive-summary", {"period": period2})
        if error:
            st.error(f"Failed: {error}")
        else:
            st.session_state["exec_summary"] = result.get("summary", "")

    if st.session_state.get("exec_summary"):
        st.markdown(f"""
        <div style="background:{COLORS['bg_card']};border:1px solid {COLORS['border']};border-radius:8px;padding:1.5rem;margin-top:1rem;">
            <div style="font-size:0.7rem;font-weight:600;letter-spacing:0.06em;text-transform:uppercase;color:{COLORS['text_muted']};margin-bottom:0.75rem;">EXECUTIVE SUMMARY</div>
            <div style="font-size:0.9rem;color:{COLORS['text_primary']};line-height:1.8;white-space:pre-wrap;">{st.session_state['exec_summary']}</div>
        </div>
        """, unsafe_allow_html=True)

with tab3:
    inc_id_input = st.text_input("Incident ID (for threat intel)", placeholder="INC-xxxxxxxxxxxxxxxx", key="ti_inc_id")
    if st.button("Analyze Threat", type="primary", key="btn_threat_intel"):
        if inc_id_input:
            with st.spinner("Fetching threat intelligence…"):
                result, error = api_post("/ai/threat-intelligence", {"incident_id": inc_id_input})
            if error:
                st.error(f"Failed: {error}")
            else:
                st.session_state["threat_intel"] = result
        else:
            st.warning("Enter an incident ID.")

    if st.session_state.get("threat_intel"):
        ti = st.session_state["threat_intel"]
        st.markdown(f'<div style="background:{COLORS["bg_card"]};border:1px solid {COLORS["border"]};border-radius:8px;padding:1.25rem;margin-top:1rem;font-size:0.875rem;color:{COLORS["text_primary"]};line-height:1.7;white-space:pre-wrap;">{ti.get("analysis","")}</div>', unsafe_allow_html=True)

with tab4:
    inc_id_rem = st.text_input("Incident ID (for remediation)", placeholder="INC-xxxxxxxxxxxxxxxx", key="rem_inc_id")
    if st.button("Get Remediation Steps", type="primary", key="btn_remediation"):
        if inc_id_rem:
            with st.spinner("Generating remediation plan…"):
                result, error = api_post("/ai/remediation", {"incident_id": inc_id_rem})
            if error:
                st.error(f"Failed: {error}")
            else:
                st.session_state["remediation"] = result
        else:
            st.warning("Enter an incident ID.")

    if st.session_state.get("remediation"):
        rem = st.session_state["remediation"]
        steps = rem.get("steps", [])
        if steps:
            for i, step in enumerate(steps, 1):
                st.markdown(f"""
                <div style="display:flex;gap:0.75rem;padding:0.6rem 0;border-bottom:1px solid {COLORS['border']};">
                    <div style="width:1.5rem;height:1.5rem;border-radius:50%;background:{COLORS['accent_blue']};display:flex;align-items:center;justify-content:center;font-size:0.7rem;font-weight:700;color:white;flex-shrink:0;margin-top:0.1rem;">{i}</div>
                    <div style="font-size:0.875rem;color:{COLORS['text_primary']};line-height:1.6;">{step}</div>
                </div>
                """, unsafe_allow_html=True)
        else:
            st.markdown(f'<div style="font-size:0.875rem;color:{COLORS["text_primary"]};white-space:pre-wrap;line-height:1.7;">{rem.get("analysis","")}</div>', unsafe_allow_html=True)