
import sys, os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))
import streamlit as st
from frontend.components.theme import configure_page, page_header, COLORS
from frontend.components.sidebar import render_sidebar
from frontend.components.timeline import upload_processing_timeline
from frontend.pages._auth import require_auth, require_permission, api_get, api_post
from app.config import settings

configure_page("Upload", "📤")
require_auth()
require_permission("upload_files")
render_sidebar()
page_header("Upload", "Ingest SIEM logs, alerts, and incident exports", "📤")

tab1, tab2 = st.tabs(["Upload File", "Upload History"])

with tab1:
    st.markdown(f"""
    <div style="background-color:{COLORS['bg_card']};border:1px solid {COLORS['border']};border-radius:8px;padding:1.25rem;margin-bottom:1.25rem;">
        <div style="font-size:0.8rem;color:{COLORS['text_secondary']};line-height:1.6;">
            Supported formats: <strong style="color:{COLORS['text_primary']};">{', '.join(settings.ALLOWED_EXTENSIONS)}</strong>
            &nbsp;·&nbsp; Max size: <strong style="color:{COLORS['text_primary']};">{settings.MAX_UPLOAD_SIZE_MB}MB</strong>
            &nbsp;·&nbsp; Supported tools: <strong style="color:{COLORS['text_primary']};">Wazuh, Splunk, Elastic, Syslog, Generic CSV/JSON</strong>
        </div>
    </div>
    """, unsafe_allow_html=True)

    uploaded_file = st.file_uploader(
        "Drop your file here or click to browse",
        type=[ext.lstrip(".") for ext in settings.ALLOWED_EXTENSIONS],
        key="file_uploader",
    )

    if uploaded_file:
        file_size_mb = uploaded_file.size / (1024 * 1024)
        col1, col2, col3 = st.columns(3)
        with col1:
            st.markdown(f'<div style="font-size:0.72rem;color:{COLORS["text_muted"]};">FILENAME</div><div style="font-size:0.875rem;color:{COLORS["text_primary"]};font-weight:500;">{uploaded_file.name}</div>', unsafe_allow_html=True)
        with col2:
            st.markdown(f'<div style="font-size:0.72rem;color:{COLORS["text_muted"]};">SIZE</div><div style="font-size:0.875rem;color:{COLORS["text_primary"]};font-weight:500;">{file_size_mb:.2f} MB</div>', unsafe_allow_html=True)
        with col3:
            st.markdown(f'<div style="font-size:0.72rem;color:{COLORS["text_muted"]};">TYPE</div><div style="font-size:0.875rem;color:{COLORS["text_primary"]};font-weight:500;">{uploaded_file.type or "auto-detect"}</div>', unsafe_allow_html=True)

        st.markdown("<br>", unsafe_allow_html=True)

        col_a, col_b = st.columns(2)
        with col_a:
            source_format = st.selectbox("Source Format (optional)", ["Auto-detect", "Wazuh", "Splunk", "Elastic", "Syslog", "CSV", "JSON", "Excel"], key="upload_format")
        with col_b:
            notes = st.text_input("Notes (optional)", placeholder="e.g. Production firewall logs Q1 2025", key="upload_notes")

        if st.button("Upload & Process", type="primary", key="btn_upload"):
            with st.spinner("Uploading and processing…"):
                file_bytes = uploaded_file.read()
                files = {"file": (uploaded_file.name, file_bytes, uploaded_file.type or "application/octet-stream")}
                data = {}
                if source_format != "Auto-detect":
                    data["source_format"] = source_format.lower()
                if notes:
                    data["notes"] = notes

                result, error = api_post("/upload/", data=data, files=files)

            if error:
                st.error(f"Upload failed: {error}")
            elif result:
                upload_id = result.get("upload_id", "")
                st.success(f"File uploaded successfully! Upload ID: `{upload_id}`")
                st.session_state["last_upload_id"] = upload_id
                st.rerun()

    if st.session_state.get("last_upload_id"):
        st.markdown("<br>", unsafe_allow_html=True)
        st.markdown(f'<div style="font-size:0.8rem;font-weight:600;color:{COLORS["text_secondary"]};margin-bottom:0.5rem;">PROCESSING STATUS</div>', unsafe_allow_html=True)
        upload_status = api_get(f"/upload/{st.session_state['last_upload_id']}/status")
        if upload_status:
            upload_processing_timeline(upload_status)

            status = upload_status.get("status", "")
            if status == "processed":
                inc_count = upload_status.get("incidents_extracted", 0)
                st.success(f"Processing complete — {inc_count} incidents extracted.")
                if st.button("View Incidents", key="btn_view_incidents"):
                    st.switch_page("pages/03_incidents.py")
            elif status == "failed":
                st.error(f"Processing failed: {upload_status.get('error_message', 'Unknown error')}")
                if upload_status.get("warning_messages"):
                    st.warning(upload_status["warning_messages"])
            else:
                st.button("Refresh Status", key="btn_refresh", on_click=st.rerun)


with tab2:
    st.markdown(f'<div style="font-size:0.8rem;font-weight:600;color:{COLORS["text_secondary"]};margin-bottom:0.75rem;">RECENT UPLOADS</div>', unsafe_allow_html=True)

    uploads = api_get("/upload/history", {"limit": 20}) or {}
    upload_list = uploads.get("uploads", [])

    if not upload_list:
        st.info("No uploads yet. Upload your first file above.")
    else:
        for up in upload_list:
            status = up.get("status", "")
            status_colors = {"processed": COLORS["success"], "failed": COLORS["danger"], "queued": COLORS["warning"], "processing": COLORS["accent_blue"]}
            status_color = status_colors.get(status, COLORS["text_muted"])

            col1, col2, col3, col4 = st.columns([3, 1, 1, 1])
            with col1:
                st.markdown(f'<div style="font-size:0.85rem;font-weight:500;color:{COLORS["text_primary"]};">{up.get("original_filename","")}</div><div style="font-size:0.72rem;color:{COLORS["text_muted"]};font-family:monospace;">{up.get("upload_id","")}</div>', unsafe_allow_html=True)
            with col2:
                st.markdown(f'<span style="font-size:0.75rem;font-weight:600;color:{status_color};">{status.upper()}</span>', unsafe_allow_html=True)
            with col3:
                st.markdown(f'<div style="font-size:0.8rem;color:{COLORS["text_secondary"]};">{up.get("incidents_extracted", 0)} incidents</div>', unsafe_allow_html=True)
            with col4:
                st.markdown(f'<div style="font-size:0.72rem;color:{COLORS["text_muted"]};">{up.get("uploaded_at","")}</div>', unsafe_allow_html=True)
            st.markdown(f'<div style="border-bottom:1px solid {COLORS["border"]};margin:0.4rem 0;"></div>', unsafe_allow_html=True)
