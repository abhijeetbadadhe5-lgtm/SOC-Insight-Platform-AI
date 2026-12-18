import streamlit as st
import requests

import os

API_BASE = os.environ.get("SOC_API_BASE", "http://localhost:8000/api/v1")


@st.cache_resource
def get_http_session() -> requests.Session:
    session = requests.Session()
    adapter = requests.adapters.HTTPAdapter(pool_connections=10, pool_maxsize=20)
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    return session


def require_auth():
    if not st.session_state.get("authenticated"):
        st.switch_page("pages/00_login.py")


def require_permission(permission: str):
    require_auth()
    perms = st.session_state.get("permissions", [])
    if permission not in perms:
        st.error(f"You don't have permission to access this page ({permission}).")
        st.stop()


def api_get(endpoint: str, params: dict = None) -> dict | None:
    token = st.session_state.get("token")
    if not token:
        return None
    try:
        resp = get_http_session().get(
            f"{API_BASE}{endpoint}",
            headers={"Authorization": f"Bearer {token}"},
            params=params or {},
            timeout=15,
        )
        if resp.status_code == 401:
            st.session_state.clear()
            st.switch_page("pages/00_login.py")
        if resp.status_code == 200:
            return resp.json()
        return None
    except Exception:
        return None


@st.cache_data(ttl=20, show_spinner=False)
def _cached_get(endpoint: str, params_key: tuple, token: str) -> dict | None:
    params = dict(params_key)
    try:
        resp = get_http_session().get(
            f"{API_BASE}{endpoint}",
            headers={"Authorization": f"Bearer {token}"},
            params=params,
            timeout=15,
        )
        if resp.status_code == 200:
            return resp.json()
        return None
    except Exception:
        return None


def api_get_cached(endpoint: str, params: dict = None) -> dict | None:
    """Same as api_get but reuses results for 20s so repeated Streamlit
    reruns with unchanged filters don't refire the request. Token is
    passed explicitly into the cached function so results never leak
    across different logged-in users."""
    token = st.session_state.get("token")
    if not token:
        return None
    params_key = tuple(sorted((params or {}).items()))
    return _cached_get(endpoint, params_key, token)


def api_post(endpoint: str, data: dict = None, files=None) -> tuple:
    token = st.session_state.get("token")
    if not token:
        return None, "Not authenticated"
    try:
        kwargs = {"headers": {"Authorization": f"Bearer {token}"}, "timeout": 30}
        if files:
            kwargs["files"] = files
            if data:
                kwargs["data"] = data
        else:
            kwargs["json"] = data or {}
        resp = get_http_session().post(f"{API_BASE}{endpoint}", **kwargs)
        if resp.status_code == 401:
            st.session_state.clear()
            st.switch_page("pages/00_login.py")
        return resp.json() if resp.content else {}, None if resp.ok else resp.json().get("detail", "Request failed")
    except Exception as e:
        return None, str(e)


def api_put(endpoint: str, data: dict = None) -> tuple:
    token = st.session_state.get("token")
    if not token:
        return None, "Not authenticated"
    try:
        resp = get_http_session().put(
            f"{API_BASE}{endpoint}",
            headers={"Authorization": f"Bearer {token}"},
            json=data or {},
            timeout=15,
        )
        return resp.json() if resp.content else {}, None if resp.ok else resp.json().get("detail", "Request failed")
    except Exception as e:
        return None, str(e)


def get_current_user() -> dict:
    return st.session_state.get("user", {})


def has_permission(permission: str) -> bool:
    return permission in st.session_state.get("permissions", [])
