import streamlit as st
from frontend.components.theme import COLORS, SEVERITY_COLORS, STATUS_COLORS


SEVERITY_ICONS = {
    "critical": "🔴",
    "high":     "🟠",
    "medium":   "🟡",
    "low":      "🟢",
    "info":     "🔵",
}

STATUS_ICONS = {
    "open":          "🔓",
    "in_progress":   "⚙️",
    "resolved":      "✅",
    "closed":        "🔒",
    "false_positive": "❌",
}

SEVERITY_BG = {
    "critical": "#2D0F0F",
    "high":     "#2D1500",
    "medium":   "#2D2200",
    "low":      "#0F2D15",
    "info":     "#0F1E2D",
}

STATUS_BG = {
    "open":          "#2D0F0F",
    "in_progress":   "#2D2200",
    "resolved":      "#0F2D1A",
    "closed":        "#1A1A2D",
    "false_positive": "#1F0F2D",
}


def severity_badge(severity: str, show_icon: bool = True) -> str:
    sev = severity.lower() if severity else "info"
    fg = SEVERITY_COLORS.get(sev, COLORS["text_muted"])
    bg = SEVERITY_BG.get(sev, COLORS["bg_card"])
    icon = SEVERITY_ICONS.get(sev, "⚪") if show_icon else ""
    label = sev.upper()
    return f'<span style="display:inline-flex;align-items:center;gap:0.3rem;font-size:0.7rem;font-weight:700;letter-spacing:0.06em;padding:0.2rem 0.55rem;border-radius:999px;background-color:{bg};color:{fg};border:1px solid {fg}33;">{icon}{label}</span>'


def status_badge(status: str, show_icon: bool = True) -> str:
    stat = status.lower() if status else "open"
    fg = STATUS_COLORS.get(stat, COLORS["text_muted"])
    bg = STATUS_BG.get(stat, COLORS["bg_card"])
    icon = STATUS_ICONS.get(stat, "●") if show_icon else ""
    label = stat.replace("_", " ").title()
    return f'<span style="display:inline-flex;align-items:center;gap:0.3rem;font-size:0.7rem;font-weight:600;padding:0.2rem 0.55rem;border-radius:4px;background-color:{bg};color:{fg};">{icon}{label}</span>'


def render_severity_badge(severity: str, show_icon: bool = True):
    st.markdown(severity_badge(severity, show_icon), unsafe_allow_html=True)


def render_status_badge(status: str, show_icon: bool = True):
    st.markdown(status_badge(status, show_icon), unsafe_allow_html=True)


def severity_select(key: str = "severity_filter", label: str = "Severity", include_all: bool = True) -> str:
    options = ["All", "critical", "high", "medium", "low", "info"] if include_all else ["critical", "high", "medium", "low", "info"]
    return st.selectbox(label, options, key=key)


def status_select(key: str = "status_filter", label: str = "Status", include_all: bool = True) -> str:
    options = ["All", "open", "in_progress", "resolved", "closed", "false_positive"] if include_all else ["open", "in_progress", "resolved", "closed", "false_positive"]
    return st.selectbox(label, options, key=key)


def severity_legend():
    badges = " ".join(severity_badge(s) for s in ["critical", "high", "medium", "low", "info"])
    st.markdown(f'<div style="display:flex;gap:0.5rem;flex-wrap:wrap;align-items:center;">{badges}</div>', unsafe_allow_html=True)


def priority_indicator(priority: int) -> str:
    colors = {1: COLORS["critical"], 2: COLORS["high"], 3: COLORS["medium"], 4: COLORS["low"]}
    labels = {1: "P1 Critical", 2: "P2 High", 3: "P3 Medium", 4: "P4 Low"}
    color = colors.get(priority, COLORS["text_muted"])
    label = labels.get(priority, f"P{priority}")
    return f'<span style="font-size:0.7rem;font-weight:700;color:{color};">{label}</span>'


def boolean_badge(value: bool, true_label: str = "Yes", false_label: str = "No") -> str:
    fg = COLORS["danger"] if value else COLORS["success"]
    label = true_label if value else false_label
    return f'<span style="font-size:0.75rem;font-weight:600;color:{fg};">{label}</span>'