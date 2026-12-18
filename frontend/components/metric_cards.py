import streamlit as st
from frontend.components.theme import COLORS


def metric_card(label: str, value, unit: str = "", delta=None, delta_label: str = "", color: str = None, icon: str = ""):
    value_color = color or COLORS["text_primary"]
    delta_html = ""
    if delta is not None:
        delta_val = float(delta)
        arrow = "▲" if delta_val >= 0 else "▼"
        delta_color = COLORS["success"] if delta_val >= 0 else COLORS["danger"]
        delta_text = f"{arrow} {abs(delta_val):.1f}{'%' if not delta_label else ''} {delta_label}".strip()
        delta_html = f'<div style="font-size: 0.75rem; color: {delta_color}; margin-top: 0.25rem;">{delta_text}</div>'

    icon_html = f'<span style="font-size: 1.1rem; margin-right: 0.4rem;">{icon}</span>' if icon else ""

    st.markdown(f"""
    <div style="
        background-color: {COLORS['bg_card']};
        border: 1px solid {COLORS['border']};
        border-radius: 8px;
        padding: 1.1rem 1.25rem;
        height: 100%;
    ">
        <div style="font-size: 0.7rem; font-weight: 600; letter-spacing: 0.06em; text-transform: uppercase; color: {COLORS['text_muted']}; margin-bottom: 0.4rem;">
            {icon_html}{label}
        </div>
        <div style="font-size: 1.6rem; font-weight: 700; color: {value_color}; line-height: 1.15;">
            {value}<span style="font-size: 0.9rem; font-weight: 500; color: {COLORS['text_secondary']}; margin-left: 0.25rem;">{unit}</span>
        </div>
        {delta_html}
    </div>
    """, unsafe_allow_html=True)


def metric_card_with_target(label: str, value: float, target: float, unit: str = "", lower_is_better: bool = True, icon: str = ""):
    on_target = (value <= target) if lower_is_better else (value >= target)
    status_color = COLORS["success"] if on_target else COLORS["danger"]
    status_text = "On target" if on_target else "Above target" if lower_is_better else "Below target"
    pct = min((value / target * 100) if target else 0, 200)
    bar_pct = min(pct, 100)

    st.markdown(f"""
    <div style="
        background-color: {COLORS['bg_card']};
        border: 1px solid {COLORS['border']};
        border-radius: 8px;
        padding: 1.1rem 1.25rem;
    ">
        <div style="font-size: 0.7rem; font-weight: 600; letter-spacing: 0.06em; text-transform: uppercase; color: {COLORS['text_muted']}; margin-bottom: 0.4rem;">
            {"" if not icon else icon + " "}{label}
        </div>
        <div style="display: flex; align-items: baseline; justify-content: space-between;">
            <div style="font-size: 1.6rem; font-weight: 700; color: {COLORS['text_primary']};">
                {value:.1f}<span style="font-size: 0.85rem; color: {COLORS['text_secondary']}; margin-left: 0.2rem;">{unit}</span>
            </div>
            <div style="font-size: 0.72rem; color: {status_color}; font-weight: 600;">{status_text}</div>
        </div>
        <div style="margin-top: 0.6rem;">
            <div style="display: flex; justify-content: space-between; margin-bottom: 0.2rem;">
                <span style="font-size: 0.7rem; color: {COLORS['text_muted']};">Target: {target}{unit}</span>
                <span style="font-size: 0.7rem; color: {COLORS['text_muted']};">{pct:.0f}%</span>
            </div>
            <div style="background-color: {COLORS['border']}; border-radius: 999px; height: 4px;">
                <div style="background-color: {status_color}; width: {bar_pct}%; height: 4px; border-radius: 999px; transition: width 0.3s ease;"></div>
            </div>
        </div>
    </div>
    """, unsafe_allow_html=True)


def kpi_row(metrics: list):
    cols = st.columns(len(metrics))
    for col, m in zip(cols, metrics):
        with col:
            metric_card(
                label=m.get("label", ""),
                value=m.get("value", "—"),
                unit=m.get("unit", ""),
                delta=m.get("delta"),
                delta_label=m.get("delta_label", ""),
                color=m.get("color"),
                icon=m.get("icon", ""),
            )


def sla_card(label: str, current: float, target: float, unit: str = "h", icon: str = "", lower_is_better: bool = True):
    with st.container():
        metric_card_with_target(label, current, target, unit, lower_is_better, icon)


def score_card(label: str, score: float, max_score: float = 100, color_thresholds: dict = None, icon: str = ""):
    thresholds = color_thresholds or {
        80: COLORS["success"],
        60: COLORS["warning"],
        0: COLORS["danger"],
    }
    bar_color = COLORS["danger"]
    for threshold in sorted(thresholds.keys()):
        if score >= threshold:
            bar_color = thresholds[threshold]

    pct = min((score / max_score) * 100, 100) if max_score else 0

    st.markdown(f"""
    <div style="
        background-color: {COLORS['bg_card']};
        border: 1px solid {COLORS['border']};
        border-radius: 8px;
        padding: 1.1rem 1.25rem;
    ">
        <div style="font-size: 0.7rem; font-weight: 600; letter-spacing: 0.06em; text-transform: uppercase; color: {COLORS['text_muted']}; margin-bottom: 0.4rem;">
            {"" if not icon else icon + " "}{label}
        </div>
        <div style="font-size: 1.6rem; font-weight: 700; color: {bar_color}; margin-bottom: 0.5rem;">{score:.1f}</div>
        <div style="background-color: {COLORS['border']}; border-radius: 999px; height: 6px;">
            <div style="background-color: {bar_color}; width: {pct:.1f}%; height: 6px; border-radius: 999px;"></div>
        </div>
        <div style="font-size: 0.7rem; color: {COLORS['text_muted']}; margin-top: 0.3rem; text-align: right;">/ {max_score}</div>
    </div>
    """, unsafe_allow_html=True)