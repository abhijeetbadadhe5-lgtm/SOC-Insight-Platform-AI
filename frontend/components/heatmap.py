import plotly.graph_objects as go
import streamlit as st
from frontend.components.theme import COLORS

HEATMAP_COLORSCALE = [
    [0.0,  "#0B0F1A"],
    [0.15, "#0F1E3D"],
    [0.35, "#1D4ED8"],
    [0.6,  "#2563EB"],
    [0.8,  "#60A5FA"],
    [1.0,  "#BFDBFE"],
]

SEVERITY_COLORSCALE = [
    [0.0, "#0B0F1A"],
    [0.2, "#0F2D1A"],
    [0.4, "#2D2200"],
    [0.7, "#2D1500"],
    [1.0, "#2D0F0F"],
]


def temporal_heatmap_chart(data: dict, height: int = 340) -> go.Figure:
    days = data.get("days", [])
    hours = data.get("hours", [])
    cells = data.get("cells", [])

    matrix = [[0] * 24 for _ in range(7)]
    for cell in cells:
        matrix[cell["day_index"]][cell["hour"]] = cell["count"]

    fig = go.Figure(go.Heatmap(
        z=matrix,
        x=hours,
        y=days,
        colorscale=HEATMAP_COLORSCALE,
        showscale=True,
        hovertemplate="<b>%{y}</b> at %{x}<br>Incidents: <b>%{z}</b><extra></extra>",
        colorbar=dict(
            thickness=10,
            tickfont=dict(color=COLORS["text_muted"], size=10),
            bgcolor="rgba(0,0,0,0)",
            bordercolor=COLORS["border"],
        ),
    ))

    fig.update_layout(
        height=height,
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font=dict(family="Inter, sans-serif", color=COLORS["text_secondary"]),
        margin=dict(l=10, r=10, t=30, b=10),
        title=dict(text="Incident Activity Heatmap (Day × Hour)", font=dict(color=COLORS["text_primary"], size=13), x=0),
        xaxis=dict(tickfont=dict(size=9, color=COLORS["text_muted"]), side="bottom"),
        yaxis=dict(tickfont=dict(size=11, color=COLORS["text_secondary"])),
    )
    return fig


def mitre_heatmap_table(data: dict):
    tactics = data.get("tactics", [])
    if not tactics:
        st.info("No MITRE ATT&CK data available.")
        return

    total = data.get("total_incidents", 0)
    covered = len(data.get("covered_tactics", []))

    c1, c2, c3 = st.columns(3)
    with c1:
        st.markdown(f'<div style="font-size:0.75rem;color:{COLORS["text_muted"]};">TOTAL INCIDENTS</div><div style="font-size:1.4rem;font-weight:700;color:{COLORS["text_primary"]};">{total}</div>', unsafe_allow_html=True)
    with c2:
        st.markdown(f'<div style="font-size:0.75rem;color:{COLORS["text_muted"]};">TACTICS COVERED</div><div style="font-size:1.4rem;font-weight:700;color:{COLORS["accent_blue"]};">{covered}</div>', unsafe_allow_html=True)
    with c3:
        st.markdown(f'<div style="font-size:0.75rem;color:{COLORS["text_muted"]};">TOTAL TACTICS</div><div style="font-size:1.4rem;font-weight:700;color:{COLORS["text_secondary"]};">14</div>', unsafe_allow_html=True)

    st.markdown("<br>", unsafe_allow_html=True)

    cols = st.columns(len(tactics) if len(tactics) <= 7 else 7)
    for i, tactic in enumerate(tactics[:14]):
        col = cols[i % len(cols)]
        with col:
            count = tactic["total"]
            color = tactic["color"]
            top_techs = tactic["techniques"][:3]
            tech_html = "".join([
                f'<div style="font-size:0.65rem;color:{COLORS["text_muted"]};margin-top:0.15rem;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">{t["name"][:20]} ({t["count"]})</div>'
                for t in top_techs
            ]) if top_techs else f'<div style="font-size:0.65rem;color:{COLORS["text_muted"]};">No data</div>'

            st.markdown(f"""
            <div style="
                background-color:{color};
                border:1px solid {COLORS['border']};
                border-radius:6px;
                padding:0.6rem;
                margin-bottom:0.5rem;
                min-height:90px;
            ">
                <div style="font-size:0.65rem;font-weight:700;color:{COLORS['text_primary']};text-transform:uppercase;letter-spacing:0.04em;margin-bottom:0.2rem;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">{tactic['tactic']}</div>
                <div style="font-size:1.1rem;font-weight:700;color:{COLORS['text_primary']};">{count}</div>
                {tech_html}
            </div>
            """, unsafe_allow_html=True)


def severity_source_heatmap(data: dict, height: int = 320) -> go.Figure:
    sources = data.get("sources", [])
    severities = data.get("severities", [])
    cells = data.get("cells", [])

    matrix = {s: [0] * len(severities) for s in sources}
    for cell in cells:
        if cell["source"] in matrix and cell["severity"] in severities:
            idx = severities.index(cell["severity"])
            matrix[cell["source"]][idx] = cell["count"]

    z = [matrix[s] for s in sources]

    fig = go.Figure(go.Heatmap(
        z=z,
        x=[sev.upper() for sev in severities],
        y=sources,
        colorscale=SEVERITY_COLORSCALE,
        showscale=True,
        hovertemplate="<b>%{y}</b><br>%{x}<br>Count: <b>%{z}</b><extra></extra>",
        colorbar=dict(thickness=10, tickfont=dict(color=COLORS["text_muted"], size=10), bgcolor="rgba(0,0,0,0)"),
    ))
    fig.update_layout(
        height=height,
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font=dict(family="Inter, sans-serif", color=COLORS["text_secondary"]),
        margin=dict(l=10, r=10, t=30, b=10),
        title=dict(text="Severity by Source Tool", font=dict(color=COLORS["text_primary"], size=13), x=0),
    )
    return fig


def monthly_severity_heatmap_chart(data: dict, height: int = 280) -> go.Figure:
    months = data.get("months", [])
    severities = data.get("severities", [])
    cells = data.get("cells", [])

    matrix = {sev: [0] * len(months) for sev in severities}
    for cell in cells:
        if cell["severity"] in matrix and cell["month"] in months:
            idx = months.index(cell["month"])
            matrix[cell["severity"]][idx] = cell["count"]

    fig = go.Figure()
    for sev in severities:
        fig.add_trace(go.Heatmap(
            z=[matrix[sev]],
            x=months,
            y=[sev.upper()],
            colorscale=HEATMAP_COLORSCALE,
            showscale=False,
            hovertemplate=f"{sev.upper()} — %{{x}}<br>Count: <b>%{{z}}</b><extra></extra>",
        ))

    fig.update_layout(
        height=height,
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font=dict(family="Inter, sans-serif", color=COLORS["text_secondary"]),
        margin=dict(l=10, r=10, t=30, b=10),
        title=dict(text="Monthly Severity Distribution", font=dict(color=COLORS["text_primary"], size=13), x=0),
    )
    return fig


def render_heatmap(fig: go.Figure, key: str = None):
    st.plotly_chart(fig, use_container_width=True, key=key, config={"displayModeBar": False})