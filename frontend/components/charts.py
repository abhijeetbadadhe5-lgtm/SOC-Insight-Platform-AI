import plotly.graph_objects as go
import plotly.express as px
import streamlit as st
from frontend.components.theme import COLORS, SEVERITY_COLORS, STATUS_COLORS

PLOTLY_LAYOUT = dict(
    paper_bgcolor="rgba(0,0,0,0)",
    plot_bgcolor="rgba(0,0,0,0)",
    font=dict(family="Inter, sans-serif", color=COLORS["text_secondary"], size=12),
    margin=dict(l=10, r=10, t=30, b=10),
    legend=dict(
        bgcolor="rgba(0,0,0,0)",
        bordercolor=COLORS["border"],
        borderwidth=1,
        font=dict(color=COLORS["text_secondary"], size=11),
    ),
    xaxis=dict(
        gridcolor=COLORS["border"],
        linecolor=COLORS["border"],
        tickfont=dict(color=COLORS["text_muted"], size=11),
        title_font=dict(color=COLORS["text_secondary"]),
    ),
    yaxis=dict(
        gridcolor=COLORS["border"],
        linecolor=COLORS["border"],
        tickfont=dict(color=COLORS["text_muted"], size=11),
        title_font=dict(color=COLORS["text_secondary"]),
    ),
)


def _base_fig(height: int = 320) -> go.Figure:
    fig = go.Figure()
    fig.update_layout(height=height, **PLOTLY_LAYOUT)
    return fig


def severity_pie_chart(data: dict, height: int = 320) -> go.Figure:
    labels = data.get("labels", [])
    values = data.get("values", [])
    colors = data.get("colors", [SEVERITY_COLORS.get(l, COLORS["accent_blue"]) for l in labels])

    fig = go.Figure(go.Pie(
        labels=[l.upper() for l in labels],
        values=values,
        marker=dict(colors=colors, line=dict(color=COLORS["bg_primary"], width=2)),
        hole=0.55,
        textinfo="label+percent",
        textfont=dict(size=11, color=COLORS["text_primary"]),
        hovertemplate="<b>%{label}</b><br>Count: %{value}<br>Share: %{percent}<extra></extra>",
    ))
    fig.update_layout(
        height=height,
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        margin=dict(l=10, r=10, t=30, b=10),
        font=dict(family="Inter, sans-serif", color=COLORS["text_secondary"]),
        showlegend=True,
        legend=dict(bgcolor="rgba(0,0,0,0)", font=dict(color=COLORS["text_secondary"], size=11)),
    )
    return fig


def incidents_line_chart(data: dict, title: str = "Incidents Over Time", height: int = 320) -> go.Figure:
    fig = _base_fig(height)
    labels = [str(l)[:7] for l in data.get("labels", [])]
    fig.add_trace(go.Scatter(
        x=labels,
        y=data.get("values", []),
        mode="lines+markers",
        line=dict(color=COLORS["accent_blue"], width=2.5),
        marker=dict(color=COLORS["accent_blue"], size=5),
        fill="tozeroy",
        fillcolor="rgba(59,130,246,0.08)",
        hovertemplate="%{x}<br><b>%{y} incidents</b><extra></extra>",
    ))
    fig.update_layout(title=dict(text=title, font=dict(color=COLORS["text_primary"], size=13), x=0))
    return fig


def severity_trend_chart(data: dict, height: int = 360) -> go.Figure:
    fig = _base_fig(height)
    for ds in data.get("datasets", []):
        fig.add_trace(go.Scatter(
            x=data.get("labels", []),
            y=ds["data"],
            name=ds["label"],
            mode="lines+markers",
            line=dict(color=ds["color"], width=2),
            marker=dict(size=4),
            hovertemplate=f"{ds['label']}: %{{y}}<extra></extra>",
        ))
    fig.update_layout(title=dict(text="Severity Trend", font=dict(color=COLORS["text_primary"], size=13), x=0))
    return fig


def attack_category_bar(data: dict, height: int = 340) -> go.Figure:
    fig = _base_fig(height)
    fig.add_trace(go.Bar(
        x=data.get("values", []),
        y=data.get("labels", []),
        orientation="h",
        marker=dict(color=data.get("colors", [COLORS["accent_blue"]]), opacity=0.9),
        hovertemplate="%{y}<br><b>%{x} incidents</b><extra></extra>",
    ))
    fig.update_layout(
        title=dict(text="Top Attack Categories", font=dict(color=COLORS["text_primary"], size=13), x=0),
        yaxis=dict(autorange="reversed", tickfont=dict(size=11, color=COLORS["text_secondary"])),
        bargap=0.3,
    )
    return fig


def source_tool_bar(data: dict, height: int = 300) -> go.Figure:
    fig = _base_fig(height)
    fig.add_trace(go.Bar(
        x=data.get("labels", []),
        y=data.get("values", []),
        marker=dict(color=data.get("colors", [COLORS["cyan"]]), opacity=0.9),
        hovertemplate="%{x}<br><b>%{y} incidents</b><extra></extra>",
    ))
    fig.update_layout(
        title=dict(text="Incidents by Source Tool", font=dict(color=COLORS["text_primary"], size=13), x=0),
        bargap=0.3,
    )
    return fig


def mttd_mttr_gauge(value: float, target: float, label: str, height: int = 220) -> go.Figure:
    on_target = value <= target
    bar_color = COLORS["success"] if on_target else COLORS["danger"]
    max_val = max(value, target) * 1.5

    fig = go.Figure(go.Indicator(
        mode="gauge+number+delta",
        value=value,
        delta=dict(reference=target, valueformat=".1f", suffix="h"),
        title=dict(text=label, font=dict(color=COLORS["text_secondary"], size=12)),
        number=dict(suffix="h", font=dict(color=COLORS["text_primary"], size=28)),
        gauge=dict(
            axis=dict(range=[0, max_val], tickcolor=COLORS["text_muted"], tickfont=dict(size=10)),
            bar=dict(color=bar_color, thickness=0.6),
            bgcolor=COLORS["bg_card"],
            bordercolor=COLORS["border"],
            steps=[dict(range=[0, target], color="rgba(34,197,94,0.1)")],
            threshold=dict(line=dict(color=COLORS["warning"], width=2), thickness=0.8, value=target),
        ),
    ))
    fig.update_layout(
        height=height,
        paper_bgcolor="rgba(0,0,0,0)",
        font=dict(family="Inter, sans-serif", color=COLORS["text_secondary"]),
        margin=dict(l=20, r=20, t=50, b=10),
    )
    return fig


def false_positive_trend(data: dict, height: int = 300) -> go.Figure:
    fig = _base_fig(height)
    target = data.get("fp_target", 15)
    labels = data.get("labels", [])

    fig.add_trace(go.Scatter(
        x=labels,
        y=data.get("fp_rates", []),
        mode="lines+markers",
        name="FP Rate %",
        line=dict(color=COLORS["purple"], width=2.5),
        marker=dict(size=5),
        hovertemplate="%{x}<br>FP Rate: <b>%{y:.1f}%</b><extra></extra>",
    ))
    fig.add_hline(
        y=target,
        line_dash="dash",
        line_color=COLORS["warning"],
        annotation_text=f"Target {target}%",
        annotation_font_color=COLORS["warning"],
        annotation_font_size=11,
    )
    fig.update_layout(title=dict(text="False Positive Rate Trend", font=dict(color=COLORS["text_primary"], size=13), x=0))
    return fig


def analyst_performance_bar(data: dict, height: int = 340) -> go.Figure:
    fig = _base_fig(height)
    analysts = data.get("analyst_names", [])
    fig.add_trace(go.Bar(name="Assigned", x=analysts, y=data.get("total_assigned", []), marker_color=COLORS["accent_blue"], opacity=0.85))
    fig.add_trace(go.Bar(name="Resolved", x=analysts, y=data.get("resolved", []), marker_color=COLORS["success"], opacity=0.85))
    fig.update_layout(
        title=dict(text="Analyst Workload", font=dict(color=COLORS["text_primary"], size=13), x=0),
        barmode="group",
        bargap=0.2,
        bargroupgap=0.05,
    )
    return fig


def risk_score_histogram(data: dict, height: int = 280) -> go.Figure:
    fig = _base_fig(height)
    fig.add_trace(go.Bar(
        x=data.get("labels", []),
        y=data.get("values", []),
        marker=dict(color=COLORS["high"], opacity=0.8),
        hovertemplate="Risk %{x}<br><b>%{y} incidents</b><extra></extra>",
    ))
    fig.update_layout(
        title=dict(text="Risk Score Distribution", font=dict(color=COLORS["text_primary"], size=13), x=0),
        bargap=0.1,
    )
    return fig


def geo_bar_chart(data: list, height: int = 300) -> go.Figure:
    data_sorted = sorted(data, key=lambda x: x["count"], reverse=True)[:15]
    fig = _base_fig(height)
    fig.add_trace(go.Bar(
        x=[d["count"] for d in data_sorted],
        y=[d["country"] for d in data_sorted],
        orientation="h",
        marker=dict(color=COLORS["cyan"], opacity=0.85),
        hovertemplate="%{y}<br><b>%{x} incidents</b><extra></extra>",
    ))
    fig.update_layout(
        title=dict(text="Incidents by Country", font=dict(color=COLORS["text_primary"], size=13), x=0),
        yaxis=dict(autorange="reversed"),
        bargap=0.3,
    )
    return fig


def render_chart(fig: go.Figure, key: str = None, use_container_width: bool = True):
    st.plotly_chart(fig, use_container_width=use_container_width, key=key, config={"displayModeBar": False})