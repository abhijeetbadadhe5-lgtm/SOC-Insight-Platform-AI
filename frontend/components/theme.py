import streamlit as st

COLORS = {
    "bg_primary": "#05070C",
    "bg_secondary": "#0D1117",
    "bg_card": "#151B26",
    "bg_card_hover": "#1B2330",
    "border": "#242C3A",
    "border_accent": "#334155",
    "text_primary": "#F1F5F9",
    "text_secondary": "#94A3B8",
    "text_muted": "#64748B",
    "accent_blue": "#3B82F6",
    "accent_blue_dim": "#1D4ED8",
    "critical": "#EF4444",
    "high": "#F97316",
    "medium": "#EAB308",
    "low": "#22C55E",
    "info": "#3B82F6",
    "success": "#10B981",
    "warning": "#F59E0B",
    "danger": "#EF4444",
    "purple": "#8B5CF6",
    "cyan": "#06B6D4",
}

SEVERITY_COLORS = {
    "critical": COLORS["critical"],
    "high": COLORS["high"],
    "medium": COLORS["medium"],
    "low": COLORS["low"],
    "info": COLORS["info"],
}

STATUS_COLORS = {
    "open": COLORS["critical"],
    "in_progress": COLORS["warning"],
    "resolved": COLORS["success"],
    "closed": COLORS["text_muted"],
    "false_positive": COLORS["purple"],
}


def inject_global_css():
    st.markdown(f"""
    <style>
        @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500&display=swap');

        html, body, [class*="css"] {{
            font-family: 'Inter', sans-serif;
            background: {COLORS['bg_primary']} !important;
            color: {COLORS['text_primary']};
        }}

        body::before {{
            content: "" !important;
            position: fixed !important;
            inset: 0 !important;
            z-index: 0 !important;
            pointer-events: none !important;
            background-image:
                radial-gradient(1px 1px at 4% 8%, rgba(255,255,255,0.9), transparent),
                radial-gradient(1px 1px at 11% 34%, rgba(255,255,255,0.6), transparent),
                radial-gradient(1px 1px at 18% 61%, rgba(255,255,255,0.8), transparent),
                radial-gradient(1px 1px at 25% 15%, rgba(255,255,255,0.55), transparent),
                radial-gradient(1px 1px at 32% 82%, rgba(255,255,255,0.7), transparent),
                radial-gradient(1px 1px at 40% 47%, rgba(255,255,255,0.6), transparent),
                radial-gradient(1px 1px at 47% 8%, rgba(255,255,255,0.85), transparent),
                radial-gradient(1px 1px at 54% 69%, rgba(255,255,255,0.6), transparent),
                radial-gradient(1px 1px at 61% 28%, rgba(255,255,255,0.75), transparent),
                radial-gradient(1px 1px at 68% 91%, rgba(255,255,255,0.55), transparent),
                radial-gradient(1px 1px at 75% 52%, rgba(255,255,255,0.8), transparent),
                radial-gradient(1px 1px at 82% 12%, rgba(255,255,255,0.6), transparent),
                radial-gradient(1px 1px at 89% 73%, rgba(255,255,255,0.85), transparent),
                radial-gradient(1px 1px at 95% 38%, rgba(255,255,255,0.6), transparent),
                radial-gradient(1px 1px at 6% 91%, rgba(255,255,255,0.5), transparent),
                radial-gradient(1px 1px at 14% 5%, rgba(255,255,255,0.5), transparent),
                radial-gradient(1px 1px at 58% 95%, rgba(255,255,255,0.5), transparent),
                radial-gradient(1px 1px at 91% 95%, rgba(255,255,255,0.55), transparent),
                radial-gradient(1.5px 1.5px at 20% 30%, rgba(59,130,246,0.9), transparent),
                radial-gradient(1.5px 1.5px at 78% 22%, rgba(6,182,212,0.85), transparent),
                radial-gradient(1.5px 1.5px at 36% 74%, rgba(139,92,246,0.85), transparent),
                radial-gradient(1.5px 1.5px at 63% 44%, rgba(59,130,246,0.7), transparent),
                radial-gradient(1.5px 1.5px at 88% 58%, rgba(6,182,212,0.7), transparent),
                radial-gradient(1.5px 1.5px at 10% 55%, rgba(139,92,246,0.65), transparent),
                radial-gradient(1.5px 1.5px at 45% 90%, rgba(59,130,246,0.65), transparent);
            background-repeat: no-repeat;
            background-size: 100% 100%;
            animation: starTwinkle 5s ease-in-out infinite alternate;
        }}

        body::after {{
            content: "" !important;
            position: fixed !important;
            top: 50% !important;
            left: 50% !important;
            width: 780px !important;
            height: 780px !important;
            transform: translate(-50%, -50%) !important;
            z-index: 0 !important;
            pointer-events: none !important;
            border-radius: 50% !important;
            background:
                repeating-radial-gradient(
                    circle at center,
                    rgba(59, 130, 246, 0.05) 0px,
                    rgba(59, 130, 246, 0.05) 1px,
                    transparent 1px,
                    transparent 90px
                );
            -webkit-mask-image: radial-gradient(circle at center, black 0%, black 55%, transparent 78%);
            mask-image: radial-gradient(circle at center, black 0%, black 55%, transparent 78%);
            animation: radarSpin 90s linear infinite;
        }}

        [data-testid="stAppViewContainer"]::before {{
            content: "" !important;
            position: fixed !important;
            inset: 0 !important;
            z-index: 0 !important;
            pointer-events: none !important;
            background-image:
                repeating-conic-gradient(
                    from 0deg at 12% 15%,
                    rgba(59, 130, 246, 0.10) 0deg 8deg,
                    transparent 8deg 26deg
                ),
                repeating-conic-gradient(
                    from 25deg at 88% 82%,
                    rgba(6, 182, 212, 0.09) 0deg 7deg,
                    transparent 7deg 24deg
                ),
                repeating-conic-gradient(
                    from 10deg at 90% 12%,
                    rgba(139, 92, 246, 0.08) 0deg 6deg,
                    transparent 6deg 22deg
                );
            background-size: 340px 340px, 300px 300px, 260px 260px;
            background-repeat: no-repeat;
            -webkit-mask-image:
                radial-gradient(circle 220px at 12% 15%, black 0%, transparent 75%),
                radial-gradient(circle 200px at 88% 82%, black 0%, transparent 75%),
                radial-gradient(circle 170px at 90% 12%, black 0%, transparent 75%);
            -webkit-mask-composite: source-over;
            mask-image:
                radial-gradient(circle 220px at 12% 15%, black 0%, transparent 75%),
                radial-gradient(circle 200px at 88% 82%, black 0%, transparent 75%),
                radial-gradient(circle 170px at 90% 12%, black 0%, transparent 75%);
            animation: crystalRotate 120s linear infinite;
        }}

         [data-testid="stAppViewContainer"]::after {{
            content: "" !important;
            position: fixed !important;
            left: 0 !important;
            right: 0 !important;
            bottom: 0 !important;
            height: 340px !important;
            z-index: 0 !important;
            pointer-events: none !important;
            background-image:
                linear-gradient(30deg, rgba(96,165,250,0.16) 12%, transparent 12.5%, transparent 87%, rgba(96,165,250,0.16) 87.5%, rgba(96,165,250,0.16)),
                linear-gradient(150deg, rgba(96,165,250,0.16) 12%, transparent 12.5%, transparent 87%, rgba(96,165,250,0.16) 87.5%, rgba(96,165,250,0.16)),
                linear-gradient(30deg, rgba(96,165,250,0.16) 12%, transparent 12.5%, transparent 87%, rgba(96,165,250,0.16) 87.5%, rgba(96,165,250,0.16)),
                linear-gradient(150deg, rgba(96,165,250,0.16) 12%, transparent 12.5%, transparent 87%, rgba(96,165,250,0.16) 87.5%, rgba(96,165,250,0.16)),
                linear-gradient(60deg, rgba(96,165,250,0.10) 25%, transparent 25.5%, transparent 75%, rgba(96,165,250,0.10) 75%, rgba(96,165,250,0.10)),
                linear-gradient(60deg, rgba(96,165,250,0.10) 25%, transparent 25.5%, transparent 75%, rgba(96,165,250,0.10) 75%, rgba(96,165,250,0.10));
            background-size: 64px 112px;
            background-position: 0 0, 0 0, 32px 56px, 32px 56px, 0 0, 32px 56px;
            -webkit-mask-image: linear-gradient(to top, black 0%, black 8%, transparent 92%);
            mask-image: linear-gradient(to top, black 0%, black 8%, transparent 92%);
        }}

        @keyframes starTwinkle {{
            0%   {{ opacity: 0.7; }}
            100% {{ opacity: 1; }}
        }}

        @keyframes radarSpin {{
            0%   {{ transform: translate(-50%, -50%) rotate(0deg); }}
            100% {{ transform: translate(-50%, -50%) rotate(360deg); }}
        }}

        @keyframes crystalRotate {{
            0%   {{ filter: hue-rotate(0deg); }}
            100% {{ filter: hue-rotate(20deg); }}
        }}

        @media (prefers-reduced-motion: reduce) {{
            body::before, body::after, [data-testid="stAppViewContainer"]::before {{
                animation: none !important;
            }}
        }}

        .stApp,
        [data-testid="stAppViewContainer"],
        [data-testid="stMain"],
        [data-testid="stMainBlockContainer"],
        section.main,
        .main,
        .block-container,
        header[data-testid="stHeader"] {{
            background: transparent !important;
            position: relative !important;
            z-index: 1 !important;
        }}

        section[data-testid="stSidebar"] {{
            background-color: {COLORS['bg_secondary']};
            border-right: 1px solid {COLORS['border']};
        }}

        section[data-testid="stSidebar"] .stMarkdown p,
        section[data-testid="stSidebar"] label {{
            color: {COLORS['text_secondary']};
        }}

        .stButton > button {{
            background-color: {COLORS['accent_blue']};
            color: white;
            border: none;
            border-radius: 6px;
            font-family: 'Inter', sans-serif;
            font-weight: 500;
            font-size: 0.875rem;
            padding: 0.5rem 1.25rem;
            transition: background-color 0.15s ease;
        }}

        .stButton > button:hover {{
            background-color: {COLORS['accent_blue_dim']};
            border: none;
        }}

        .stButton > button:focus {{
            box-shadow: 0 0 0 3px rgba(59, 130, 246, 0.4);
            outline: none;
        }}

        .stTextInput > div > div > input,
        .stSelectbox > div > div,
        .stMultiSelect > div > div,
        .stDateInput > div > div > input,
        .stTextArea > div > div > textarea {{
            background-color: {COLORS['bg_card']};
            color: {COLORS['text_primary']};
            border: 1px solid {COLORS['border']};
            border-radius: 6px;
            font-family: 'Inter', sans-serif;
        }}

        .stTextInput > div > div > input:focus,
        .stTextArea > div > div > textarea:focus {{
            border-color: {COLORS['accent_blue']};
            box-shadow: 0 0 0 2px rgba(59, 130, 246, 0.2);
        }}

        .stDataFrame, .stTable {{
            background-color: {COLORS['bg_card']};
            border: 1px solid {COLORS['border']};
            border-radius: 8px;
        }}

        .stDataFrame thead tr th {{
            background-color: {COLORS['bg_secondary']};
            color: {COLORS['text_secondary']};
            font-size: 0.75rem;
            font-weight: 600;
            letter-spacing: 0.05em;
            text-transform: uppercase;
        }}

        .stDataFrame tbody tr:hover td {{
            background-color: {COLORS['bg_card_hover']};
        }}

        div[data-testid="stMetric"] {{
            background-color: {COLORS['bg_card']};
            border: 1px solid {COLORS['border']};
            border-radius: 8px;
            padding: 1rem 1.25rem;
        }}

        div[data-testid="stMetric"] label {{
            color: {COLORS['text_secondary']};
            font-size: 0.75rem;
            font-weight: 600;
            letter-spacing: 0.05em;
            text-transform: uppercase;
        }}

        div[data-testid="stMetric"] div[data-testid="stMetricValue"] {{
            color: {COLORS['text_primary']};
            font-size: 1.75rem;
            font-weight: 700;
        }}

        .stTabs [data-baseweb="tab-list"] {{
            background-color: {COLORS['bg_secondary']};
            border-bottom: 1px solid {COLORS['border']};
            gap: 0;
        }}

        .stTabs [data-baseweb="tab"] {{
            background-color: transparent;
            color: {COLORS['text_secondary']};
            font-family: 'Inter', sans-serif;
            font-size: 0.875rem;
            font-weight: 500;
            padding: 0.75rem 1.25rem;
            border-bottom: 2px solid transparent;
        }}

        .stTabs [aria-selected="true"] {{
            color: {COLORS['accent_blue']};
            border-bottom: 2px solid {COLORS['accent_blue']};
            background-color: transparent;
        }}

        .stAlert {{
            border-radius: 8px;
            border: none;
        }}

        .stExpander {{
            background-color: {COLORS['bg_card']};
            border: 1px solid {COLORS['border']};
            border-radius: 8px;
        }}

        .stExpander summary {{
            color: {COLORS['text_primary']};
            font-weight: 500;
        }}

        div[data-testid="stFileUploader"] {{
            background-color: {COLORS['bg_card']};
            border: 2px dashed {COLORS['border_accent']};
            border-radius: 8px;
        }}

        div[data-testid="stFileUploader"]:hover {{
            border-color: {COLORS['accent_blue']};
        }}

        .stProgress > div > div > div > div {{
            background-color: {COLORS['accent_blue']};
        }}

        hr {{
            border-color: {COLORS['border']};
        }}

        h1, h2, h3, h4, h5, h6 {{
            color: {COLORS['text_primary']};
            font-family: 'Inter', sans-serif;
        }}

        code, pre {{
            font-family: 'JetBrains Mono', monospace;
            background-color: {COLORS['bg_card']};
            border: 1px solid {COLORS['border']};
            border-radius: 4px;
        }}

        ::-webkit-scrollbar {{ width: 6px; height: 6px; }}
        ::-webkit-scrollbar-track {{ background: {COLORS['bg_secondary']}; }}
        ::-webkit-scrollbar-thumb {{ background: {COLORS['border_accent']}; border-radius: 3px; }}
        ::-webkit-scrollbar-thumb:hover {{ background: {COLORS['text_muted']}; }}

        .soc-card {{
            background-color: {COLORS['bg_card']};
            border: 1px solid {COLORS['border']};
            border-radius: 8px;
            padding: 1.25rem;
            margin-bottom: 0.75rem;
        }}

        .soc-card:hover {{ border-color: {COLORS['border_accent']}; }}

        .soc-page-header {{
            border-bottom: 1px solid {COLORS['border']};
            padding-bottom: 1rem;
            margin-bottom: 1.5rem;
        }}

        .soc-page-title {{
            font-size: 1.5rem;
            font-weight: 700;
            color: {COLORS['text_primary']};
            margin: 0;
        }}

        .soc-page-subtitle {{
            font-size: 0.875rem;
            color: {COLORS['text_secondary']};
            margin-top: 0.25rem;
        }}

        .soc-label {{
            font-size: 0.75rem;
            font-weight: 600;
            letter-spacing: 0.05em;
            text-transform: uppercase;
            color: {COLORS['text_muted']};
        }}

        .soc-value {{
            font-size: 1rem;
            font-weight: 500;
            color: {COLORS['text_primary']};
        }}

        .soc-mono {{
            font-family: 'JetBrains Mono', monospace;
            font-size: 0.8rem;
            color: {COLORS['cyan']};
        }}

        .stRadio > label {{ color: {COLORS['text_secondary']}; }}
        .stCheckbox > label {{ color: {COLORS['text_secondary']}; }}
        div[data-testid="stSidebarNav"] {{ padding-top: 0; }}
    </style>
    """, unsafe_allow_html=True)


def page_header(title: str, subtitle: str = "", icon: str = ""):
    display = f"{icon} {title}" if icon else title
    st.markdown(f"""
    <div class="soc-page-header">
        <div class="soc-page-title">{display}</div>
        {"<div class='soc-page-subtitle'>" + subtitle + "</div>" if subtitle else ""}
    </div>
    """, unsafe_allow_html=True)


def card(content_html: str, extra_class: str = ""):
    st.markdown(f'<div class="soc-card {extra_class}">{content_html}</div>', unsafe_allow_html=True)


def severity_color(severity: str) -> str:
    return SEVERITY_COLORS.get(severity.lower(), COLORS["text_muted"])


def status_color(status: str) -> str:
    return STATUS_COLORS.get(status.lower(), COLORS["text_muted"])


def configure_page(title: str, icon: str = "🛡️", layout: str = "wide"):
    st.set_page_config(
        page_title=f"{title} | SOC Insight AI",
        page_icon=icon,
        layout=layout,
        initial_sidebar_state="expanded",
        menu_items={
            "Get Help": None,
            "Report a bug": None,
            "About": "SOC Insight AI — Enterprise Security Operations Platform",
        },
    )
    inject_global_css()