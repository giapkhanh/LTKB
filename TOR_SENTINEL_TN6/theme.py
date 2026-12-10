import streamlit as st

def apply():
    st.markdown("""
    <style>
    :root { --ink:#e8eef8; --muted:#8fa1bb; --panel:#111d30; --line:#243650; --cyan:#45d6e8; --green:#3ddc97; --red:#ff647c; --amber:#ffc857; }
    html, body, [class*="css"] { font-family:'Manrope',sans-serif; }
    .stApp { background: radial-gradient(circle at 10% 0%, #132b46 0, #0a1424 38%, #08111e 100%); color:var(--ink); }
    .block-container { padding-top:1.6rem; padding-bottom:3rem; max-width:1500px; }
    [data-testid="stSidebar"] { background:linear-gradient(180deg,#0e1b2d,#0a1422); border-right:1px solid #20334d; }
    [data-testid="stMetric"] { background:linear-gradient(145deg,rgba(22,40,63,.96),rgba(14,27,44,.96)); border:1px solid #29415f; padding:16px 18px; border-radius:15px; box-shadow:0 8px 24px #0002; }
    [data-testid="stMetricLabel"] { color:#91a7c2 !important; font-weight:700; }
    [data-testid="stMetricValue"] { color:#f0f6ff !important; }
    [data-testid="stMetricDelta"] { font-family:'DM Mono',monospace; }
    .stButton>button, .stDownloadButton>button { border-radius:10px; border:1px solid #315273; font-weight:800; min-height:2.65rem; }
    .stButton>button[kind="primary"] { background:linear-gradient(90deg,#087f9b,#13a7b7); border:0; }
    .stTabs [data-baseweb="tab-list"] { gap:8px; background:#0d1b2c; padding:8px; border:1px solid #203650; border-radius:13px; }
    .stTabs [data-baseweb="tab"] { border-radius:9px; color:#a9bad0; font-weight:800; }
    .stTabs [aria-selected="true"] { background:#17334d; color:#56deea !important; }
    hr { border-color:#263a54; }
    .hero { padding:25px 28px; border:1px solid #29415d; border-radius:20px; background:linear-gradient(115deg,rgba(17,43,67,.96),rgba(14,27,46,.88)); margin-bottom:20px; position:relative; overflow:hidden; }
    .hero:after { content:'◉'; position:absolute; right:34px; top:-45px; font-size:180px; color:#2bd0df12; }
    .eyebrow { color:#52d9e8; letter-spacing:2.5px; font:500 11px 'DM Mono',monospace; }
    .hero h1 { margin:8px 0 4px; font-size:31px; letter-spacing:-1px; color:#f4f8ff; }
    .hero p { color:#9eb1c9; margin:0; max-width:760px; }
    .section-title { color:#eaf2ff; font-size:19px; font-weight:800; margin:6px 0 4px; }
    .section-sub { color:#8fa3bd; font-size:13px; margin-bottom:14px; }
    .panel { background:linear-gradient(145deg,#13243a,#101c2e); border:1px solid #2a405b; border-radius:15px; padding:17px 19px; }
    .status { display:inline-block; border-radius:999px; padding:5px 11px; font:700 11px 'DM Mono',monospace; letter-spacing:.7px; }
    .status-green { color:#62edb0; background:#123d34; border:1px solid #237c63; }
    .status-red { color:#ff8798; background:#451f31; border:1px solid #873c55; }
    .status-amber { color:#ffd77d; background:#46371c; border:1px solid #80632a; }
    .small-muted { color:#8fa3bd; font-size:12px; }
    .kv { color:#90a5bf; font-size:12px; }
    .big-ip { font:500 22px 'DM Mono',monospace; color:#f0f7ff; }
    div[data-testid="stDataFrame"] { border:1px solid #263c57; border-radius:12px; overflow:hidden; }
    code { color:#62dce8 !important; }
    </style>
    """, unsafe_allow_html=True)
