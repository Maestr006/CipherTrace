# =============================================================
# dashboard.py — cipherTrace Live Detection Dashboard
# =============================================================

import streamlit as st
import pandas as pd
import plotly.graph_objects as go
from plotly.subplots import make_subplots
from datetime import datetime
import os
import time
import requests

# =============================================================
# 🔹 CONFIG
# =============================================================

PREDICTIONS_FILE = "../detector/predictions.csv"
LATEST_FILE      = "../detector/latest_prediction.txt"
REFRESH_INTERVAL = 10
MAX_TABLE_ROWS   = 50
MAX_CHART_ROWS   = 297

ATTACK_COLORS = {
    "Normal":              "#22c55e",
    "Brute Force":         "#f97316",
    "DDoS":                "#ef4444",
    "Malware":             "#a855f7",
    "Phishing":            "#eab308",
    "Insider Threat":      "#06b6d4",
    "Reconnaissance":      "#ec4899",
    "Low and Slow Attack": "#64748b",
    "Data Exfiltration":   "#ff6b6b",
    "Unknown Anomaly":     "#94a3b8",
}

SEVERITY = {
    "Normal": 0, "Unknown Anomaly": 1,
    "Reconnaissance": 2, "Insider Threat": 2, "Low and Slow Attack": 2,
    "Phishing": 3, "Brute Force": 3, "Data Exfiltration": 4,
    "Malware": 4, "DDoS": 5,
}

# =============================================================
# 🔹 PAGE CONFIG
# =============================================================

st.set_page_config(
    page_title="cipherTrace",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="collapsed",
)

# =============================================================
# 🔹 CSS
# =============================================================

st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Share+Tech+Mono&family=Rajdhani:wght@400;500;600;700&display=swap');

html, body, [class*="css"] {
    background-color: #060a10 !important;
    color: #c9d8e8 !important;
    font-family: 'Rajdhani', sans-serif !important;
}
.main .block-container { padding: 1.5rem 2rem; max-width: 1400px; }
#MainMenu, footer, header { visibility: hidden; }

.cyberguard-header {
    display: flex; align-items: center;
    justify-content: space-between;
    border-bottom: 1px solid #1e3a5f;
    padding-bottom: 1rem; margin-bottom: 1.5rem;
}
.cyberguard-title {
    font-family: 'Share Tech Mono', monospace;
    font-size: 1.6rem; color: #38bdf8;
    letter-spacing: 0.15em; text-transform: uppercase; margin: 0;
}
.cyberguard-subtitle {
    font-size: 0.75rem; color: #4a7a9b;
    letter-spacing: 0.2em; text-transform: uppercase;
    font-family: 'Share Tech Mono', monospace;
}
.metric-card {
    background: #0a1628; border: 1px solid #1e3a5f;
    border-radius: 6px; padding: 1.2rem 1.4rem;
    position: relative; overflow: hidden;
}
.metric-card::before {
    content:''; position:absolute; top:0; left:0;
    width:3px; height:100%; background:var(--accent);
}
.metric-label {
    font-family:'Share Tech Mono',monospace; font-size:0.65rem;
    color:#4a7a9b; letter-spacing:0.2em; text-transform:uppercase; margin-bottom:0.3rem;
}
.metric-value {
    font-family:'Share Tech Mono',monospace; font-size:2rem;
    font-weight:700; color:var(--accent); line-height:1;
}
.metric-sub { font-size:0.75rem; color:#4a7a9b; margin-top:0.3rem; }

.alert-banner {
    border-radius:6px; padding:1rem 1.4rem; margin-bottom:1.5rem;
    border-left:4px solid var(--alert-color);
    background:var(--alert-bg);
    display:flex; align-items:center; gap:12px;
    font-family:'Share Tech Mono',monospace; font-size:0.9rem;
}
.section-header {
    font-family:'Share Tech Mono',monospace; font-size:0.7rem;
    color:#4a7a9b; letter-spacing:0.25em; text-transform:uppercase;
    border-bottom:1px solid #0f2030;
    padding-bottom:0.5rem; margin-bottom:1rem; margin-top:1.5rem;
}
.no-data {
    text-align:center; padding:3rem;
    font-family:'Share Tech Mono',monospace;
    color:#1e3a5f; font-size:0.9rem;
}
.timestamp {
    font-family:'Share Tech Mono',monospace;
    font-size:0.7rem; color:#4a7a9b; text-align:right; margin-top:1.5rem;
}
.technique-card {
    background: #0a1628; border: 1px solid #1e3a5f;
    border-left: 3px solid #f97316;
    border-radius: 4px; padding: 0.7rem 1rem;
    margin-bottom: 0.5rem;
}
.technique-id   { font-family:'Share Tech Mono',monospace; color:#f97316; font-weight:700; font-size:0.78rem; }
.technique-name { color:#c9d8e8; font-size:0.85rem; margin-top:3px; }
.technique-mit  { color:#4a7a9b; font-size:0.75rem; margin-top:4px; }
.report-box {
    background: #0a1628; border: 1px solid #1e3a5f;
    border-radius: 6px; padding: 1.2rem;
    font-size: 0.88rem; line-height: 1.7;
    color: #c9d8e8; white-space: pre-wrap;
    max-height: 500px; overflow-y: auto;
}
.ai-generate-btn > button {
    background: linear-gradient(135deg, #1e3a5f, #0f2030) !important;
    border: 1px solid #38bdf8 !important;
    color: #38bdf8 !important;
    font-family: 'Share Tech Mono', monospace !important;
    font-size: 0.85rem !important;
    letter-spacing: 0.1em !important;
    padding: 0.6rem 2rem !important;
    border-radius: 4px !important;
    box-shadow: 0 0 14px rgba(56,189,248,0.2) !important;
    transition: all 0.2s !important;
}
.ai-generate-btn > button:hover {
    background: linear-gradient(135deg, #38bdf8, #0284c7) !important;
    color: #060a10 !important;
    box-shadow: 0 0 24px rgba(56,189,248,0.5) !important;
}
</style>
""", unsafe_allow_html=True)

# =============================================================
# 🔹 HELPERS
# =============================================================

def load_predictions():
    if not os.path.exists(PREDICTIONS_FILE):
        return None
    try:
        df = pd.read_csv(PREDICTIONS_FILE)
        return df.tail(MAX_CHART_ROWS).reset_index(drop=True) if not df.empty else None
    except Exception:
        return None

def load_latest_attack():
    if not os.path.exists(LATEST_FILE):
        return "Normal"
    try:
        with open(LATEST_FILE) as f:
            return f.read().strip()
    except Exception:
        return "Normal"

def attack_color(attack):
    return ATTACK_COLORS.get(attack, "#94a3b8")

def render_alert(attack):
    if attack == "Normal":
        return
    sev   = SEVERITY.get(attack, 1)
    color = attack_color(attack)
    icon, label, bg = ("🚨","CRITICAL THREAT","rgba(239,68,68,0.08)") if sev >= 4 else \
                      ("⚠️","HIGH ALERT","rgba(249,115,22,0.08)") if sev == 3 else \
                      ("🔍","ANOMALY DETECTED","rgba(234,179,8,0.08)")
    st.markdown(f"""
    <div class="alert-banner" style="--alert-color:{color};--alert-bg:{bg};">
        <span style="font-size:1.4rem">{icon}</span>
        <div>
            <div style="color:{color};font-size:0.72rem;letter-spacing:0.2em;">{label}</div>
            <div style="color:#c9d8e8;font-size:1rem;margin-top:2px;">{attack} activity detected</div>
        </div>
    </div>
    """, unsafe_allow_html=True)

# =============================================================
# 🔹 LOAD DATA
# =============================================================

df            = load_predictions()
latest_attack = load_latest_attack()

# =============================================================
# 🔹 HEADER
# =============================================================

st.markdown("""
<div class="cyberguard-header">
    <div>
        <div class="cyberguard-title">🛡️ &nbsp;cipherTrace</div>
        <div class="cyberguard-subtitle">Real-Time Anomaly Detection Pipeline</div>
    </div>
</div>
""", unsafe_allow_html=True)

render_alert(latest_attack)

# =============================================================
# 🔹 METRICS
# =============================================================

if df is not None:
    total_rows      = len(df)
    total_anomalies = int(df["final_prediction"].sum()) if "final_prediction" in df.columns else 0
    anomaly_pct     = round((total_anomalies / total_rows) * 100, 1) if total_rows else 0
    avg_mse         = round(df["anomaly_score"].mean(), 5) if "anomaly_score" in df.columns else 0
else:
    total_rows = total_anomalies = anomaly_pct = avg_mse = 0

c1, c2, c3, c4 = st.columns(4)

with c1:
    ac = attack_color(latest_attack)
    st.markdown(f"""<div class="metric-card" style="--accent:{ac};">
        <div class="metric-label">Latest Attack</div>
        <div class="metric-value" style="font-size:1.2rem;margin-top:6px;">{latest_attack}</div>
        <div class="metric-sub">Most recent classification</div>
    </div>""", unsafe_allow_html=True)

with c2:
    ac = "#ef4444" if total_anomalies > 0 else "#22c55e"
    st.markdown(f"""<div class="metric-card" style="--accent:{ac};">
        <div class="metric-label">Anomalies Detected</div>
        <div class="metric-value">{total_anomalies}</div>
        <div class="metric-sub">of {total_rows} rows analysed</div>
    </div>""", unsafe_allow_html=True)

with c3:
    ac = "#ef4444" if anomaly_pct > 30 else "#eab308" if anomaly_pct > 10 else "#22c55e"
    st.markdown(f"""<div class="metric-card" style="--accent:{ac};">
        <div class="metric-label">Anomaly Rate</div>
        <div class="metric-value">{anomaly_pct}%</div>
        <div class="metric-sub">of current window</div>
    </div>""", unsafe_allow_html=True)

with c4:
    st.markdown(f"""<div class="metric-card" style="--accent:#38bdf8;">
        <div class="metric-label">Avg MSE Score</div>
        <div class="metric-value" style="font-size:1.5rem;margin-top:6px;">{avg_mse}</div>
        <div class="metric-sub">LSTM reconstruction error</div>
    </div>""", unsafe_allow_html=True)

# =============================================================
# 🔹 CHARTS
# =============================================================

st.markdown('<div class="section-header">— Detection Overview</div>', unsafe_allow_html=True)

PLOT_BG  = "#060a10"
PAPER_BG = "#0a1628"
GRID_CLR = "#0f2030"
FONT_CLR = "#4a7a9b"
FONT_FAM = "Share Tech Mono"

if df is not None and "final_prediction" in df.columns:

    left_col, right_col = st.columns([2, 1])

    with left_col:
        x      = list(range(len(df)))
        labels = df.get("attack_type", pd.Series(["Unknown"] * len(df)))
        colors = [attack_color(a) for a in labels]

        fig = make_subplots(
            rows=2, cols=1, shared_xaxes=True,
            vertical_spacing=0.06,
            subplot_titles=("Anomaly Flag Over Time", "LSTM Reconstruction Error (MSE)"),
            row_heights=[0.4, 0.6],
        )
        fig.add_trace(go.Bar(
            x=x, y=df["final_prediction"],
            marker_color=colors, name="Flag", showlegend=False,
        ), row=1, col=1)

        if "anomaly_score" in df.columns:
            fig.add_trace(go.Scatter(
                x=x, y=df["anomaly_score"],
                mode="lines", line=dict(color="#38bdf8", width=1.5),
                fill="tozeroy", fillcolor="rgba(56,189,248,0.07)",
                name="MSE", showlegend=False,
            ), row=2, col=1)

        fig.update_layout(
            height=370, paper_bgcolor=PAPER_BG, plot_bgcolor=PLOT_BG,
            font=dict(family=FONT_FAM, color=FONT_CLR, size=10),
            margin=dict(l=10, r=10, t=40, b=10),
        )
        fig.update_xaxes(gridcolor=GRID_CLR, zeroline=False)
        fig.update_yaxes(gridcolor=GRID_CLR, zeroline=False)
        fig.update_annotations(font=dict(color=FONT_CLR, size=10))
        st.plotly_chart(fig, use_container_width=True)

    with right_col:
        if "attack_type" in df.columns:
            counts     = df["attack_type"].value_counts().reset_index()
            counts.columns = ["attack_type", "count"]
            pie_colors = [attack_color(a) for a in counts["attack_type"]]

            fig2 = go.Figure(go.Pie(
                labels=counts["attack_type"], values=counts["count"],
                hole=0.55,
                marker=dict(colors=pie_colors, line=dict(color="#060a10", width=2)),
                textinfo="label+percent",
                textfont=dict(family=FONT_FAM, size=9, color="#c9d8e8"),
                showlegend=False,
            ))
            fig2.update_layout(
                title=dict(text="Attack Distribution",
                           font=dict(family=FONT_FAM, size=10, color=FONT_CLR), x=0.5),
                height=370, paper_bgcolor=PAPER_BG, plot_bgcolor=PAPER_BG,
                margin=dict(l=10, r=10, t=40, b=10),
                annotations=[dict(
                    text=f"<b>{total_rows}</b><br>rows",
                    x=0.5, y=0.5, showarrow=False,
                    font=dict(family=FONT_FAM, size=12, color="#38bdf8"),
                )],
            )
            st.plotly_chart(fig2, use_container_width=True)

    if "isolation_forest" in df.columns and "lstm_anomaly" in df.columns:
        st.markdown('<div class="section-header">— Model Agreement</div>', unsafe_allow_html=True)

        both      = int(((df["isolation_forest"]==1) & (df["lstm_anomaly"]==1)).sum())
        iso_only  = int(((df["isolation_forest"]==1) & (df["lstm_anomaly"]==0)).sum())
        lstm_only = int(((df["isolation_forest"]==0) & (df["lstm_anomaly"]==1)).sum())
        neither   = int(((df["isolation_forest"]==0) & (df["lstm_anomaly"]==0)).sum())

        fig3 = go.Figure(go.Bar(
            x=["Both Agree (Flagged)", "ISO Forest Only", "LSTM Only", "Both Agree (Normal)"],
            y=[both, iso_only, lstm_only, neither],
            marker_color=["#ef4444", "#f97316", "#a855f7", "#22c55e"],
            text=[both, iso_only, lstm_only, neither],
            textposition="outside",
            textfont=dict(family=FONT_FAM, color="#c9d8e8", size=10),
        ))
        fig3.update_layout(
            height=220, paper_bgcolor=PAPER_BG, plot_bgcolor=PLOT_BG,
            font=dict(family=FONT_FAM, color=FONT_CLR, size=10),
            margin=dict(l=10, r=10, t=10, b=10), showlegend=False,
        )
        fig3.update_xaxes(gridcolor=GRID_CLR)
        fig3.update_yaxes(gridcolor=GRID_CLR, zeroline=False)
        st.plotly_chart(fig3, use_container_width=True)

else:
    st.markdown('<div class="no-data">⬡ No prediction data found.<br>Start detection_engine.py first.</div>',
                unsafe_allow_html=True)

# =============================================================
# 🔹 RECENT DETECTIONS TABLE
# =============================================================

st.markdown('<div class="section-header">— Recent Detections (Anomalies Only)</div>',
            unsafe_allow_html=True)

if df is not None and "attack_type" in df.columns:
    anom_df = df[df["final_prediction"] == 1].copy()
    anom_df = anom_df.tail(MAX_TABLE_ROWS).iloc[::-1].reset_index(drop=True)

    display_cols = [c for c in [
        "timestamp", "attack_type", "anomaly_score",
        "failed_login_count", "login_attempt_rate",
        "connection_attempts", "unique_ip_count",
        "isolation_forest", "lstm_anomaly",
    ] if c in anom_df.columns]

    if len(anom_df) > 0:
        tbl = anom_df[display_cols].copy()
        if "anomaly_score"      in tbl.columns: tbl["anomaly_score"]      = tbl["anomaly_score"].round(5)
        if "login_attempt_rate" in tbl.columns: tbl["login_attempt_rate"] = tbl["login_attempt_rate"].round(3)

        def color_attack(val):
            return f"color: {attack_color(val)}; font-weight:600;"

        styled = (
            tbl.style
            .applymap(color_attack, subset=["attack_type"])
            .set_properties(**{
                "background-color": "#0a1628",
                "color":            "#c9d8e8",
                "font-family":      "Share Tech Mono, monospace",
                "font-size":        "12px",
                "border":           "1px solid #0f2030",
            })
        )
        st.dataframe(styled, use_container_width=True, height=320)
    else:
        st.markdown('<div class="no-data">✓ No anomalies in current window — system normal</div>',
                    unsafe_allow_html=True)

# =============================================================
# 🔹 AI THREAT INTELLIGENCE — always visible in main page
# =============================================================

st.markdown('<div class="section-header">— 🤖 AI Threat Intelligence</div>', unsafe_allow_html=True)

ai_left, ai_right = st.columns([1, 2])

with ai_left:
    # Current attack status
    ac = attack_color(latest_attack)
    if latest_attack != "Normal":
        st.markdown(f"""
        <div style="background:rgba(0,0,0,0.3);border:1px solid {ac};
                    border-radius:4px;padding:10px 14px;margin-bottom:1rem;
                    font-family:'Share Tech Mono',monospace;font-size:0.9rem;
                    color:{ac};font-weight:700;">
            ⚠ &nbsp;{latest_attack}
        </div>
        """, unsafe_allow_html=True)
    else:
        st.markdown("""
        <div style="background:rgba(34,197,94,0.08);border:1px solid #22c55e;
                    border-radius:4px;padding:10px 14px;margin-bottom:1rem;
                    font-family:'Share Tech Mono',monospace;font-size:0.9rem;
                    color:#22c55e;font-weight:700;">
            ✓ &nbsp;System Normal
        </div>
        """, unsafe_allow_html=True)

    # Generate button
    st.markdown('<div class="ai-generate-btn">', unsafe_allow_html=True)
    generate = st.button(
        "⚡ Generate AI Report",
        use_container_width=True,
        disabled=(latest_attack == "Normal"),
        key="gen_report_btn",
    )
    st.markdown('</div>', unsafe_allow_html=True)

    if generate:
        with st.spinner("Querying MITRE ATT&CK + Generating report..."):
            try:
                resp = requests.post("http://localhost:5000/analyze", timeout=300)
                if resp.status_code == 200:
                    st.session_state["ai_report_data"] = resp.json()
                else:
                    st.error(f"Server error: {resp.status_code}")
            except requests.exceptions.ConnectionError:
                st.error("Cannot reach server.js — make sure it's running:\n  node server.js")
            except requests.exceptions.Timeout:
                st.error("Request timed out — Ollama may still be loading. Try again.")
            except Exception as e:
                st.error(f"Error: {str(e)}")

    # MITRE techniques (shown below button)
    if "ai_report_data" in st.session_state:
        techniques = st.session_state["ai_report_data"].get("retrieved_techniques", [])
        if techniques:
            st.markdown('<div style="margin-top:1rem;font-family:Share Tech Mono,monospace;font-size:0.65rem;color:#4a7a9b;letter-spacing:0.2em;">MITRE ATT&CK TECHNIQUES</div>', unsafe_allow_html=True)
            for doc in techniques:
                attack_id  = doc.get("attack_id", "N/A")
                technique  = doc.get("technique", "N/A")
                severity   = doc.get("severity", "Medium")
                mitigation = doc.get("mitigation", "")
                sev_color  = (
                    "#ef4444" if severity == "Critical" else
                    "#f97316" if severity == "High"     else
                    "#eab308" if severity == "Medium"   else
                    "#22c55e"
                )
                mit_preview = (mitigation[:100] + "...") if len(mitigation) > 100 else mitigation
                st.markdown(f"""
                <div class="technique-card">
                    <div class="technique-id">{attack_id}
                        <span style="float:right;color:{sev_color};font-size:0.65rem;">{severity}</span>
                    </div>
                    <div class="technique-name">{technique}</div>
                    {f'<div class="technique-mit">{mit_preview}</div>' if mit_preview else ''}
                </div>
                """, unsafe_allow_html=True)

        # Clear button
        st.markdown("<br>", unsafe_allow_html=True)
        if st.button("🗑 Clear Report", use_container_width=True, key="clear_btn"):
            del st.session_state["ai_report_data"]
            st.rerun()

with ai_right:
    if "ai_report_data" in st.session_state:
        data      = st.session_state["ai_report_data"]
        detected  = data.get("detected_attack", "Unknown")
        ai_report = data.get("ai_report", "No report generated.")
        ac        = attack_color(detected)

        st.markdown(f"""
        <div style="font-family:'Share Tech Mono',monospace;font-size:0.65rem;
                    color:#4a7a9b;letter-spacing:0.2em;margin-bottom:0.5rem;">
            AI SOC REPORT &nbsp;·&nbsp;
            <span style="color:{ac};">{detected}</span>
        </div>
        <div class="report-box">{ai_report}</div>
        """, unsafe_allow_html=True)

    else:
        st.markdown("""
        <div style="background:#0a1628;border:1px solid #1e3a5f;border-radius:6px;
                    padding:3rem;text-align:center;
                    font-family:'Share Tech Mono',monospace;font-size:0.78rem;
                    color:#1e3a5f;line-height:2;">
            ⬡ &nbsp;No report generated yet<br>
            Click <span style="color:#38bdf8;">⚡ Generate AI Report</span> to analyse the current threat
        </div>
        """, unsafe_allow_html=True)

# =============================================================
# 🔹 FOOTER + AUTO REFRESH
# =============================================================

st.markdown(f"""
<div class="timestamp">
    Last updated: {datetime.now().strftime("%Y-%m-%d  %H:%M:%S")}
    &nbsp;|&nbsp; Auto-refreshing every {REFRESH_INTERVAL}s
</div>
""", unsafe_allow_html=True)

time.sleep(REFRESH_INTERVAL)
st.rerun()