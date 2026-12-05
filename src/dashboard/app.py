import json
import time
from pathlib import Path

import pandas as pd
import streamlit as st

ALERTS_FILE = Path("alerts_stream.jsonl")
STATS_FILE = Path("pipeline_stats.json")

st.set_page_config(page_title="DiodeGuard | Unidirectional NIDS", layout="wide")
st.title("DiodeGuard — Unidirectional IP Threat Detection")
st.caption("Passive Data-Diode Enclave Monitor • Zero Return Path • No Payload Decryption")

def load_alerts(limit: int = 200) -> pd.DataFrame:
    if not ALERTS_FILE.exists():
        return pd.DataFrame()
    lines = ALERTS_FILE.read_text(encoding="utf-8").splitlines()[-limit:]
    records = []
    for line in lines:
        if line.strip():
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return pd.DataFrame(records)


def load_stats() -> dict:
    default = {"flows_processed": 0, "sustained_flows_per_sec": 0.0, "last_latency_ms": 0.0}
    if not STATS_FILE.exists():
        return default
    try:
        raw = STATS_FILE.read_text(encoding="utf-8").strip()
        return json.loads(raw) if raw else default
    except (json.JSONDecodeError, OSError):
        return default


with st.sidebar:
    st.header("Enclave Controls")
    auto_refresh = st.checkbox("Auto-refresh stream (1.5s)", value=True)
    hide_benign = st.checkbox("Hide BENIGN traffic", value=True)
    severity_filter = st.multiselect(
        "Severity Filter",
        options=["CRITICAL", "HIGH", "MEDIUM", "LOW"],
        default=["CRITICAL", "HIGH", "MEDIUM", "LOW"],
    )
    if st.button("Clear Alert Log"):
        if ALERTS_FILE.exists():
            ALERTS_FILE.unlink()
        st.rerun()

stats = load_stats()
df = load_alerts()

c1, c2, c3, c4 = st.columns(4)
c1.metric("Sustained Throughput", f"{stats.get('sustained_flows_per_sec', 0.0)} flows/s")
c2.metric("Pipeline Latency", f"{stats.get('last_latency_ms', 0.0)} ms")
c3.metric("Total Flows Inspected", stats.get("flows_processed", 0))

threat_count = 0 if df.empty else int((df["threat_class"] != "BENIGN").sum())
c4.metric("Threats Detected (Recent)", threat_count)

st.divider()

if df.empty:
    st.info("Waiting for one-way ingest stream... Start `python -m src.main --demo` in another terminal.")
else:
    filtered = df[df["severity"].isin(severity_filter)]
    if hide_benign:
        filtered = filtered[filtered["threat_class"] != "BENIGN"]

    col_chart, col_feed = st.columns([1, 2])

    with col_chart:
        st.subheader("Threat Class Breakdown")
        counts = df[df["threat_class"] != "BENIGN"]["threat_class"].value_counts()
        if not counts.empty:
            st.bar_chart(counts)
        else:
            st.write("No active threats in current window.")

    with col_feed:
        st.subheader("Live Structured Alerts")
        if filtered.empty:
            st.write("No alerts match current filter.")
        else:
            display_df = filtered.iloc[::-1][
                ["timestamp", "severity", "threat_class", "confidence_score", "flow_id", "latency_ms", "evidence"]
            ]
            st.dataframe(display_df, use_container_width=True, height=420)

if auto_refresh:
    time.sleep(1.5)
    st.rerun()