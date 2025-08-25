import os
import pandas as pd
import streamlit as st
import json
from sklearn.ensemble import IsolationForest
import re, datetime as dt

# Base del proyecto (carpeta donde está este archivo)
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATASETS_DIR = os.path.join(BASE_DIR, "../datasets")

st.set_page_config(page_title="AI Cybersecurity Lab", layout="wide")
st.title("🤖🔐 AI Cybersecurity Lab Dashboard")

# Logs
st.header("🛰️ Logs (Anomalías)")
log_path = os.path.join(DATASETS_DIR, "sample_auth.log")

rows = []
pat = re.compile(r'^(\\w+\\s+\\d+\\s+\\d+:\\d+:\\d+)\\s+\\S+\\s+sshd\\[\\d+\\]:\\s+(Failed password|Accepted password).*from\\s+(\\d+\\.\\d+\\.\\d+\\.\\d+)')
with open(log_path) as f:
    for line in f:
        m = pat.search(line)
        if not m: 
            continue
        ts_s, action, ip = m.groups()
        rows.append({'ip': ip, 'action': action})

df = pd.DataFrame(rows)
if not df.empty:
    feat = df.groupby('ip').agg(
        failed=('action', lambda x: (x=='Failed password').sum()),
        accepted=('action', lambda x: (x=='Accepted password').sum()),
        events=('action','size')
    ).reset_index()
    X = feat[['failed','accepted','events']].values
    model = IsolationForest(contamination=0.2, random_state=42).fit(X)
    feat['anomaly'] = model.predict(X)
    st.dataframe(feat)

# Vulnerabilidades
st.header("🧪 Vulnerabilidades (Trivy)")
trivy_path = os.path.join(DATASETS_DIR, "trivy_report.json")

with open(trivy_path) as f:
    data = json.load(f)

items = []
for res in data.get('Results', []):
    for v in res.get('Vulnerabilities', []):
        items.append({
            'pkg': v.get('PkgName'),
            'severity': v.get('Severity'),
            'id': v.get('VulnerabilityID')
        })
vdf = pd.DataFrame(items)
if not vdf.empty:
    st.dataframe(vdf)

# Puertos
st.header("📡 Patrones de Puertos")
ports_path = os.path.join(DATASETS_DIR, "portscan_data.csv")
pdf = pd.read_csv(ports_path)
st.dataframe(pdf)

