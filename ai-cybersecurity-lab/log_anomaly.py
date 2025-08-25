import pandas as pd, re
from sklearn.ensemble import IsolationForest

# Ruta al log simulado
log_path = "datasets/sample_auth.log"

# Leer logs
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

# Features por IP
feat = df.groupby('ip').agg(
    failed=('action', lambda x: (x=='Failed password').sum()),
    accepted=('action', lambda x: (x=='Accepted password').sum()),
    events=('action','size')
).reset_index()

# Modelo de anomalías
X = feat[['failed','accepted','events']].values
model = IsolationForest(contamination=0.2, random_state=42).fit(X)
feat['anomaly'] = model.predict(X)  # -1 = anómalo

print(feat)

