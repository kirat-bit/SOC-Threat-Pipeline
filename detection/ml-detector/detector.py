from elasticsearch import Elasticsearch
from sklearn.ensemble import IsolationForest
import pandas as pd
import schedule, time, requests, json

# 1. Configuration
es = Elasticsearch("http://localhost:9200")
SLACK_WEBHOOK = "https://hooks.slack.com/services/YOUR/WEBHOOK/URL"


def fetch_conn_data():
    """Pull last 10 minutes of Zeek logs and handle different field names"""
    # We pull everything (*) so we can see what fields actually exist
    query = {
        "query": {
            "range": {"@timestamp": {"gte": "now-10m"}}
        },
        "size": 5000
    }
    res = es.search(index="filebeat-*", body=query)
    hits = [h["_source"] for h in res["hits"]["hits"]]
    df = pd.DataFrame(hits)

    if df.empty:
        return df

    # Map whatever exists to the names our ML model expects
    field_mapping = {
        'zeek.session_id': 'event.duration', # Using session info if duration is missing
        'destination.port': 'destination.port',
        'network.bytes': 'network.bytes',
        'zeek.connection.duration': 'event.duration',
        'source.ip': 'source.ip'
    }

    # If the column exists, rename it. If not, don't crash.
    df = df.rename(columns=field_mapping)

    # Ensure our 3 math columns exist, even if they are 0
    for col in ["network.bytes", "event.duration", "destination.port"]:
        if col not in df.columns:
            df[col] = 0

    return df
def detect_anomalies(df):
    # Isolation Forest needs enough data to build a baseline
    if df.empty or len(df) < 50:
        return []

    # Prepare features, filling empty values with 0

    features = df[["network.bytes", "event.duration",
                   "destination.port"]].fillna(0)

    # 0.05 contamination = we expect 5% of traffic to be outliers
    model = IsolationForest(contamination=0.05, random_state=42)
    df["anomaly_score"] = model.fit_predict(features)

    # -1 is the label for an anomaly
    anomalies = df[df["anomaly_score"] == -1]
    return anomalies.to_dict("records")

def alert_slack(anomalies):
    if not anomalies:
        return

    msg = f":rotating_light: *{len(anomalies)} anomalous flows detected*\n"
    for a in anomalies[:5]:   # Show top 5 to avoid flooding Slack
        src = a.get('source.ip', '?')
        port = a.get('destination.port', '?')
        traffic_bytes = a.get('network.bytes', '?')
        # Replaced the arrow symbol with standard '->'
        msg += f"  src: `{src}` -> port `{port}` | bytes: `{traffic_bytes}`\n"

    try:
        requests.post(SLACK_WEBHOOK, json={"text": msg})
    except Exception as e:
        print(f"Slack post failed: {e}")

def run():
    print("Running anomaly detection...")
    try:
        df = fetch_conn_data()
        anomalies = detect_anomalies(df)
        alert_slack(anomalies)
        print(f"  Processed {len(df)} logs. Found {len(anomalies)} anomalies")
    except Exception as e:
        print(f"Run failed: {e}")

schedule.every(10).minutes.do(run)

if __name__ == "__main__":
    run()   # Run once immediately to verify it works
    while True:
        schedule.run_pending()
        time.sleep(60)
