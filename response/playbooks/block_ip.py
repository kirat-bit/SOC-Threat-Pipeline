import requests, json
from elasticsearch import Elasticsearch

PFSENSE_URL = "http://192.168.100.1"
PFSENSE_USER = "admin"
PFSENSE_PASS = "your_pfsense_password"
es = Elasticsearch("http://localhost:9200")

def get_recent_high_alerts():
    query = {
        "query": {
            "bool": {
                "must": [
                    {"range": {"@timestamp": {"gte": "now-5m"}}},
                    {"term": {"event.severity": 1}}   # Suricata priority 1
                ]
            }
        },
        "_source": ["source.ip", "rule.name"],
        "size": 100
    }
    res = es.search(index="filebeat-*", body=query)
    return [h["_source"] for h in res["hits"]["hits"]]

def block_ip_pfsense(ip):
    """Add IP to pfSense block alias via API"""
    session = requests.Session()
    # Login
    login = session.post(f"{PFSENSE_URL}/", data={
        "__csrf_magic": get_csrf(session),
        "usernamefld": PFSENSE_USER,
        "passwordfld": PFSENSE_PASS,
        "login": "Sign In"
    }, verify=False)

# Add to blocklist alias
    payload = {
        "name": "AUTO_BLOCK",
        "address": ip,
        "detail": "Auto-blocked by SOAR playbook"
    }
    session.post(f"{PFSENSE_URL}/firewall_aliases_edit.php",
                 data=payload, verify=False)
    print(f"[BLOCKED] {ip}")

def get_csrf(session):
    r = session.get(f"{PFSENSE_URL}/", verify=False)
    for line in r.text.split("\n"):
        if "csrf_magic" in line:
            return line.split('"')[1]
    return ""

if __name__ == "__main__":
    alerts = get_recent_high_alerts()
    blocked = set()
    for a in alerts:
        ip = a.get("source.ip")
        if ip and ip not in blocked:
            block_ip_pfsense(ip)
            blocked.add(ip)
