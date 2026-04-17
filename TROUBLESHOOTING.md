# Troubleshooting & build log

This document is a real-time engineering log of every significant error, root cause, and resolution encountered during the build. It exists because understanding *why* something broke — not just that it broke — is the actual skill.

---

## Phase 1 — Sigma rules & data parsing

### Problem: Sigma query in Kibana returns zero results

**Symptom**

Pasted the converted Sigma Elasticsearch query into Kibana Discover. No results returned despite Filebeat running and logs appearing to ship.

**Error in Kibana logs**

```
field [zeek] not present as part of index template mapping
```

**Root cause**

Filebeat was successfully sending log events to Elasticsearch, but Elasticsearch had no index template telling it how to parse the fields. Without a template, every log event is stored as an unstructured text blob — the individual fields like `zeek.conn.proto` or `source.ip` don't exist as searchable, typed fields. Kibana queries targeting those fields find nothing.

**Resolution**

1. Stopped Filebeat: `sudo systemctl stop filebeat`
2. Forced the index management templates into Elasticsearch:
   ```bash
   sudo filebeat setup --index-management \
     -E output.elasticsearch.hosts=["localhost:9200"]
   ```
3. Restarted Filebeat: `sudo systemctl start filebeat`
4. Waited ~2 minutes for the new template to apply to incoming events
5. Re-ran the Sigma query — fields were now present and results appeared

**Lesson**

`filebeat setup` must always be run before the first `systemctl start filebeat`. It is not part of the standard install flow and is easy to miss. The setup step is idempotent — safe to re-run at any time without side effects.

---

## Phase 2 — Python anomaly detector (Isolation Forest)

### Problem 1: Elasticsearch Python client version conflict

**Symptom**

Running `python3 detector.py` immediately crashed with:

```
BadRequestError(400, 'strict_dynamic_mapping_exception',
'Accept version must be either version 8 or 7, but found 9.')
```

**Root cause**

`pip install elasticsearch` pulled the latest release, which at the time of install was v9. The lab ELK stack is v8. The v9 Python client sends an `Accept` header declaring version 9 compatibility, which Elasticsearch 8 rejects with a 400 error.

**Resolution**

Pinned the client to the v8 series:

```bash
pip install "elasticsearch>=8,<9"
```

Updated `requirements.txt`:

```
elasticsearch>=8,<9
pandas
scikit-learn
schedule
requests
```

**Lesson**

Always pin major versions of clients when the server version is fixed. The Elasticsearch Python client has breaking API changes between major versions. This applies equally to any client library paired with a versioned server (e.g., `opensearch-py`, `pymongo`, `redis-py`).

---

### Problem 2: ML model crashes on missing DataFrame columns

**Symptom**

`detector.py` ran without error but crashed silently inside the anomaly detection function:

```
None of [Index(['network.bytes', 'event.duration', 'destination.port'],
dtype='str')] are in the [columns]
```

**Root cause**

Two separate causes combined:

1. The 10-minute query window returned either zero logs (the lab was idle) or logs where the ECS field names differed from what was expected. Zeek logs mapped `zeek.session_id` rather than `event.duration` depending on the Filebeat module version.
2. `pandas` raises a `KeyError` rather than returning an empty DataFrame when you try to select columns that don't exist.

**Resolution**

Rewrote `fetch_conn_data()` to be defensive about field presence:

```python
def fetch_conn_data():
    res = es.search(index="filebeat-*", body=query)
    hits = [h["_source"] for h in res["hits"]["hits"]]
    if not hits:
        return pd.DataFrame()

    df = pd.DataFrame(hits)

    # Map whatever fields arrived to the names the model expects
    field_map = {
        "network.bytes": ["network.bytes", "zeek.conn.orig_bytes"],
        "event.duration": ["event.duration", "zeek.conn.duration"],
        "destination.port": ["destination.port", "zeek.conn.id.resp_p"]
    }
    for target, candidates in field_map.items():
        for candidate in candidates:
            if candidate in df.columns:
                df[target] = df[candidate]
                break
        if target not in df.columns:
            df[target] = 0   # fill missing with 0 rather than crashing

    return df
```

Also added an early return guard in `detect_anomalies()`:

```python
def detect_anomalies(df):
    if df.empty or len(df) < 50:
        print("Insufficient data for anomaly detection, skipping.")
        return []
```

**Lesson**

Never assume field presence when querying a SIEM. Log field names vary between Filebeat module versions, ECS versions, and log source types. Defensive field mapping is standard practice — this is why SIEM engineers maintain a field normalisation layer (what Elastic calls ECS, what Splunk calls CIM).

---

### Problem 3: Slack alert payload causing terminal parse errors

**Symptom**

Copy-pasting the Slack payload block from documentation into the Linux terminal caused a syntax error at the arrow character `→`.

**Root cause**

The `→` character (Unicode U+2192) is not valid in Python string literals when the file was saved with an encoding mismatch, and caused a `SyntaxError` when the script was parsed by the interpreter.

**Resolution**

Removed the unicode arrow from all string literals. Rewrote the Slack message builder to use plain ASCII:

```python
msg += f"  src: {a.get('source.ip','?')} -> port {a.get('destination.port','?')}\n"
```

Also ensured `detector.py` was saved as UTF-8 (the default in most editors, but worth confirming): `file detector.py` should return `Python script, UTF-8 Unicode text`.

---

## Phase 3 — systemd daemon configuration

### Problem 1: Service fails with "working directory not found"

**Symptom**

`sudo systemctl start soc-detector` failed immediately. `journalctl -u soc-detector` showed:

```
Changing to the requested working directory failed: No such file or directory
```

**Root cause**

The `.service` file had been written with placeholder paths (`/home/j/ml-detector`) that did not match the actual directory structure on the machine (`/root/ml-detector`).

**Resolution**

Corrected the service file:

```ini
[Service]
WorkingDirectory=/root/ml-detector
ExecStart=/root/sigma-tools/venv/bin/python3 /root/ml-detector/detector.py
```

Found the correct Python path using:

```bash
which python3
# Or if using a venv:
source /root/sigma-tools/venv/bin/activate && which python3
```

**Lesson**

When writing `.service` files, always verify every path exists with `ls -la` before enabling. Systemd errors on missing paths are intentionally specific — read them literally.

---

### Problem 2: Service fails with `status=203/EXEC`, rapid restart loop

**Symptom**

After fixing the path, the service still failed:

```
soc-detector.service: Start request repeated too quickly.
Main process exited, code=exited, status=203/EXEC
```

**Root cause**

Two combined issues:
1. `detector.py` lacked Linux execute permissions (`-rw-r--r--` instead of `-rwxr-xr-x`), preventing systemd from executing it directly
2. The service had no `RestartSec` delay, causing systemd to hit its restart rate limit and give up

**Resolution**

```bash
chmod +x /root/ml-detector/detector.py
```

Added restart throttling to the service file:

```ini
[Service]
Restart=on-failure
RestartSec=10
```

Full working service file:

```ini
[Unit]
Description=SOC Anomaly Detector
After=network.target elasticsearch.service

[Service]
Type=simple
User=root
WorkingDirectory=/root/ml-detector
ExecStart=/root/sigma-tools/venv/bin/python3 /root/ml-detector/detector.py
Restart=on-failure
RestartSec=10
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
```

**Lesson**

`status=203/EXEC` always means the binary is not executable or not found — not a Python error. Check permissions first: `ls -la /path/to/script.py`. `RestartSec` is not optional for any service that might fail on startup — without it, a crash loop will hit systemd's rate limit in seconds.

---

## Phase 4 — SOAR & pfSense auto-blocking

### Problem: pfSense HTTP scraping approach fails silently

**Symptom**

Running `python3 block_ip.py 1.2.3.4` completed without error but the IP never appeared in the pfSense block alias table.

**Root cause**

The original `block_ip.py` implementation tried to log into pfSense by POST-ing to the web GUI and scraping the CSRF token from the HTML response. This approach has several failure modes:

- pfSense regenerates the CSRF token on every page load; the scraping logic was extracting it incorrectly
- pfSense's web GUI returns HTTP 200 even for failed form submissions (it re-renders the form with an error message rather than returning a 4xx)
- There was no validation that the block had actually been applied, so failures were invisible

**Resolution**

Scrapped the HTTP approach entirely. Rewrote using Python `subprocess` to execute a direct SSH command against pfSense:

```python
import subprocess

def block_ip_pfsense(ip: str) -> bool:
    cmd = [
        "ssh",
        "-i", "/root/.ssh/pfsense_key",
        "-o", "StrictHostKeyChecking=no",
        "-o", "ConnectTimeout=5",
        "admin@192.168.100.1",
        f"easyrule block wan {ip}"
    ]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
    if result.returncode == 0:
        print(f"[BLOCKED] {ip}")
        return True
    else:
        print(f"[ERROR] Failed to block {ip}: {result.stderr}")
        return False
```

Pre-requisite: SSH key-based authentication configured between the SIEM and pfSense:

```bash
# On SIEM
ssh-keygen -t ed25519 -f ~/.ssh/pfsense_key -N ""
ssh-copy-id -i ~/.ssh/pfsense_key.pub admin@192.168.100.1
# Test
ssh -i ~/.ssh/pfsense_key admin@192.168.100.1 "easyrule block wan 1.2.3.4"
```

**Verification**

After a successful block, the IP appears in the `snort2c` alias table in pfSense under Firewall → Aliases. Confirmed via pfSense UI and via:

```bash
ssh -i ~/.ssh/pfsense_key admin@192.168.100.1 "pfctl -t snort2c -T show"
```

**Lesson**

Web GUI scraping for automation is always the wrong approach when an API or CLI interface exists. `easyrule` is the documented pfSense CLI for exactly this use case. SSH-based automation is also closer to real production network automation (Ansible network modules, NAPALM, Netmiko) — which makes it more portfolio-relevant.

---

## Summary of recurring patterns

| Pattern | Instance in this build |
|---|---|
| Pin library versions to server version | `elasticsearch>=8,<9` |
| Run setup/bootstrap commands before service start | `filebeat setup --index-management` before first Filebeat start |
| Validate paths exist before writing service files | `WorkingDirectory` in systemd unit |
| Use CLI/API over web scraping for automation | pfSense `easyrule` over HTTP POST |
| Defend against missing fields in data pipelines | Dynamic field mapping in `fetch_conn_data()` |
| Add restart throttling to systemd services | `RestartSec=10` on all services |
