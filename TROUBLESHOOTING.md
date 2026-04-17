# Troubleshooting Notes

This file is the "what broke, why it broke, and how we fixed it" log for this lab.

It is intentionally practical. The point is not just to collect errors, but to leave behind fixes that someone else can repeat quickly.

---

## Phase 1: Sigma and Data Parsing

### Issue: Sigma query showed zero hits in Kibana

**What happened**

The Sigma query looked correct, Filebeat looked healthy, and logs were coming in, but Kibana returned nothing.

**Error observed**

```text
field [zeek] not present as part of index template mapping
```

**Why it happened**

Elasticsearch had no Filebeat index template loaded yet. Without mappings, fields like `zeek.conn.proto` and `source.ip` were not indexed as proper searchable fields.

**Fix applied**

1. Stop Filebeat:

```bash
sudo systemctl stop filebeat
```

2. Load templates:

```bash
sudo filebeat setup --index-management -E output.elasticsearch.hosts=["localhost:9200"]
```

3. Start Filebeat again:

```bash
sudo systemctl start filebeat
```

4. Wait a couple of minutes for new indexed events.

5. Re-run Sigma query in Kibana.

**Takeaway**

Run Filebeat setup before first ingest. It is safe to re-run and saves a lot of confusion later.

---

## Phase 2: Python ML Detector (Isolation Forest)

### Issue 1: Elasticsearch client/server version mismatch

**What happened**

Running the detector failed immediately with:

```text
BadRequestError(400, 'strict_dynamic_mapping_exception',
'Accept version must be either version 8 or 7, but found 9.')
```

**Why it happened**

The Python client installed as version 9 while the Elasticsearch server was version 8.

**Fix applied**

```bash
pip install "elasticsearch>=8,<9"
```

Also pinned this in dependencies to prevent future drift.

**Takeaway**

Always pin major versions when a backend service version is fixed.

### Issue 2: Detector crashed on missing DataFrame columns

**What happened**

The model failed with:

```text
None of [Index(['network.bytes', 'event.duration', 'destination.port'], dtype='str')] are in the [columns]
```

**Why it happened**

- Some windows had little or no data.
- Field names varied based on source/module mapping.
- Pandas raises `KeyError` when selecting columns that do not exist.

**Fix applied**

- Added defensive field mapping inside `fetch_conn_data()`.
- Added defaults when expected fields are missing.
- Added early exit in `detect_anomalies()` when data is empty or too small.

**Takeaway**

Treat SIEM field presence as dynamic, not guaranteed.

### Issue 3: Slack alert text caused parsing/encoding trouble

**What happened**

A copied payload snippet with a Unicode arrow character caused script parsing issues in one environment.

**Why it happened**

Mixed editor/terminal encoding handling made that character unreliable.

**Fix applied**

Switched message formatting to plain ASCII only, for example:

```python
msg += f"  src: {a.get('source.ip','?')} -> port {a.get('destination.port','?')}\n"
```

**Takeaway**

For automation scripts, ASCII-safe output is the least surprising path.

---

## Phase 3: systemd Service Setup

### Issue 1: "Working directory not found"

**What happened**

`soc-detector` failed on startup, and journal logs showed the working directory did not exist.

**Why it happened**

The service file still used placeholder paths that did not match the deployed host paths.

**Fix applied**

Updated unit file paths, for example:

```ini
[Service]
WorkingDirectory=/root/ml-detector
ExecStart=/root/sigma-tools/venv/bin/python3 /root/ml-detector/detector.py
```

**Takeaway**

Validate every service path before enabling:

```bash
ls -la /root/ml-detector
which python3
```

### Issue 2: `status=203/EXEC` and restart loop

**What happened**

Service kept failing fast and hit systemd restart limits.

**Why it happened**

- Script was not executable.
- No restart delay configured.

**Fix applied**

```bash
chmod +x /root/ml-detector/detector.py
```

Added:

```ini
Restart=on-failure
RestartSec=10
```

**Takeaway**

`203/EXEC` usually means "path/permission problem," not a Python runtime issue.

---

## Phase 4: SOAR and pfSense Blocking

### Issue: HTTP-based pfSense automation looked successful but did not block

**What happened**

`block_ip.py` exited cleanly, but target IPs never appeared in the pfSense block table.

**Why it happened**

The first implementation relied on web form scraping and CSRF token handling, which is fragile and hard to verify. HTTP 200 also did not guarantee the action actually succeeded.

**Fix applied**

Replaced GUI scraping with direct SSH and `easyrule` command execution.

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
    print(f"[ERROR] Failed to block {ip}: {result.stderr}")
    return False
```

Set up and test key-based auth:

```bash
ssh-keygen -t ed25519 -f ~/.ssh/pfsense_key -N ""
ssh-copy-id -i ~/.ssh/pfsense_key.pub admin@192.168.100.1
ssh -i ~/.ssh/pfsense_key admin@192.168.100.1 "easyrule block wan 1.2.3.4"
```

Verify the block table:

```bash
ssh -i ~/.ssh/pfsense_key admin@192.168.100.1 "pfctl -t snort2c -T show"
```

**Takeaway**

If a CLI/API exists, use it. GUI scraping is a maintenance trap.

---

## Recurring Patterns Worth Remembering

| Pattern | Example from this lab |
|---|---|
| Pin dependency versions | `elasticsearch>=8,<9` |
| Run bootstrap/setup before ingest | `filebeat setup --index-management` |
| Verify paths in service units | `WorkingDirectory` and `ExecStart` |
| Prefer CLI/API over GUI scraping | pfSense `easyrule` over HTTP form posts |
| Handle missing fields defensively | Fallback mapping in `fetch_conn_data()` |
| Add restart delays in systemd | `RestartSec=10` |

---

## Final Note

Most failures here were not "hard" failures. They were integration failures between tools that each seemed fine on their own. That is normal in SOC engineering.

The reliable approach is simple:

1. Observe the exact symptom.
2. Isolate one assumption at a time.
3. Capture the fix in writing so the next incident is faster.
