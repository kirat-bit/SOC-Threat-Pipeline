# SOC Threat Pipeline

This project is a hands-on SOC lab that simulates how a small security team might detect and respond to network threats in near real time.

Instead of building a "perfect" enterprise stack, the goal here is practical learning: collect traffic, detect suspicious behavior with both rules and ML, and trigger a response fast enough to matter.

## What You Get

- Full packet and network metadata visibility with Zeek and Suricata
- Centralized search and dashboards with Elasticsearch + Kibana
- Two detection paths running in parallel:
  - Sigma-style behavioral/rule detections
  - Isolation Forest anomaly scoring in Python
- Automated response playbook that can block attacker IPs on pfSense
- Alerting hooks for incident visibility

## Stack

- Zeek
- Suricata (ET Open)
- Elasticsearch, Logstash, Kibana, Filebeat
- Python (scikit-learn, pandas, elasticsearch client)
- Sigma rules
- pfSense (SSH-based blocking workflow)

## Architecture At A Glance

Traffic from the lab network is inspected by Zeek and Suricata, ingested into ELK, analyzed by detections, and then fed into response playbooks.

```text
Lab traffic -> Zeek/Suricata -> Filebeat/Logstash -> Elasticsearch -> Kibana
                                                       |
                                                       +-> Sigma detections
                                                       +-> ML anomaly detector
                                                               |
                                                               +-> Response playbook (pfSense block)
```

## Repository Layout

```text
soc-threat-pipeline/
|-- README.md
|-- TROUBLESHOOTING.md
|-- capture/
|   |-- Suricata/
|   |   |-- detect-portscan.yml
|   |   `-- suricata.yaml
|   `-- Zeek/
|       |-- local.zeek
|       `-- node.cfg
|-- config/
|   `-- config.example.env
|-- Dashboards/
|   `-- kibana-exports.ndjson
|-- detection/
|   |-- ml-detector/
|   |   |-- block_ip.py
|   |   |-- detector.py
|   |   `-- soc-detector.service
|   `-- sigma-rules/
|       `-- detect-portscan.yml
`-- response/
    |-- Alerts/
    |   `-- alert_stack.py
    `-- playbooks/
        `-- block_ip.py
```

## Quick Start

### 1. Build your lab network

- Create a host-only VMware network (example: `192.168.100.0/24`)
- Assign fixed IPs to SIEM host, attacker box, and target systems
- Put pfSense between the lab LAN and outbound internet

### 2. Install and configure sensors

- Install Zeek and Suricata on the monitoring/SIEM VM
- Confirm interfaces are set correctly in:
  - `capture/Zeek/node.cfg`
  - `capture/Suricata/suricata.yaml`
- Load/update ET Open rules for Suricata

### 3. Bring up ELK ingestion

- Install Elasticsearch, Logstash, Kibana, and Filebeat
- Load Filebeat templates before first ingest to avoid mapping issues
- Verify events are visible in Kibana Discover

### 4. Enable detections

- Add Sigma rules from `detection/sigma-rules/`
- Run the ML detector in `detection/ml-detector/detector.py`
- Optionally install as a service using `soc-detector.service`

### 5. Wire response automation

- Configure key-based SSH from SIEM host to pfSense
- Test blocking with `response/playbooks/block_ip.py`
- Confirm alerts flow via `response/Alerts/alert_stack.py`

## Test Ideas

Use controlled traffic generation from your attacker VM to validate end-to-end behavior:

- Fast port scan against a target host
- Repeated failed auth attempts
- Burst DNS request patterns

Expected result: you should see events in Kibana, detections trigger, and response actions/alerts fire.

## Practical Lessons From This Lab

- Automation reliability matters more than "clever" integration.
- Dependency pinning prevents painful version mismatch issues.
- Log schema/mapping is often the hidden reason detections fail.
- ML is useful for surfacing odd behavior, but tuning is required to reduce noise.

## Roadmap

- Add more Sigma coverage (brute force, DNS beaconing, lateral movement)
- Expand dashboard stories for analyst triage
- Introduce cloud telemetry (for hybrid-lab scenarios)
- Add richer response playbooks with approvals and rollback

## Who This Is For

Security engineers, SOC analysts, and network defenders who want a realistic, repeatable lab they can break, tune, and improve.

If you are studying for security/network roles, this project gives you concrete artifacts to discuss: detections, tuning decisions, incident flow, and remediation automation.
