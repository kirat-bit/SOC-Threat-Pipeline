# Automated Network Threat Detection & Response Pipeline

A production-inspired Security Operations Centre (SOC) lab built entirely on VMware, using open-source tooling to replicate a real enterprise threat detection and automated response workflow.

**Stack:** Zeek · Suricata · ELK (Elasticsearch, Logstash, Kibana) · Filebeat · Python (scikit-learn Isolation Forest) · Sigma · pfSense · SSH-based SOAR

---

## What this project does

1. **Captures** all network traffic on the lab segment using Zeek (protocol-level conn, DNS, HTTP, SSL logs) and Suricata (signature-based IDS with Emerging Threats Open rules)
2. **Ships and indexes** every log event into Elasticsearch via Filebeat, making them searchable and visualisable in Kibana
3. **Detects threats** using two parallel engines:
   - Custom Sigma rules (YAML-defined, MITRE ATT&CK tagged) converted to native Elasticsearch queries
   - A Python ML anomaly detector using `scikit-learn` Isolation Forest, scoring each 10-minute traffic window against a learned baseline
4. **Responds automatically** via a SOAR playbook that SSHes into pfSense and runs `easyrule block wan <IP>` when Suricata fires a Priority-1 alert
5. **Alerts** via Slack webhook with source IP, destination port, and anomaly score for every detected event

---

## Architecture

```
┌─────────────────────────────────────────────────────┐
│              VMware host-only network                │
│                  192.168.100.0/24                    │
│                                                      │
│  ┌──────────────┐  ┌──────────────┐  ┌───────────┐ │
│  │ Ubuntu SIEM  │  │  Kali Linux  │  │  Windows  │ │
│  │ .10          │  │  (attacker)  │  │  Server   │ │
│  │              │  │  .20         │  │  .30      │ │
│  │ Zeek         │  │  nmap        │  │  Wazuh    │ │
│  │ Suricata     │  │  Metasploit  │  │  agent    │ │
│  │ ELK Stack    │  │  hping3      │  │  IIS/RDP  │ │
│  │ Python ML    │  └──────────────┘  └───────────┘ │
│  └──────────────┘                                    │
│          │                                           │
│  ┌───────┴──────┐                                   │
│  │   pfSense    │  WAN → NAT → Internet             │
│  │   .1         │  LAN → 192.168.100.0/24           │
│  └──────────────┘                                    │
└─────────────────────────────────────────────────────┘
```

---

## Detection coverage

| Rule / Method | Attack technique | MITRE ATT&CK ID | Severity |
|---|---|---|---|
| Sigma: rapid port scan | Network service scanning | T1046 | High |
| Sigma: DNS high-frequency query | DNS tunnelling / C2 beaconing | T1071.004 | Medium |
| Sigma: repeated auth failure | Brute force | T1110 | High |
| Sigma: new outbound connection to rare port | Lateral movement / exfil | T1048 | Medium |
| Isolation Forest ML | Statistical traffic anomalies | Multiple | Variable |
| Suricata ET Open rules | Known malware signatures, scanners | Multiple | Priority 1–3 |

---

## Repo structure

```
network-threat-pipeline/
├── README.md
├── TROUBLESHOOTING.md          ← build log: every error hit and how it was fixed
├── infra/
│   └── terraform/              ← AWS VPC, VPC Flow Logs, Lambda remediation (phase 2)
├── capture/
│   ├── zeek/
│   │   ├── local.zeek          ← custom Zeek script extensions
│   │   └── node.cfg            ← interface and cluster config
│   └── suricata/
│       ├── suricata.yaml       ← main config
│       └── custom.rules        ← hand-written Suricata rules
├── detection/
│   ├── sigma-rules/
│   │   ├── detect-portscan.yml
│   │   ├── detect-dns-tunnel.yml
│   │   ├── detect-bruteforce.yml
│   │   └── detect-lateral-movement.yml
│   └── ml-detector/
│       ├── detector.py         ← Isolation Forest anomaly detector
│       ├── requirements.txt
│       └── soc-detector.service ← systemd unit file
├── response/
│   ├── playbooks/
│   │   └── block_ip.py         ← pfSense SSH SOAR playbook
│   └── alerts/
│       └── slack_alert.py      ← Slack webhook alert module
└── docs/
    └── screenshots/            ← Kibana dashboard evidence
```

---

## Quick start

### Prerequisites

- VMware Workstation Pro or Player
- 16 GB host RAM minimum (lab VMs use ~14 GB combined)
- Ubuntu 22.04 Server ISO, Kali Linux VMware image, Windows Server 2019 Evaluation ISO

### 1. Lab network

In VMware Virtual Network Editor, create `VMnet2` as host-only, subnet `192.168.100.0/24`, DHCP off.

### 2. pfSense

Install pfSense CE with two NICs: NAT (WAN) and VMnet2 (LAN). Set LAN IP to `192.168.100.1`. Enable SSH in System → Advanced → Admin Access.

### 3. Ubuntu SIEM VM

```bash
# Static IP
sudo nano /etc/netplan/00-installer-config.yaml
# Set: address 192.168.100.10/24, gateway 192.168.100.1

# Install Zeek
echo 'deb http://download.opensuse.org/repositories/security:/zeek/xUbuntu_22.04/ /' \
  | sudo tee /etc/apt/sources.list.d/security:zeek.list
curl -fsSL https://download.opensuse.org/repositories/security:/zeek/xUbuntu_22.04/Release.key \
  | gpg --dearmor | sudo tee /etc/apt/trusted.gpg.d/security_zeek.gpg > /dev/null
sudo apt update && sudo apt install zeek -y

# Install Suricata
sudo add-apt-repository ppa:oisf/suricata-stable -y
sudo apt install suricata -y
sudo suricata-update enable-source et/open && sudo suricata-update

# Install ELK
sudo apt install openjdk-17-jdk -y
wget -qO - https://artifacts.elastic.co/GPG-KEY-elasticsearch \
  | sudo gpg --dearmor -o /usr/share/keyrings/elasticsearch-keyring.gpg
echo "deb [signed-by=/usr/share/keyrings/elasticsearch-keyring.gpg] \
  https://artifacts.elastic.co/packages/8.x/apt stable main" \
  | sudo tee /etc/apt/sources.list.d/elastic-8.x.list
sudo apt install elasticsearch logstash kibana filebeat -y

# Force Filebeat index templates into Elasticsearch (required before first start)
sudo filebeat setup --index-management -E output.elasticsearch.hosts=["localhost:9200"]
sudo systemctl enable --now elasticsearch kibana filebeat
```

### 4. Python ML detector

```bash
pip install "elasticsearch>=8,<9" pandas scikit-learn schedule requests
cd /root/ml-detector
python3 detector.py
# Or run as a service:
sudo cp soc-detector.service /etc/systemd/system/
sudo systemctl enable --now soc-detector
```

### 5. SOAR playbook

Configure SSH key auth from the SIEM to pfSense:

```bash
ssh-keygen -t ed25519 -f ~/.ssh/pfsense_key
ssh-copy-id -i ~/.ssh/pfsense_key.pub admin@192.168.100.1
```

Test:

```bash
python3 /root/response/playbooks/block_ip.py 1.2.3.4
# Verify in pfSense: Firewall → Aliases → snort2c table
```

---

## Generating test traffic

From Kali (`192.168.100.20`):

```bash
# Port scan — triggers Sigma port scan rule + Suricata ET scan alerts
nmap -sS -p 1-1000 192.168.100.30

# Brute force SSH — triggers brute force Sigma rule
hydra -l admin -P /usr/share/wordlists/rockyou.txt ssh://192.168.100.30

# DNS flood — triggers DNS tunnel detection
for i in $(seq 1 200); do dig @192.168.100.1 test$i.example.com; done
```

---

## Key lessons and design decisions

**Why SSH over pfSense API for blocking:** The pfSense web GUI scraping approach (HTTP POST) is brittle and fails silently when the CSRF token changes. Using `ssh admin@pfsense easyrule block wan <IP>` is reliable, auditable, and is closer to how real network automation works (Ansible over SSH, etc.).

**Why Isolation Forest for anomaly detection:** Isolation Forest requires no labelled training data — it learns what "normal" looks like from your own traffic and scores deviations. This is appropriate for a lab where you control the environment. In production, you would retrain the model on a rolling 24-hour baseline and tune the `contamination` parameter to reduce false positives.

**Why pin the Elasticsearch Python client:** `pip install elasticsearch` pulled v9 which was incompatible with the v8 server. Always pin security tool dependencies: `pip install "elasticsearch>=8,<9"`. This is documented in `requirements.txt`.

**On field mapping in ELK:** Filebeat modules ship with index template blueprints that tell Elasticsearch how to parse each field. If you start Filebeat before running `filebeat setup --index-management`, logs arrive as unstructured text and Kibana queries return nothing. Always run the setup command first.

---

## Next phases

- [ ] AWS VPC Flow Logs → same Logstash pipeline (cloud visibility)
- [ ] Terraform IaC for the AWS networking layer
- [ ] Lambda-based cloud remediation playbook (mirror of pfSense blocker)
- [ ] Wazuh agent telemetry from Windows Server merged into same Kibana workspace
- [ ] CCNP ENCOR/ENARSI exam prep notes alongside lab configs

---

## Author

Built as a hands-on CCNP-track portfolio project targeting Senior Network Security Engineer roles. All tooling is open-source and reproducible on commodity hardware.
