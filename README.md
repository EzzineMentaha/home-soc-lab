# home-soc-lab

A home Security Operations Center lab: detect simulated attacks with Wazuh, map them to MITRE ATT&CK, auto-contain known attack patterns, turn alerts into prioritised service-desk tickets, and measure detection performance on a live dashboard.

Everything runs in VirtualBox on one laptop, plus a cloud-hosted ticketing tool. Attacks are run only against my own lab VMs.

## Architecture

```mermaid
flowchart TB
    subgraph ATTACK["Attacker side"]
        Kali["Kali VM<br/>Atomic Red Team · Hydra"]
    end

    subgraph HOME["Home VirtualBox lab"]
        Agent["wazuh-agent<br/>sshd · Suricata · FIM/syscheck<br/>Wazuh Agent"]

        subgraph Server["wazuh-server"]
            Manager["Wazuh Manager<br/>analysisd + custom rules"]
            AR["Active Response<br/>firewall-drop"]
            Indexer["OpenSearch / Wazuh Indexer"]
            Dash["Wazuh Dashboard"]
            Correlator["detection-latency correlator"]
            GLPI["GLPI 12.0.2 (Docker)"]
            Grafana["Grafana — SOC Lab KPIs"]
        end

        Tunnel["Cloudflare Tunnel"]
    end

    subgraph CLOUD["AWS EC2"]
        N8N["n8n — SOC Alert Triage"]
    end

    Kali -- "attack traffic" --> Agent
    Agent -- "logs" --> Manager
    Manager -- "index alerts" --> Indexer
    Manager -- "brute-force rule fires" --> AR
    AR -- "iptables DROP" --> Agent
    Manager -- "webhook" --> N8N
    N8N -- "REST API" --> Tunnel --> GLPI
    Indexer --> Dash
    Indexer --> Correlator --> Indexer
    Indexer --> Grafana
```

## Lab setup

| Host | Role |
|---|---|
| wazuh-server | Wazuh 4.14 all-in-one (manager, indexer, dashboard), Ubuntu Server 22.04. Also runs GLPI (Docker) and Grafana. |
| wazuh-agent | Monitored Ubuntu host: Wazuh agent, Suricata, Atomic Red Team |
| Kali | Attacker VM — Atomic Red Team wrapper tests, Hydra SSH brute force |
| AWS EC2 (n8n) | Hosts the n8n ticketing workflow, PM2-managed |

GLPI is exposed to n8n (on AWS) via a **Cloudflare Tunnel**, since the home network has no public IP/port-forwarding and co-hosting GLPI on the 1 GB-RAM n8n box risked OOM-killing it.

## Detection results

| Test | MITRE ID | Wazuh rule | Level | Time to detect |
|---|---|---|---|---|
| T1136.001-1 Create local account | T1136 | 5902 | 8 | ~2.83 s |
| T1110.001-5 Sudo brute force | T1110.001 | 5503, 5401 | 5 | ~3.93 s |
| T1053.003-3 Cron persistence | T1053.003 | 554 | 5 | ~1.88 s |
| SSH brute force (Hydra, failed logins) | T1110.001 | 5760 | 5 | — |
| SSH brute force (correlated, 8+ attempts) | T1110 | **5763** | 10 | — triggers Active Response |
| Network scan / OS fingerprinting (Suricata) | T1046 | custom 100100 | 10 | — |

Details per test are in [detections/](detections/).

**Detection-latency methodology**: the "time to detect" figures are measured purple-team style — a wrapper script logs a timestamped marker the instant each Atomic Red Team test starts, and a Python correlator (`soc-scripts/correlate_detection_latency.py`) matches it to the specific Wazuh rule known to catch that technique, computing real elapsed seconds. This is test-execution-to-alert latency with a known attack, not production MTTD against an unknown attacker — it's the same methodology real purple teams use to tune detections, and it's labeled as such on the dashboard.

## Automated response (SOC playbook)

Repeated SSH auth failures from one IP (8 within 2 minutes) trigger Wazuh rule 5763, which fires a native **Active Response**: the built-in `firewall-drop` script adds an iptables DROP rule for the attacker's IP on the affected host, auto-expiring after 10 minutes. No custom scripting — this uses Wazuh's own documented Active Response mechanism, configured in `configs/ossec.conf` (active-response block).

The same alert also flows through the existing Wazuh→n8n webhook into GLPI, so the SOC gets both automatic containment and an auditable ticket for the same incident, with zero extra integration work.

## Service-desk integration

Wazuh alerts are posted to an n8n workflow, which creates a GLPI ticket via GLPI's REST API, with priority mapped from alert severity (low/medium/high/critical → GLPI's 2/3/4/6 priority scale).

## Metrics dashboard

A Grafana dashboard ("SOC Lab KPIs"), backed by two OpenSearch data sources, shows:
- **Alerts Over Time** — volume trend
- **Detection Latency by Technique** — the purple-team latency measurements above, per MITRE technique
- **Alert Breakdown — Ticket-Worthy Alerts** — alerts at level ≥ 5, broken down by rule

## Roadmap

- [x] Wazuh server and agent
- [x] Atomic Red Team tests (account creation, sudo brute force, cron persistence)
- [x] SSH brute force with Hydra
- [x] Suricata + custom correlation rule (network scan detection, T1046)
- [x] Ansible-managed rule deployment
- [x] Alerts to n8n, tickets with priority — migrated to real GLPI service desk (Docker + Cloudflare Tunnel)
- [x] Grafana dashboard: alert volume, detection latency, ticket-worthy alert breakdown
- [x] Automated response playbook: Wazuh Active Response auto-blocks brute-force source IPs