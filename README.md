# 🛡️ SOC L1 Threat Detection & Incident Triage Lab

End-to-end Security Operations Center (SOC) Level 1 portfolio project demonstrating telemetry ingestion, detection engineering, attack simulation, alert triage, and incident escalation.

---

## 🏗️ Lab Architecture

| Component | Role | Platform / OS | Network / IP |
|---|---|---|---|
| **Wazuh SIEM** | Manager, Indexer, Dashboard (`v4.9.2`) | Docker Compose (Windows 11 Host) | `localhost:443` / `192.168.56.1:1514-1515` |
| **Victim Endpoint** | `jpmorgan` (Sysmon + Wazuh Agent `4.9.2`) | Windows 11 Home (VirtualBox) | `192.168.56.10` (Host-Only) |
| **Attacker / Linux Endpoint** | `DESKTOP-PJVS4VP` (Wazuh Agent `4.9.2`) | Kali Linux 2026.2 (WSL2) | `127.0.0.1` → Manager |

### Telemetry Sources Collected
- **Windows:** `Security`, `System`, `Microsoft-Windows-PowerShell/Operational`, `Microsoft-Windows-Sysmon/Operational` (SwiftOnSecurity config)
- **Linux:** `/var/log/auth.log`, `/var/log/syslog`, `/var/log/dpkg.log`

---

## 📸 Lab & Agent Setup

### 1. Both Agents Active in Wazuh Dashboard
![Agents Active](./images/01-agents-active.png)

---

## 🗡️ Attack Simulations & SIEM Detections

### Scenario A — SMB Brute Force (`T1110.001`)
Simulated failed SMBv2/v3 authentication attempts from Kali (`smbclient`) against `jpmorgan` (`192.168.56.10:445`).

- **DQL Query:** `data.win.system.eventID: "4625"`
- **Attacker Output:**
  ![Scenario A Attacker](./images/02-scenario-a-smb-bruteforce-kali.png)
- **Wazuh Detection (`Event ID 4625`):**
  ![Scenario A Wazuh](./images/03-scenario-a-wazuh-4625.png)

---

### Scenario B — Suspicious PowerShell Execution (`T1059.001` / `T1057`)
Executed a Base64-encoded PowerShell command (`-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -EncodedCommand ...`).

- **DQL Queries:**
  - `rule.id: "92057"` *(Sysmon Event ID 1 — Base64 encoded PowerShell spawned)*
  - `rule.id: "91815"` *(PowerShell Event ID 4104 — Script Block Logging decoded)*
- **Wazuh Detection (`Rule 92057` & `Rule 91815`):**
  ![Scenario B Wazuh](./images/04-scenario-b-powershell-alerts.png)
- **Expanded PowerShell Script Block (`Rule 91815`):**
  ![Scenario B Script Block](./images/05-scenario-b-scriptblock-alerts.png)

---

### Scenario C — Privilege Escalation: Local Admin Account Creation (`T1136.001` / `T1098`)
Created a rogue local user (`backdoor`) and added it to the local `Administrators` group.

- **DQL Query:** `data.win.system.eventID: ("4720" OR "4732")`
- **Endpoint Execution:**
  ![Scenario C Execution](./images/06a-scenario-c-powershell-admin.png)
- **Wazuh Detection (`Event ID 4720` / `4732` — Rules `60154`, `60170`, `60109`):**
  ![Scenario C Wazuh](./images/06-scenario-c-local-admin.png)

---

### Scenario D — Persistence via Scheduled Task & File Drop (`T1053.005` / `T1105` / `T1547.001`)
Created a logon-triggered Scheduled Task (`WindowsUpdateCheck`) and staged a script in `C:\Users\Public\update.ps1` with a Registry Run Key.

- **DQL Queries:**
  - `data.win.eventdata.newProcessName: *schtasks*` *(Event ID 4688 / Rule 67027)*
  - `rule.id: "92207"` *(Sysmon Event ID 11 — File dropped in `Users\Public`, Level 12)*
- **Wazuh Detection:**
  ![Scenario D Wazuh](./images/07-scenario-d-persistence.png)

---

## 🧾 SOC L1 Triage & Escalation
- Standardized **L1 Triage Checklist** (True Positive vs. Benign True Positive vs. False Positive)
- **L2 Escalation Ticket** with IOCs, Event Timeline, MITRE ATT&CK Mapping, and Containment Recommendations

![MITRE ATT&CK / Overview](./images/08-mitre-attck-dashboard.png)

---

## 🛠️ Tech Stack
`Wazuh 4.9.2` · `Docker Compose` · `OpenSearch Dashboards` · `Sysmon` · `Windows Event Logs` · `Kali Linux (WSL2)` · `MITRE ATT&CK`
