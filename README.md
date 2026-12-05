# 🛡️ Microsoft Sentinel Cloud SOC & Detection Engineering Lab

![Microsoft Sentinel](https://shields.io)
![KQL](https://shields.io)
![MITRE ATT&CK](https://shields.io)
![Azure](https://shields.io)

## 📌 Executive Summary
Built an end-to-end **Cloud Security Operations Center (SOC)** using **Microsoft Sentinel** to ingest hybrid cloud and endpoint telemetry, detect adversary techniques mapped to the **MITRE ATT&CK** framework, and automate Tier-1 incident triage. Validated detection coverage by simulating real-world post-exploitation and credential access attacks against an Azure-hosted Windows Server endpoint.

---

## 🏗️ Lab Architecture & Telemetry Pipeline

### End-to-End Telemetry & SOAR Flow

```mermaid
flowchart LR
    subgraph Sources [Telemetry and Log Sources]
        VM[Windows Server VM - Security Events]
        Entra[Microsoft Entra ID - Signin and Audit Logs]
        Azure[Azure Control Plane - Azure Activity]
    end

    subgraph Ingestion [Collection and Storage]
        AMA[Azure Monitor Agent and DCR]
        LAW[Log Analytics Workspace - Daily Cap]
    end

    subgraph Sentinel [Microsoft Sentinel SIEM and SOAR]
        Rules[Scheduled and NRT Analytics Rules - KQL]
        Incidents[Sentinel Incidents - Auto-Triaged]
        TI[Threat Intelligence - TAXII and VirusTotal]
    end

    VM --> AMA --> LAW
    Entra --> LAW
    Azure --> LAW
    TI --> Sentinel
    LAW --> Rules --> Incidents
```

### Integrated Solutions & Data Connectors
* **Windows Security Events (via AMA):** Ingested endpoint authentication (`4624`, `4625`), process creation (`4688`), audit policy changes (`4719`), and account management (`4720`, `4732`) telemetry via Data Collection Rules (DCRs).
* **Microsoft Entra ID:** Monitored identity sign-in activity (`SigninLogs`) and directory audit trails (`AuditLogs`).
* **Azure Activity:** Tracked subscription-level control plane operations and resource modifications.
* **Threat Intelligence & SOAR Integrations:** Deployed **VirusTotal**, **Microsoft Defender Threat Intelligence (MDTI)**, **Microsoft Defender for Cloud Apps**, **ServiceNow**, and **Sentinel SOAR Essentials** content hub solutions.

---

## 🎯 Custom Detection Engineering (MITRE ATT&CK Mapped)
Authored and deployed custom **Scheduled** and **Near Real-Time (NRT)** Analytics Rules using Kusto Query Language (KQL):

| Rule Name | MITRE Tactic | Technique ID | Telemetry Source | Severity |
| :--- | :--- | :--- | :--- | :--- |
| **[Local Administrator Account Creation](./detections/01-local-admin-creation.kql)** | Persistence | `T1136.001` | `SecurityEvent` (`4720`) | High |
| **[Brute Force Followed by Successful Logon](./detections/02-brute-force-then-success.kql)** | Credential Access | `T1110` | `SecurityEvent` (`4625`, `4624`) | High |
| **[Suspicious Encoded PowerShell Execution](./detections/03-encoded-powershell-execution.kql)** | Execution | `T1059.001` | `SecurityEvent` (`4688`) | Medium |
| **[Multi-Tactic Windows Attack Correlation](./detections/04-multi-tactic-attack-detection.kql)** | Initial Access, Execution, Persistence, PrivEsc, Defense Evasion | `T1078`, `T1059.001`, `T1136.001`, `T1098`, `T1562.002` | `SecurityEvent` | High |

---

## ⚡ SOAR & Incident Triage Automation
Configured an automated **Sentinel Automation Rule** (`New Incident Automation`) triggered on incident creation to eliminate manual Tier-1 triage overhead:
1. **Dynamic Status & Severity Assignment:** Automatically transitions incoming alerts from `New` to `Active` and standardizes incident severity to `High`.
2. **Automated Analyst Routing:** Assigns incident ownership directly to the SOC analyst queue.
3. **Entity Mapping & Evidence Linking:** Links host (`Computer`), account (`TargetUserName`), and IP entities to support rapid investigation.

---

## 🧪 Purple Team Validation & Visual Proof

### 1. Telemetry Ingestion Verification (`SecurityEvent`)
Confirmed real-time collection of authentication (`4624`, `4672`), process creation (`4688`), and local account management (`4720`, `4732`) logs via KQL aggregation:
![Telemetry Ingestion Summary](./screenshots/01-telemetry-ingestion-summary.png)

### 2. Adversary Simulation & KQL Detection (`T1136.001` & `T1059.001`)
Executed controlled simulations on a monitored Windows Server VM (`net user` local admin creation, `auditpol` modification, and Base64-encoded PowerShell execution) and validated query detection:
![Local Admin Detection KQL](./screenshots/03-local-admin-detection-kql.png)

### 3. Near Real-Time (NRT) Incidents & Automated SOAR Triage
Verified NRT rule firing and confirmed that the Sentinel Automation Rule automatically transitioned incidents to `Active`, assigned ownership, and linked raw event evidence:
![Triggered NRT Incidents and SOAR Automation](./screenshots/04-triggered-incidents-and-soar.png)

### 4. Endpoint Adversary Simulation (`RunPowerShellScript`)
Executed controlled PowerShell commands on the monitored Windows Server VM to generate local persistence (`T1136.001`) and Base64 execution (`T1059.001`) telemetry:
![Attack Simulation Run Command](./screenshots/02-attack-simulation-run-command.png)

### 5. Threat Intelligence Ingestion & Hunting (`ThreatIntelIndicators`)
Verified external TAXII / Threat Intelligence indicators flowing into the workspace for automated IOC correlation:
![Threat Intelligence Hunting](./screenshots/05-threat-intel-hunting.png)

---

## 🛠️ Engineering Challenges & FinOps Optimization
* **SIEM Cost Management:** Configured **Log Analytics Daily Ingestion Caps** and **Azure Cost Management budget alerts**, alongside strict VM deallocation schedules, to prevent runaway cloud ingestion and compute costs.
* **Authentication & Environment Troubleshooting:** Resolved Entra ID Security Defaults (`AADSTS530035`) and guest-tenant CLI token restrictions during Azure ML / `msticpy` notebook testing by enforcing tenant-scoped authentication and explicit device-code flows.
* **Operational Security (OPSEC):** Sanitized all exported configurations, queries, and portal screenshots to scrub Tenant IDs, Subscription IDs, Workspace IDs, and personal email identifiers prior to publication.
