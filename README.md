# SOC Detection, Investigation & Incident Response Lab

- A hands-on Security Operations Center (SOC) laboratory built to demonstrate end-to-end security monitoring, detection engineering, threat investigation and incident response using Splunk SIEM.

- This project implements a multi-endpoint security monitoring environment using Windows and Linux virtual machines. 

- Security telemetry is collected, centralized and analyzed in Splunk to identify suspicious activities, generate alerts, investigate security events and document incident response procedures.

- The lab demonstrates practical SOC workflows through controlled attack simulations, custom SPL detections, MITRE ATT&CK mapping, investigation timelines and incident response procedures.

## Architecture
- **Host:** macOS
- **Monitored Endpoints:** Windows and Linux virtual machines
- **SIEM:** Locally hosted Splunk Enterprise
- **Log Collection:** Splunk-supported endpoint log forwarding
- **Security Testing:** Controlled activity within the laboratory environment
```text
                         ┌──────────────────────────────────────────┐
                         │                  KALI                    │
                         │                (Attacks)                 │
                         │                                          │
                         └────────────────────┬─────────────────────┘
                                              │
                                              ▼
                         ┌──────────────────────────────────────────┐
                         │                                          │
                         │             ENDPOINT ACTIVITY            │
                         │                                          │
                         └────────────────────┬─────────────────────┘
                                              │
                   ┌──────────────────────────┴──────────────────────────┐
                   │                                                     │
                   ▼                                                     ▼
     ┌────────────────────────────────┐              ┌────────────────────────────────┐
     │       WINDOWS ENDPOINT         │              │         LINUX ENDPOINT         │
     │                                │              │                                │
     │  • Sysmon                      │              │  • Linux Audit Logs            │
     │  • Windows Security Logs       │              │  • Authentication Logs         │
     │  • Security Auditing           │              │  • SSH Activity                │
     │  • PowerShell Logging          │              │  • System Logs                 │
     │                                │              │                                │
     └───────────────┬────────────────┘              └────────────────┬───────────────┘
                     │                                                │
                     ▼                                                ▼
     ┌────────────────────────────────┐              ┌────────────────────────────────┐
     │  SPLUNK UNIVERSAL FORWARDER    │              │  SPLUNK UNIVERSAL FORWARDER    │
     │                                │              │                                │
     │  Windows Log Forwarding        │              │  Linux Log Forwarding          │
     └───────────────┬────────────────┘              └─────────────────┬──────────────┘
                     │                                                 │
                     └────────────────────────┬────────────────────────┘
                                              │
                                              ▼ 
                         ┌──────────────────────────────────────────┐
                         │                                          │  
                         │                 SPLUNK                   │
                         │                                          │
                         │  • Receive and Index Security Logs       │
                         │  • SPL Searches                          │
                         │  • Detection Engineering                 │
                         │  • Alert Generation                      │
                         │                                          │
                         └────────────────────┬─────────────────────┘
                                              │
                                              ▼
                         ┌──────────────────────────────────────────┐
                         │                                          │
                         │             SOC OPERATIONS               │
                         │                                          │
                         │  • Alert Validation and Triage           │
                         │  • Event Correlation                     │
                         │  • Timeline and IOC Analysis             │
                         │  • Host, User and Process Investigation  │
                         │                                          │
                         └────────────────────┬─────────────────────┘
                                              │
                                              ▼
                        ┌───────────────────────────────────────────┐
                        │                                           │
                        │                MITRE ATT&CK               │
                        │(Technique Identification & Classification)│
                        │                                           │
                        └─────────────────────┬─────────────────────┘
                                              │
                                              ▼
                         ┌──────────────────────────────────────────┐
                         │                                          │
                         │            INCIDENT RESPONSE             │
                         │                                          │
                         │           • Containment                  │
                         │           • Eradication                  │
                         │           • Recovery                     │
                         │                                          │
                         └────────────────────┬─────────────────────┘
                                              │
                                              ▼
                         ┌──────────────────────────────────────────┐
                         │                                          │
                         │             SOC DASHBOARD                │
                         │                                          │
                         │         • Security Monitoring            │
                         │         • Detection Visibility           │
                         │         • Alert Overview                 │
                         │                                          │
                         └──────────────────────────────────────────┘
```
                                   

## Key Capabilities

| Area | Implementation |
|:---|:---|
| Security Monitoring | Centralized Windows and Linux telemetry |
| SIEM | Splunk Enterprise |
| Detection Engineering | Custom SPL-based security detections |
| Windows Monitoring | Security Event Logs, Sysmon, PowerShell |
| Linux Monitoring | Authentication, SSH and system logs |
| Alert Engineering | Threshold-based detection and alerting |
| Threat Investigation | Host, user, process, source IP and timeline analysis |
| Threat Classification | MITRE ATT&CK mapping |
| Incident Response | Investigation and response procedures |
| IOC Analysis | Indicator identification and correlation |
| Visualization | Splunk SOC dashboard |

## Detection Coverage

| Detection | Data Source | MITRE ATT&CK |
|:---|:---|:---|
| Windows Brute Force | Windows Security Logs | T1110 |
| Linux SSH Brute Force | Linux Authentication Logs | T1110 |
| Suspicious PowerShell Activity | Windows Process / PowerShell Telemetry | T1059.001 |
| Suspicious Process Execution | Sysmon | Behavior-dependent |
| Scheduled Task Persistence | Windows / Sysmon Telemetry | T1053.005 |
| Privilege-Related Activity | Windows Security Logs | Context-dependent |

## Investigation & Incident Response

Each investigation follows a structured SOC workflow:

1. Alert validation and triage
2. Host, user, and source identification
3. Event correlation and timeline construction
4. Process and network activity analysis
5. IOC identification and investigation
6. MITRE ATT&CK classification
7. Incident severity assessment
8. Containment, eradication, and recovery procedures
9. Investigation documentation and lessons learned

## Technology Stack

| Category | Technologies |
|:---|:---|
| SIEM | Splunk Enterprise |
| Query Language | SPL |
| Endpoint Telemetry | Sysmon, Windows Security Auditing |
| Operating Systems | macOS, Windows, Linux |
| Scripting | PowerShell |
| Security Framework | MITRE ATT&CK |
| Version Control | Git, GitHub |


## Documentation & Evidence

The repository contains implementation files and supporting technical documentation, including:

- Lab configuration and setup
- Splunk SPL detection rules
- Detection engineering matrix
- MITRE ATT&CK mappings
- Security investigation reports
- Incident response playbooks
- IOC analysis documentation
- Architecture diagrams
- Screenshots of implementation and testing

**Repository:** `soc-detection-response-platform`
