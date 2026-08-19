# SOC Analyst Portfolio

A hands-on security operations portfolio documenting alert triage, threat investigation, incident response, threat hunting, and detection engineering across Linux and Windows environments.

Each case is written as a practical SOC investigation and includes the available alert context, evidence, analysis process, MITRE ATT&CK mapping, verdict, and response recommendations. All attack activity is performed in an authorized lab environment for defensive security training.

## Featured Investigation

### [Case 01 — Linux SSH Brute-Force Detection and Investigation](investigations/01-linux-ssh-bruteforce/)

An investigation of repeated SSH authentication attempts against nonexistent users on a monitored Ubuntu endpoint. Wazuh correlated the underlying failures into a Level 10 brute-force alert.

Key findings:

- Wazuh Rule `5712` correlated eight Rule `5710` events within 120 seconds.
- All attempts originated from the same authorized lab source.
- No successful SSH authentication was identified in the reviewed evidence.
- The activity was mapped to MITRE ATT&CK `T1110 — Brute Force`.
- Final disposition: **True Positive — Authorized Security Testing**.

Case materials:

- [Case overview](investigations/01-linux-ssh-bruteforce/README.md)
- [SOC triage notes](investigations/01-linux-ssh-bruteforce/soc-triage.md)
- [Investigation report](investigations/01-linux-ssh-bruteforce/investigation.md)
- [Detection analysis](investigations/01-linux-ssh-bruteforce/detection.md)
- Supporting Wazuh screenshots

## Investigation Roadmap

| Case | Investigation | Status |
|---:|---|---|
| 01 | [Linux SSH brute force](investigations/01-linux-ssh-bruteforce/) | Complete |
| 02 | Linux potential credential compromise | Planned |
| 03 | Linux privilege-escalation investigation | Planned |
| 04 | Linux persistence through systemd and cron | Planned |
| 05 | Windows brute force and account compromise | Planned |
| 06 | Windows suspicious PowerShell | Planned |
| 07 | Windows new administrator account | Planned |
| 08 | Windows persistence | Planned |
| 09 | Credential-access detection | Planned |
| 10 | Lateral-movement investigation | Planned |
| 11 | Phishing to endpoint compromise | Planned |
| 12 | Multi-stage incident response | Planned |
| 13 | Threat-hunting case | Planned |
| 14 | Malware IOC triage | Planned |
| 15 | SOC detection engineering | Planned |

## Skills Demonstrated

- Alert triage and validation
- Linux and Windows security monitoring
- Authentication and endpoint log analysis
- SIEM event correlation
- Incident scoping and compromise assessment
- Timeline and evidence analysis
- MITRE ATT&CK mapping
- Threat hunting and detection engineering
- Incident classification and response recommendations
- Technical security reporting

## Lab Technologies

- Wazuh SIEM and endpoint agents
- Linux and Windows endpoints
- Virtualized, isolated lab infrastructure
- Native operating-system authentication and security telemetry

The tools and data sources used by each investigation are documented inside its case directory.

## Repository Structure

```text
soc-portfolio/
├── README.md
└── investigations/
    ├── 01-linux-ssh-bruteforce/
    │   ├── README.md
    │   ├── soc-triage.md
    │   ├── investigation.md
    │   ├── detection.md
    │   └── screenshots/
    └── 02-... through 15-...
```

## Investigation Methodology

Cases generally follow this workflow:

1. Validate the alert against its underlying telemetry.
2. Identify the source, destination, affected assets, accounts, and timeframe.
3. Build an event timeline and determine the scope of activity.
4. Search for evidence of successful access or follow-on behavior.
5. Map the observed behavior to MITRE ATT&CK where supported by evidence.
6. Assign a verdict and document appropriate response actions.
7. Review the detection logic, strengths, limitations, and tuning opportunities.

## Responsible Use

This repository is intended for defensive cybersecurity education and portfolio demonstration. Testing is conducted only on systems that I own or am explicitly authorized to assess. IP addresses, usernames, and activity shown in the cases belong to an isolated lab environment and should not be treated as production indicators of compromise.

## AI Assistance Disclosure

ChatGPT by OpenAI was used as a learning and documentation assistant during the development of this SOC portfolio.

Its assistance included:

- helping structure investigation reports and SOC case documentation
- reviewing analyst reasoning and highlighting areas requiring stronger evidence
- helping distinguish confirmed evidence, analyst inference, and unconfirmed hypotheses
- assisting with MITRE ATT&CK mapping and detection-engineering explanations
- improving the clarity, formatting, and presentation of Markdown reports

All lab environments, attack simulations, commands, evidence collection, Wazuh investigations, screenshots, log analysis, and final analyst decisions were performed and validated by me.

AI-generated suggestions were reviewed against the underlying Wazuh, Auditd, authentication, and endpoint evidence before being included in the final reports.

The author takes responsibility for the accuracy and conclusions presented in this portfolio.
