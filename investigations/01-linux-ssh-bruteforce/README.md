# SOC-001 - SSH Brute-Force Detection & Investigation with Wazuh

## Overview

This project documents the detection and investigation of an SSH brute-force attempt against a Linux endpoint in my home SOC lab.

Multiple SSH authentication attempts were generated from an authorized test system against nonexistent user accounts on a monitored Ubuntu endpoint. Wazuh initially detected the individual authentication failures and subsequently correlated the repeated events into a **Level 10 SSH brute-force alert**.

The objective of this investigation was not only to generate an alert, but to understand how the SIEM correlated the underlying authentication events, identify the source and target systems, map the activity to MITRE ATT&CK, and determine an appropriate incident verdict.

---

## Lab Environment

| System | Purpose | IP Address |
|---|---|---|
| Parrot OS | Analyst workstation / attack simulation | `192.168.122.1` |
| LINUX-SOC-01 | Monitored Ubuntu endpoint | `192.168.122.30` |
| SOC-SIEM-01 | Wazuh SIEM | `192.168.122.10` |

### Data Flow

```text
Parrot OS
192.168.122.1
      |
      | SSH authentication attempts
      v
LINUX-SOC-01
192.168.122.30
      |
      | Wazuh Agent telemetry
      v
SOC-SIEM-01
192.168.122.10
```

---

## Alert Summary

| Field | Observed Value |
|---|---|
| Alert | SSH brute-force attempt against nonexistent users |
| Affected Host | `LINUX-SOC-01` |
| Agent ID | `001` |
| Target IP | `192.168.122.30` |
| Source IP | `192.168.122.1` |
| Attempted Users | `fakeadmin`, `administrator` |
| Service | SSH |
| Decoder | `sshd` |
| Log Source | `journald` |
| Wazuh Rule | `5712` |
| Severity | Level 10 |
| MITRE ATT&CK | `T1110 — Brute Force` |
| MITRE Tactic | Credential Access |

---

## What Happened?

Repeated SSH login attempts were made against nonexistent accounts on `LINUX-SOC-01`.

Individual attempts generated lower-severity authentication alerts. Wazuh then correlated repeated Rule `5710` events originating from the same source IP.

The correlation condition observed for Rule `5712` was:

- **Frequency:** 8
- **Timeframe:** 120 seconds
- **Matched Rule:** 5710
- **Same source IP:** true

Once the correlation threshold was reached, Wazuh generated:

> **Rule 5712 — sshd: brute force trying to get access to the system. Non existent user.**

Severity was elevated to **Level 10**.

---

## Investigation Findings

Analysis of the alert identified `192.168.122.1` as the source of the authentication attempts and `LINUX-SOC-01` as the affected endpoint.

The event evidence contained failed authentication attempts against usernames including:

```text
administrator
fakeadmin
```

An example event recorded by the endpoint was:

```text
Failed password for invalid user administrator from 192.168.122.1 port 46860 ssh2
```

The surrounding events showed multiple authentication failures from the same source within a short period.

No successful authentication was identified in the evidence reviewed during this investigation.

---

## Verdict

### True Positive — Authorized Security Testing

The detection was classified as a **true positive** because the SSH authentication attempts actually occurred and matched Wazuh's brute-force correlation logic.

The activity originated from an authorized system within the lab and was intentionally generated for detection testing.

Therefore, no containment action was required.

Importantly, this was **not a false positive**: Wazuh correctly detected the behavior that occurred.

---

## MITRE ATT&CK Mapping

| Tactic | Technique | ID |
|---|---|---|
| Credential Access | Brute Force | T1110 |

---

## Key Takeaways

This investigation demonstrated how a SIEM can transform multiple low-level authentication events into a higher-confidence security alert through event correlation.

It also reinforced an important SOC investigation principle:

> A brute-force alert confirms repeated authentication attempts, but does not by itself prove that an account was compromised.

The next investigative priority in a real incident would be determining whether a successful authentication occurred after the failed attempts.

---

## Skills Demonstrated

- Wazuh SIEM
- Linux authentication log analysis
- Alert triage
- SSH security monitoring
- Event correlation analysis
- Source IP identification
- Timeline analysis
- MITRE ATT&CK mapping
- Incident classification
- True-positive validation

---

## Evidence

### 1. Threat Hunting Timeline

![Wazuh Threat Hunting Timeline](screenshots/threat-hunting-timeline.png)

The Threat Hunting timeline shows the sequence of SSH authentication alerts observed on `LINUX-SOC-01`.

Multiple failed authentication attempts against nonexistent user accounts generated Rule `5710` events, along with related authentication-failure alerts. Wazuh subsequently generated the higher-severity Rule `5712` SSH brute-force alert after the correlation conditions were satisfied.

This provides visual evidence of the progression from individual failed authentication events to a correlated brute-force detection.

---

### 2. Rule 5712 Event Details

![Rule 5712 Event Details](screenshots/rule-5712-event-details.png)

The expanded Rule `5712` event was reviewed to validate the alert against the underlying SSH authentication evidence.

Relevant fields observed in the event included:

* **Affected endpoint:** `LINUX-SOC-01`
* **Agent ID:** `001`
* **Target IP:** `192.168.122.30`
* **Source IP:** `192.168.122.1`
* **Attempted username:** `administrator`
* **Decoder:** `sshd`
* **Log source:** `journald`
* **Rule ID:** `5712`
* **Severity:** Level `10`
* **MITRE ATT&CK:** `T1110 — Brute Force`
* **MITRE Tactic:** `Credential Access`

The `full_log` field contained the underlying failed SSH authentication event:

`Failed password for invalid user administrator from 192.168.122.1 port 46860 ssh2`

The `previous_output` field contained preceding authentication events associated with the correlation. This helped validate that Rule `5712` represented a pattern of repeated authentication attempts rather than a single isolated failure.

---

### 3. Rule 5712 Detection Logic

![Wazuh Rule 5712 Details](screenshots/rule-5712-details.png)

The Rule `5712` details show the correlation logic Wazuh used to generate the brute-force alert.

| Parameter      | Observed Value        |
| -------------- | --------------------- |
| Rule ID        | `5712`                |
| Severity       | Level `10`            |
| Frequency      | `8`                   |
| Timeframe      | `120 seconds`         |
| Matched Rule   | `5710`                |
| Same Source IP | `true`                |
| MITRE ATT&CK   | `T1110 — Brute Force` |
| MITRE Tactic   | `Credential Access`   |

The detection correlates repeated Rule `5710` events originating from the same source IP within the configured time window.

This allows Wazuh to identify a repeated SSH authentication pattern and raise a higher-severity alert instead of treating each failed authentication attempt as an independent event.

---

Together, these artifacts provide three layers of evidence:

**Threat Hunting Timeline → Alert Event Evidence → Detection Logic**

They demonstrate what activity occurred, what evidence was contained within the resulting alert, and how Wazuh correlated the underlying authentication events into Rule `5712`.


## Detailed Analysis
- [SOC Triage](soc-triage.md)
- [Investigation Walkthrough](investigation.md)
- [Detection Analysis](detection.md)

---

### AI Assistance

ChatGPT by OpenAI was used to assist with report structure, technical explanation, and editorial review. All investigation steps, evidence collection, analysis, and final conclusions were performed and validated by the author.