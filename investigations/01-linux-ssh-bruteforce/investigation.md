# Investigation Report — SSH Brute-Force Attempt

## Case Information

| Field | Value |
|---|---|
| Case ID | SOC-001 |
| Incident Type | SSH Brute-Force Attempt |
| Detection Source | Wazuh SIEM |
| Affected Asset | `LINUX-SOC-01` |
| Target IP | `192.168.122.30` |
| Source IP | `192.168.122.1` |
| Severity | Level 10 |
| Status | Closed |
| Disposition | True Positive — Authorized Security Testing |

---

## 1. Alert Identification

While reviewing events in Wazuh Threat Hunting, multiple SSH authentication alerts were observed for `LINUX-SOC-01`.

The event sequence contained several related detections, including:

| Rule | Level | Description |
|---|---:|---|
| 5710 | 5 | SSH attempt to login using a nonexistent user |
| 5503 | 5 | PAM user login failed |
| 2502 | 10 | User missed the password more than one time |
| 5712 | 10 | SSH brute-force attempt against a nonexistent user |

Rule `5712` represented the highest-value alert for investigation because it correlated multiple SSH authentication failures into potential brute-force activity.

---

## 2. Initial Triage

The Rule `5712` alert was expanded to identify the affected system, source, authentication information, detection logic, and MITRE ATT&CK mapping.

The following information was extracted:

```text
Agent Name:       LINUX-SOC-01
Agent ID:         001
Agent IP:         192.168.122.30

Source IP:        192.168.122.1
Attempted Username: administrator

Decoder:          sshd
Log Source:       journald

Rule ID:          5712
Rule Level:       10

MITRE Technique:  T1110 — Brute Force
MITRE Tactic:     Credential Access
```

The alert indicated repeated attempts to authenticate to SSH using accounts that did not exist on the target system.

---

## 3. Raw Log Analysis

The `full_log` field contained the underlying authentication event:

```text
Failed password for invalid user administrator from 192.168.122.1 port 46860 ssh2
```

This log provides several useful investigation artifacts:

```text
Action:          Failed authentication
Account:         administrator
Account status:  Invalid / nonexistent user
Source IP:       192.168.122.1
Source port:     46860
Protocol:        SSH2
```

The event alone establishes an unsuccessful SSH authentication attempt.

However, a single failed login is not sufficient to conclude that brute-force activity occurred.

---

## 4. Correlated Event Analysis

The `previous_output` field contained multiple preceding authentication events.

The observed usernames included:

```text
fakeadmin
administrator
```

Multiple failed authentication events originated from the same source IP:

```text
192.168.122.1
```

The sequence can be represented as:

```text
192.168.122.1
      |
      +--> invalid user authentication
      |
      +--> invalid user authentication
      |
      +--> invalid user authentication
      |
      +--> repeated authentication failures
      |
      v
Wazuh correlation threshold reached
      |
      v
Rule 5712 — Level 10
```

This changed the context from an isolated authentication failure to a pattern consistent with brute-force activity.

---

## 5. Detection Timeline

Individual attempts against nonexistent users triggered Rule `5710`, which generated Level 5 alerts.

Wazuh then correlated repeated Rule `5710` matches.

The Rule `5712` configuration showed:

```text
Frequency:       8
Timeframe:       120 seconds
If_matched_sid:  5710
Same_source_ip:  true
```

Therefore, the detection sequence was:

```text
Failed SSH login
      ↓
Nonexistent account
      ↓
Rule 5710 — Level 5
      ↓
Repeated matching events
      ↓
8 events within 120 seconds
      ↓
Same source IP
      ↓
Rule 5712 — Level 10
      ↓
Potential SSH brute force
```

This demonstrates how Wazuh uses correlation to distinguish isolated authentication failures from repeated suspicious behavior.

---

## 6. Source and Destination Analysis

The authentication attempts originated from:

```text
192.168.122.1
```

The affected endpoint was:

```text
LINUX-SOC-01
192.168.122.30
```

Within the controlled lab environment, `192.168.122.1` was associated with the authorized Parrot OS/KVM host used to generate the authentication attempts.

The observed communication path was therefore:

```text
Parrot OS
192.168.122.1
      |
      | SSH
      v
LINUX-SOC-01
192.168.122.30
      |
      | Security telemetry
      v
Wazuh Agent
      |
      v
SOC-SIEM-01
192.168.122.10
```

This confirmed that the source was an authorized lab system rather than an unknown external host.

---

## 7. MITRE ATT&CK Analysis

Wazuh mapped the detection to:

### Tactic

**Credential Access**

### Technique

**T1110 — Brute Force**

The mapping is consistent with the observed behavior because repeated authentication attempts were made against the SSH service.

The activity represents an attempt to obtain access through repeated credential authentication rather than exploitation of a software vulnerability.

---

## 8. Compromise Assessment

A critical question during brute-force investigation is whether any authentication attempt eventually succeeded.

The evidence reviewed in this case showed repeated failed authentication attempts.

No successful SSH authentication was identified in the reviewed events.

Therefore, the available evidence supports an **attempted credential attack**, but does not indicate successful compromise of `LINUX-SOC-01`.

This distinction is important:

```text
Repeated failed authentication
            ≠
Confirmed compromise
```

Additional evidence would be required before concluding that unauthorized access occurred.

---

## 9. Incident Classification

### Detection Result

**True Positive**

The authentication attempts actually occurred and Wazuh correctly identified the repeated behavior.

### Context

**Authorized Security Testing**

The activity was intentionally generated from an authorized system within the SOC lab.

### Final Disposition

**True Positive — Authorized Security Testing**

No containment or remediation was required.

---

## 10. Response Actions for a Real Incident

If the source IP were unknown or unauthorized, the investigation would continue rather than closing at the brute-force alert.

Priority actions would include:

1. Search for successful SSH authentication after the failed attempts.
2. Correlate successful logins with the same source IP.
3. Identify all accounts targeted by the source.
4. Determine whether privileged accounts were targeted.
5. Review processes and commands executed after any successful session.
6. Examine `sudo` and privilege-escalation activity.
7. Search for persistence mechanisms or newly created accounts.
8. Review outbound network activity from the affected endpoint.
9. Block or contain the source where appropriate.
10. Reset potentially compromised credentials.
11. Escalate the incident if evidence of unauthorized access is identified.

A successful authentication immediately following repeated brute-force attempts would substantially increase the priority of the incident.

---

## 11. Conclusion

The investigation confirmed repeated SSH authentication attempts against nonexistent accounts on `LINUX-SOC-01`.

Wazuh first detected the individual authentication failures and then correlated repeated Rule `5710` events from the same source IP into the higher-severity Rule `5712` brute-force alert.

Analysis identified:

- the affected endpoint;
- the originating source IP;
- the attempted usernames;
- the underlying authentication logs;
- the correlation logic;
- and the associated MITRE ATT&CK technique.

No successful authentication was identified in the evidence reviewed.

The incident was therefore classified as a **True Positive — Authorized Security Testing** and closed without containment.