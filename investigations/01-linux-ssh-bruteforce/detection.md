# Detection Analysis — SSH Brute Force

## Detection Objective

Detect repeated SSH authentication attempts against nonexistent user accounts and distinguish repeated suspicious activity from isolated authentication failures.

---

## Data Source

The monitored endpoint was:

```text
LINUX-SOC-01
192.168.122.30
```

Authentication events were collected from:

```text
journald
```

Wazuh parsed the events using the:

```text
sshd
```

decoder.

---

## Primary Detection

### Wazuh Rule 5712

```text
Rule ID:      5712
Severity:     Level 10
Description:  sshd: brute force trying to get access to the system.
              Non existent user.
```

### Rule Groups

```text
authentication_failures
syslog
sshd
```

### MITRE ATT&CK Mapping

```text
Tactic:     Credential Access
Technique:  Brute Force
ID:         T1110
```

---

## Underlying Authentication Event

One of the events observed during testing was:

```text
Failed password for invalid user administrator from 192.168.122.1 port 46860 ssh2
```

The event contains several useful detection fields:

```text
Source IP:       192.168.122.1
Username:        administrator
Authentication:  Failed
Protocol:        SSH
Account status:  Invalid/nonexistent
```

Individual authentication attempts against nonexistent users were detected by Rule `5710`.

---

## Correlation Logic

The Rule `5712` details observed in Wazuh showed:

| Parameter | Value |
|---|---|
| Rule ID | `5712` |
| Frequency | `8` |
| Timeframe | `120` seconds |
| `if_matched_sid` | `5710` |
| `same_source_ip` | `true` |

Conceptually, the rule operates as:

```text
IF

    Rule 5710 is triggered repeatedly

AND

    the events originate from the same source IP

AND

    8 matching events occur

AND

    they occur within 120 seconds

THEN

    trigger Rule 5712
    severity = Level 10
```

---

## Detection Flow

```text
SSH authentication attempt
          |
          v
Nonexistent username
          |
          v
Rule 5710
Level 5
          |
          | repeated matches
          v
+-----------------------------+
| Correlation                 |
|                             |
| Frequency: 8                |
| Timeframe: 120 seconds      |
| Same source IP: true        |
+-----------------------------+
          |
          v
Rule 5712
Level 10
          |
          v
SSH Brute-Force Alert
```

This correlation provides more context than treating every authentication failure as an independent high-severity incident.

---

## Observed Activity

During the controlled test, authentication attempts originated from:

```text
192.168.122.1
```

and targeted:

```text
LINUX-SOC-01
192.168.122.30
```

Observed usernames included:

```text
fakeadmin
administrator
```

Wazuh detected the individual failures and subsequently generated Rule `5712` after the correlation conditions were satisfied.

---

## Why Correlation Matters

A single failed SSH authentication may occur for benign reasons, such as:

- mistyping a username;
- mistyping a password;
- using outdated credentials;
- or an incorrectly configured automated process.

Repeated failures from the same source within a short timeframe provide stronger evidence of potentially hostile behavior.

Therefore:

```text
Single authentication failure
           ↓
Lower-confidence event

Repeated related failures
           ↓
Pattern identified

Correlation threshold reached
           ↓
Higher-confidence alert
```

This is one of the primary advantages of SIEM correlation.

---

## Detection Strengths

Rule `5712` provides useful detection context by considering:

- repeated authentication failures;
- a defined time window;
- a common source IP;
- attempts against nonexistent accounts;
- and preceding SSH authentication events.

This makes the detection more meaningful than alerting at high severity on every individual failed login.

---

## Detection Limitations

The detection also has limitations.

### Low-and-Slow Attacks

An attacker who deliberately keeps authentication attempts below the frequency threshold may avoid triggering this specific correlation.

### Distributed Sources

Because the rule uses:

```text
same_source_ip = true
```

an attack distributed across multiple source IP addresses may not satisfy the same correlation condition.

### Legitimate Misconfiguration

Automated systems using incorrect or outdated credentials could potentially generate repeated authentication failures.

Context is therefore still required before determining malicious intent.

### Successful Authentication

Rule `5712` identifies brute-force-like authentication behavior, but does not by itself prove that the attacker successfully authenticated.

A separate investigation is required to establish compromise.

---

## Detection Enhancement Opportunities

A stronger detection strategy could correlate Rule `5712` with subsequent activity.

### Brute Force Followed by Successful Login

```text
Repeated SSH failures
          ↓
Rule 5712
          ↓
Successful SSH authentication
          ↓
Same source IP
          ↓
Higher-priority investigation
          ↓
Possible account compromise
```

This correlation would be particularly valuable because it changes the investigative question from:

> Did someone attempt to obtain access?

to:

> Did repeated authentication attempts result in successful access?

Additional useful correlations could include:

- successful login after repeated failures;
- successful privileged-user authentication;
- `sudo` activity following SSH login;
- new account creation;
- suspicious process execution;
- persistence-related changes;
- unusual outbound network connections;
- file modifications following authentication.

---

## Detection Validation

The detection was successfully validated in the lab.

Expected behavior:

```text
Repeated invalid SSH logins
        ↓
Rule 5710 events
        ↓
Correlation threshold
        ↓
Rule 5712
        ↓
Level 10 alert
```

Observed behavior matched the expected detection path.

### Validation Result

**PASS**

Wazuh successfully detected and correlated the simulated SSH authentication activity.

---

## Final Assessment

Rule `5712` successfully identified repeated SSH authentication attempts against nonexistent accounts from the same source IP.

The test demonstrated both **event-level detection** and **SIEM correlation**, while highlighting the need for additional investigation to determine whether repeated authentication failures resulted in successful compromise.