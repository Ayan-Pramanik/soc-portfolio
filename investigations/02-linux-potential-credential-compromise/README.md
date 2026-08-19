# SOC-002 - SSH Valid Account Compromise Investigation

## Executive Summary

This investigation examines a simulated Linux account-compromise scenario in which repeated failed SSH authentication attempts against the valid account `labuser` were followed by successful authentication from the same source IP.

After authentication, the account established an interactive Bash session and executed several discovery commands:

- `whoami`
- `id`
- `hostname`
- `uname -a`
- `ls`

Correlation between Wazuh authentication alerts and Linux Auditd telemetry allowed the activity to be reconstructed from the initial failed authentication attempts through successful access and subsequent post-login activity.

The investigation determined that the simulated activity represented a **True Positive — Suspected Valid Account Compromise**.

No evidence of privilege escalation, persistence, malware execution, credential dumping, or lateral movement was identified during the investigated session.

---

## Incident Overview

| Field | Value |
|---|---|
| Case ID | SOC-002 |
| Incident Type | Suspected Valid Account Compromise |
| Target Host | `LINUX-SOC-01` |
| Target IP | `192.168.122.30` |
| Target Account | `labuser` |
| Source IP | `192.168.122.1` |
| Access Method | SSH |
| Audit Session | `ses=4` |
| Interactive Terminal | `pts0` |
| Severity | High |
| Disposition | True Positive — Authorized Security Testing |
| SIEM | Wazuh |
| Endpoint Telemetry | Linux Auditd |
| Investigation Date | 18 August 2026 |

---

## Scenario

The objective of this lab was to simulate and investigate a realistic SSH credential-compromise scenario against a valid Linux account.

Unlike SOC-001, where the SSH attempts targeted nonexistent usernames and never resulted in successful access, this scenario was designed to determine what happens when repeated authentication failures are followed by a successful login.

The simulated activity followed this sequence:

1. Multiple SSH authentication attempts were made against the valid account `labuser`.
2. Several password attempts failed.
3. A successful SSH authentication occurred from the same source.
4. An interactive Bash session was established.
5. Basic host and user discovery commands were executed.
6. The SSH session was terminated.

The investigation therefore focused not only on authentication alerts, but also on determining what occurred after access was obtained.

---

## Detection

The initial detection consisted of repeated SSH authentication failures against the valid Linux account `labuser`.

Relevant Wazuh authentication rules included:

| Rule ID | Description |
|---|---|
| `5760` | SSH authentication failed |
| `5557` | Password check failed |
| `5503` | PAM user login failed |
| `2502` | Repeated password failures |
| `5715` | SSH authentication success |

The key escalation point in the investigation was the transition from repeated authentication failures to a successful SSH login.

A failed authentication alert alone does not establish compromise.

However:

**Repeated Failures → Successful Authentication → Interactive Activity**

creates a much higher-risk pattern that requires investigation.

---

## Authentication Correlation

One of the final failed SSH authentication events showed:

- **Target account:** `labuser`
- **Source IP:** `192.168.122.1`
- **Source port:** `59196`
- **Target:** `LINUX-SOC-01`
- **Result:** Authentication failed
- **Rule:** `5760`

The underlying SSH log showed:

```text
Failed password for labuser from 192.168.122.1 port 59196 ssh2
```

A subsequent authentication-success event showed:

- **Target account:** `labuser`
- **Source IP:** `192.168.122.1`
- **Source port:** `59196`
- **Target:** `LINUX-SOC-01`
- **Result:** Authentication successful
- **Rule:** `5715`

The raw SSH log showed:

```text
Accepted password for labuser from 192.168.122.1 port 59196 ssh2
```

The failed and successful events matched on:

- account
- source IP
- source port
- destination host
- SSH connection context

This established a direct relationship between the failed authentication attempts and the subsequent successful login.

---

## Investigation

### Successful SSH Login

Linux Auditd confirmed that the successful SSH connection created an authenticated session for `labuser`.

The login event identified:

- `auid=labuser`
- source address `192.168.122.1`
- terminal `/dev/pts/0`
- audit session `ses=4`
- result `success`

An interactive Bash shell was then established under the authenticated account.

The shell executed with:

- `auid=labuser`
- `uid=labuser`
- `euid=labuser`
- `tty=pts0`
- `ses=4`
- `cwd=/home/labuser`

This provided the correlation point for identifying subsequent interactive activity.

---

## Post-Authentication Discovery

Several commands were executed after the successful SSH login.

### `whoami`

The `whoami` command was executed from the interactive SSH session. This command identifies the current effective user.

### `id`

The `id` command was executed shortly afterward. This command provides user ID, group ID, and group membership information.

### `hostname`

The `hostname` command was executed to identify the system.

### `uname -a`

The following command was observed:

```bash
uname -a
```

This provided operating-system and kernel information.

### `ls`

Directory contents were enumerated using:

```bash
ls
```

The confirmed post-authentication commands were:

```text
whoami
id
hostname
uname -a
ls
```

These commands were consistent with basic user and system discovery after obtaining access.

---

## Investigation Timeline

| Approx. Time | Event |
|---|---|
| 14:41:18 | PAM authentication failure |
| 14:41:20 | SSH authentication failed |
| 14:41:22 | Password check failed |
| 14:41:24 | Additional SSH authentication failure |
| 14:41:28 | Password check failed |
| 14:41:30 | Repeated password failures — Rule `2502` |
| 14:41:34 | Additional authentication failure |
| 14:41:35 | Failed SSH password for `labuser` |
| 14:41:39 | Password accepted for `labuser` |
| 14:41:40 | Successful SSH login recorded |
| 14:41:40 | Interactive Bash session established |
| 14:41:54 | `whoami` executed |
| 14:41:56 | `id` executed |
| 14:42:01 | `hostname` executed |
| 14:42:05 | `uname -a` executed |
| 14:42:10 | `ls` executed |
| 14:42:13 | SSH session closed |

The full timeline is documented separately in [`timeline.md`](timeline.md).

---

## Distinguishing User Activity from Login Noise

The Auditd telemetry contained significantly more activity than the commands manually executed during the SSH session.

Immediately after authentication, several processes appeared, including:

- `systemd`
- `systemd-executor`
- `systemctl`
- `sh`
- `run-parts`
- `update-motd`
- `landscape-sysinfo`
- `find`
- `grep`
- `uname`
- `gpg-agent`

Some processes also appeared with:

```text
auid=labuser
uid=root
euid=root
```

At first glance, this could appear to indicate privilege escalation.

However, further investigation showed that many of these processes were automatically executed as part of normal SSH, PAM, systemd, and MOTD session initialization.

For example, the login process executed:

```text
run-parts --lsbsysinit /etc/update-motd.d
```

which subsequently launched several helper utilities.

These processes were not manually executed by the authenticated user.

This demonstrated why process context must be reviewed before drawing conclusions from individual Auditd fields.

---

## AUID, UID and EUID Analysis

One of the most important lessons from the investigation was understanding the difference between `auid`, `uid`, and `euid`.

### AUID

`auid` identifies the original authenticated login identity.

In this investigation:

```text
auid=labuser
```

was retained throughout processes associated with the SSH session.

### UID

`uid` identifies the user under which the current process is executing.

### EUID

`euid` identifies the effective execution identity of the process.

Therefore, an event containing:

```text
auid=labuser
uid=root
euid=root
```

does **not automatically prove that `labuser` escalated privileges**.

The analyst must also review:

- parent process
- command arguments
- terminal
- working directory
- audit session
- timing
- authentication events
- process ancestry

---

## Privilege Escalation Assessment

No confirmed privilege escalation was identified during the investigated session.

The interactive commands executed by `labuser` remained associated with:

```text
uid=labuser
euid=labuser
tty=pts0
ses=4
```

No confirmed interactive execution of `sudo`, `su`, `pkexec`, or a root shell was identified in the clean SOC-002 session.

Root-context processes observed during session startup were attributed to normal SSH/PAM/system initialization activity.

**Assessment: Privilege escalation not observed.**

---

## Persistence Assessment

Wazuh generated persistence-related alerts for `systemctl` execution.

Raw Auditd telemetry showed commands such as:

```text
systemctl --user set-environment
```

including environment configuration for:

- `DBUS_SESSION_BUS_ADDRESS`
- `GPG_AGENT_INFO`
- `SSH_AUTH_SOCK`

These commands were generated as part of the user's systemd session initialization.

The investigation did not identify:

- malicious service creation
- service enablement
- cron modification
- startup-script modification
- scheduled-task persistence
- new systemd unit files

Executing `systemctl` alone therefore did not establish persistence.

**Assessment: Persistence not observed.**

---

## Session Termination

Auditd recorded the SSH session closing successfully.

The session-close event identified:

- account `labuser`
- audit session `ses=4`
- source address `192.168.122.1`
- terminal `ssh`
- successful PAM session closure

This provided a clear endpoint for the investigated activity.

---

## MITRE ATT&CK Mapping

### T1078 — Valid Accounts

The activity ultimately used valid credentials for `labuser` to successfully authenticate through SSH.

This supports **T1078 — Valid Accounts**.

### T1033 — System Owner/User Discovery

The following commands were used to identify the current account context:

```text
whoami
id
```

This supports **T1033 — System Owner/User Discovery**.

### T1082 — System Information Discovery

The following commands were used to obtain system information:

```text
hostname
uname -a
```

This supports **T1082 — System Information Discovery**.

### Mapping Principle

MITRE ATT&CK techniques were only assigned where the observed telemetry directly supported the behavior.

No privilege-escalation or persistence technique was assigned because the evidence did not establish those actions.

---

## Analyst Assessment

The authentication pattern was suspicious because repeated failed SSH login attempts against the valid `labuser` account were followed shortly afterward by successful authentication from the same source.

The significance increased further when endpoint telemetry showed an interactive shell and subsequent discovery activity.

The confirmed activity was:

**Authentication Failures → Successful Valid-Account Authentication → Interactive Bash Session → User and System Discovery**

The telemetry did not identify evidence of:

- privilege escalation
- persistence
- credential dumping
- malware execution
- lateral movement
- destructive activity

The appropriate simulated incident classification was therefore:

**Suspected Valid Account Compromise**

with a severity of:

**High**

In a production SOC, authorization and user context would still need to be verified before declaring the account definitively compromised.

---

## Evidence

### 1. Authentication Timeline

![Authentication Timeline](screenshots/authentication-timeline.png)

The Wazuh Threat Hunting timeline shows the authentication sequence leading to successful access.

The timeline contains repeated authentication-related events including:

- SSH authentication failures
- PAM failures
- password check failures
- repeated-password-failure detection
- successful SSH authentication

This provides a visual reconstruction of:

**Repeated Authentication Failures → Successful Authentication**

The successful login materially changed the severity of the investigation because the activity progressed beyond unsuccessful access attempts.

---

### 2. Failed SSH Authentication Event

![Failed SSH Authentication](screenshots/auth-failure-event.png)

The expanded Wazuh Rule `5760` event shows the failed SSH authentication immediately before successful access.

| Field | Value |
|---|---|
| Target account | `labuser` |
| Source IP | `192.168.122.1` |
| Source port | `59196` |
| Target host | `LINUX-SOC-01` |
| Rule ID | `5760` |
| Result | Authentication failed |

The raw log showed:

```text
Failed password for labuser from 192.168.122.1 port 59196 ssh2
```

---

### 3. Successful SSH Authentication Event

![Successful SSH Authentication](screenshots/auth-success-event.png)

The expanded Wazuh Rule `5715` event shows successful SSH authentication shortly after the failed attempts.

| Field | Value |
|---|---|
| Target account | `labuser` |
| Source IP | `192.168.122.1` |
| Source port | `59196` |
| Target host | `LINUX-SOC-01` |
| Rule ID | `5715` |
| Result | Authentication successful |

The raw log showed:

```text
Accepted password for labuser from 192.168.122.1 port 59196 ssh2
```

The account, source address, source port, destination system, and SSH connection context matched the preceding failed event.

This provided the strongest authentication-level evidence that the failed attempts progressed into successful access.

---

### 4. Post-Authentication Discovery

![Post-Authentication Discovery](screenshots/post-auth-discovery.png)

After successful authentication, Wazuh detected several discovery commands through Linux Auditd telemetry.

Confirmed commands included:

```text
whoami
id
hostname
uname -a
```

These events provided evidence that activity continued after successful authentication rather than ending with the login itself.

The commands were consistent with basic user and system discovery.

---

## Evidence Chain

```text
Repeated SSH Authentication Failures
                ↓
        Valid Account: labuser
                ↓
Successful Authentication from Same Source
                ↓
       Interactive SSH Session
                ↓
      Post-Login Discovery
                ↓
        Session Termination
```

The combination of Wazuh authentication telemetry and Linux Auditd process telemetry allowed the activity to be reconstructed from initial access attempts through post-authentication activity.

---

## Recommended Response

For an equivalent production incident, recommended response actions would include:

1. Validate whether the login was authorized.
2. Temporarily restrict or disable the affected account if compromise is suspected.
3. Terminate suspicious active SSH sessions.
4. Rotate the affected credentials.
5. Review authentication activity from the source IP across other endpoints.
6. Investigate commands and processes executed after authentication.
7. Search for privilege escalation attempts.
8. Search for persistence mechanisms.
9. Review for lateral movement or additional account use.
10. Preserve authentication, Wazuh, Auditd, and relevant system logs.

---

## Detection Engineering Lessons

This investigation demonstrated that individual authentication alerts provide only part of the incident story.

A more useful detection strategy correlates:

```text
Repeated Authentication Failures
              ↓
Successful Authentication
              ↓
Interactive Session
              ↓
Post-Authentication Execution
```

This sequence provides significantly more context than analyzing each event independently.

The case also showed that process-name detection can generate misleading results.

For example, `systemctl` may be related to persistence, but execution of the binary alone does not prove persistence.

Similarly:

```text
auid=labuser uid=root euid=root
```

does not automatically prove privilege escalation.

Raw telemetry must be reviewed before accepting a detection description as an incident conclusion.

---

## Key Takeaways

- Failed SSH authentication does not automatically mean compromise.
- Successful authentication following repeated failures significantly increases risk.
- Valid-account activity requires context to determine whether access was authorized.
- Authentication logs show that access occurred.
- Endpoint telemetry shows what happened after access.
- Audit sessions are useful for correlating Linux activity.
- `auid`, `uid`, and `euid` must be interpreted correctly.
- Normal SSH/PAM login processes can appear suspicious without context.
- Process names alone are insufficient to prove attacker behavior.
- MITRE ATT&CK mappings should only be applied when supported by evidence.
- Raw log validation is essential before escalating an alert conclusion.

---

## Skills Demonstrated

This investigation demonstrates practical experience with:

- Wazuh SIEM
- Linux authentication log analysis
- SSH incident investigation
- Linux Auditd analysis
- alert validation
- event correlation
- session reconstruction
- process execution analysis
- authentication failure analysis
- valid-account compromise investigation
- false-positive analysis
- privilege-escalation assessment
- persistence assessment
- MITRE ATT&CK mapping
- detection engineering
- SOC triage
- incident documentation

---

## Detailed Analysis

Additional case documentation:

- [`soc-triage.md`](soc-triage.md) — initial alert validation and triage decision
- [`investigation.md`](investigation.md) — detailed technical investigation
- [`detection.md`](detection.md) — detection logic, limitations, and tuning opportunities
- [`timeline.md`](timeline.md) — reconstructed incident timeline

---

## Final Verdict

**Disposition:** True Positive — Authorized Security Testing

**Simulated Incident Classification:** Suspected Valid Account Compromise

**Severity:** High

**Affected Account:** `labuser`

**Affected Host:** `LINUX-SOC-01`

**Source IP:** `192.168.122.1`

**Successful Authentication:** Confirmed

**Post-Authentication Discovery:** Confirmed

**Privilege Escalation:** Not observed

**Persistence:** Not observed

**Credential Dumping:** Not observed

**Malware Execution:** Not observed

**Lateral Movement:** Not observed

The investigation successfully reconstructed a complete SSH credential-compromise scenario from repeated authentication failures through successful access and post-login discovery activity while avoiding unsupported conclusions about privilege escalation or persistence.

---

### AI Assistance

ChatGPT by OpenAI was used to assist with report structure, technical explanation, and editorial review. All investigation steps, evidence collection, analysis, and final conclusions were performed and validated by the author.