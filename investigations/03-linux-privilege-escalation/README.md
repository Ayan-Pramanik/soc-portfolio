# SOC-003 - Linux Privilege Escalation via Sudo

## Executive Summary

This investigation examines a simulated Linux privilege-escalation scenario in which the valid account `labuser` authenticated to `LINUX-SOC-01`, enumerated its sudo permissions, and then successfully executed commands as `root`.

The activity progressed from normal user-context execution to confirmed privileged command execution:

**`labuser` → `sudo -l` → `sudo /usr/bin/id` → root execution → `sudo /usr/bin/whoami` → root execution**

Wazuh sudo telemetry and Linux Auditd process records were correlated to distinguish sudo enumeration from actual privilege escalation.

The investigation confirmed successful privilege escalation through `sudo`. No evidence of persistence, malware execution, credential dumping, lateral movement, or destructive activity was identified during the investigated session.

**Final Disposition:** True Positive — Authorized Security Testing
**Simulated Incident Classification:** Successful Linux Privilege Escalation via Sudo
**Severity:** High

---

## Incident Overview

| Field | Value |
|---|---|
| Case ID | SOC-003 |
| Incident Type | Linux Privilege Escalation |
| Technique | Sudo |
| Target Host | `LINUX-SOC-01` |
| Target IP | `192.168.122.30` |
| Initial Account | `labuser` |
| Elevated Account | `root` |
| Access Method | SSH |
| Audit Session | `ses=3` |
| Interactive TTY | `pts1` |
| Privileged Child TTY | `pts2` |
| SIEM | Wazuh |
| Endpoint Telemetry | Linux Auditd |
| Severity | High |
| Disposition | True Positive — Authorized Security Testing |
| Investigation Date | 18 August 2026 |

> Timeline timestamps in this report use the endpoint Auditd local time.

---

## Scenario

The objective of SOC-003 was to generate and investigate a clean privilege-escalation sequence without persistence or unrelated attack activity.

The simulated activity was intentionally limited to:

1. Normal SSH access as `labuser`.
2. Verification of the initial user context.
3. Sudo-permission enumeration using `sudo -l`.
4. Execution of `/usr/bin/id` as `root`.
5. Execution of `/usr/bin/whoami` as `root`.
6. Session termination.

The central investigation question was:

> Did `labuser` actually execute commands as `root`, or were the observed root-context events simply normal privileged system activity?

---

## Detection

Wazuh generated sudo-related events that identified the source user, destination user, command, TTY, working directory, and sudo result.

Important detections included:

| Rule ID | Description / Role |
|---|---|
| `5403` | First sudo execution observed for the user |
| `5402` | Successful sudo to root executed |

A representative privileged event showed:

- **Source user:** `labuser`
- **Destination user:** `root`
- **Command:** `/usr/bin/id`
- **TTY:** `/dev/pts/1`
- **Working directory:** `/home/labuser`

The sudo log recorded:

```text
labuser : TTY=/dev/pts/1 ; PWD=/home/labuser ; USER=root ; COMMAND=/usr/bin/id
```

A later event recorded:

```text
labuser : TTY=/dev/pts/1 ; PWD=/home/labuser ; USER=root ; COMMAND=/usr/bin/whoami
```

These events established that `labuser` requested privileged execution as `root`.

---

## Investigation

### 1. Pre-Escalation User Context

Before using sudo, the session executed:

```bash
whoami
id
```

Auditd recorded both commands with:

```text
auid=labuser
uid=labuser
euid=labuser
tty=pts1
ses=3
cwd=/home/labuser
```

This established the initial execution context as the unprivileged `labuser` account.

---

### 2. Sudo Enumeration

The user then executed:

```bash
sudo -l
```

Auditd recorded:

```text
a0=sudo
a1=-l
auid=labuser
uid=labuser
euid=root
tty=pts1
ses=3
```

This activity represents **sudo permission enumeration**.

The `sudo` binary is designed to operate with elevated privilege, so observing `euid=root` on the `sudo -l` process alone does **not** prove successful privilege escalation.

At this point, the correct analyst conclusion was:

**Privilege escalation not yet confirmed.**

---

### 3. First Confirmed Privileged Command

The session then executed:

```bash
sudo /usr/bin/id
```

Auditd recorded the sudo invocation from the same interactive session:

```text
auid=labuser
uid=labuser
euid=root
tty=pts1
ses=3
```

A successful PAM session was then opened for:

```text
acct=root
exe=/usr/lib/cargo/bin/sudo
res=success
```

Immediately afterward, `/usr/bin/id` executed with:

```text
auid=labuser
uid=root
euid=root
ses=3
comm=id
```

This is direct endpoint evidence that a command initiated by the authenticated `labuser` session executed as `root`.

**Privilege escalation confirmed.**

---

### 4. Second Confirmed Privileged Command

The session subsequently executed:

```bash
sudo /usr/bin/whoami
```

Wazuh recorded:

- `srcuser=labuser`
- `dstuser=root`
- `command=/usr/bin/whoami`
- `tty=/dev/pts/1`
- `pwd=/home/labuser`

A successful sudo PAM session opened for `root`, followed by `/usr/bin/whoami` executing with:

```text
auid=labuser
uid=root
euid=root
ses=3
comm=whoami
```

This independently confirmed successful root-level command execution a second time.

---

## Why This Is Confirmed Privilege Escalation

SOC-002 demonstrated that the presence of:

```text
auid=labuser
uid=root
euid=root
```

does not automatically establish escalation because normal SSH/PAM/MOTD processes can execute with root context while retaining the original login AUID.

SOC-003 contains additional evidence that removes that ambiguity:

**Interactive `labuser` session**

→ **`sudo` invocation**

→ **specific target command**

→ **PAM root session opened successfully**

→ **child command executed as `uid=root euid=root`**

→ **same original `auid=labuser` and audit session**

The evidence therefore supports a confirmed privilege-escalation finding rather than an inference based only on UID fields.

---

## Process and Session Correlation

The strongest correlation fields were:

| Field | Value / Meaning |
|---|---|
| `auid` | `labuser` — original authenticated identity |
| `ses` | `3` — same audit session |
| `tty` | `pts1` for interactive sudo invocation |
| `srcuser` | `labuser` |
| `dstuser` | `root` |
| `command` | `/usr/bin/id`, `/usr/bin/whoami` |
| PAM account | `root` |
| PAM result | `success` |
| Resulting UID | `root` |
| Resulting EUID | `root` |

The privileged child commands appeared on `pts2`, but retained:

```text
auid=labuser
ses=3
```

and occurred within the successful sudo/PAM root sessions. This maintained attribution to the original SSH user.

---

## Investigation Timeline

| Time | Event | Assessment |
|---|---|---|
| 19:38:04.586 | `whoami` executed as `labuser` | Baseline identity |
| 19:38:06.267 | `id` executed as `labuser` | Baseline identity |
| 19:38:23.722 | `sudo -l` executed | Privilege enumeration |
| 19:39:00.258 | `sudo /usr/bin/id` invoked | Escalation attempt |
| 19:39:00.281 | PAM sudo session opened for `root` | Successful authorization |
| 19:39:00.284 | `/usr/bin/id` executed with `uid=root euid=root` | Privilege escalation confirmed |
| 19:39:00.292 | Root sudo session closed | Privileged command completed |
| 19:39:14.171 | `sudo /usr/bin/whoami` invoked | Second privileged execution |
| 19:39:14.200 | PAM sudo session opened for `root` | Successful authorization |
| 19:39:14.203 | `/usr/bin/whoami` executed with `uid=root euid=root` | Root execution confirmed |
| 19:39:14.210 | Root sudo session closed | Privileged command completed |
| 19:39:25.099 | SSH session closed | Investigation session ended |

---

## Privilege Escalation Assessment

**Privilege escalation was confirmed.**

Evidence supporting this conclusion:

- `labuser` initiated the sudo activity.
- `sudo -l` was observed before privileged execution.
- `/usr/bin/id` was requested with `USER=root`.
- `/usr/bin/whoami` was requested with `USER=root`.
- PAM opened successful sudo sessions for `acct=root`.
- The resulting commands executed with `uid=root` and `euid=root`.
- The processes retained `auid=labuser` and `ses=3`, preserving attribution to the original user session.

No interactive root shell was opened.

The escalation was limited to explicitly permitted commands.

---

## Persistence Assessment

No evidence of persistence was observed during the investigated session.

The investigation did not identify:

- systemd service creation
- service enablement
- cron modification
- startup-file modification
- new privileged account creation
- SSH authorized-key modification
- scheduled persistence

**Assessment: Persistence not observed.**

---

## MITRE ATT&CK Mapping

### T1548.003 — Abuse Elevation Control Mechanism: Sudo and Sudo Caching

The observed activity used `sudo` to execute commands as `root`.

Wazuh also mapped the sudo activity to:

**T1548.003 — Sudo and Sudo Caching**

This mapping is directly supported by the observed sudo execution and successful root-level command execution.

No persistence technique is assigned because no persistence behavior was observed.

---

## Analyst Assessment

The investigation established a clear escalation chain from an unprivileged interactive account to successful root-level command execution.

The most important analytical distinction was between:

```text
sudo -l
```

which represents privilege enumeration,

and:

```text
sudo /usr/bin/id
sudo /usr/bin/whoami
```

which resulted in successful privileged execution.

The presence of root-context processes alone was not used as the basis for the conclusion. The final verdict relied on correlated sudo logs, PAM session records, command arguments, audit identity, session identity, TTY context, and resulting process credentials.

---

## Evidence

### 1. Privilege Escalation Timeline

![Privilege Escalation Timeline](screenshots/privilege-escalation-timeline.png)

The Wazuh timeline shows the progression from normal user-context activity through sudo enumeration and privileged execution.

Expected evidence sequence:

```text
whoami / id as labuser
        ↓
sudo -l
        ↓
sudo /usr/bin/id
        ↓
root execution
        ↓
sudo /usr/bin/whoami
        ↓
root execution
```

---

### 2. Sudo Enumeration Event

![Sudo Enumeration Event](screenshots/sudo-enumeration-event.png)

This screenshot should show the `sudo -l` activity.

The event demonstrates privilege enumeration but should **not** be treated as proof of successful privilege escalation by itself.

---

### 3. Root ID Execution

![Root ID Execution](screenshots/sudo-root-id-event.png)

The Wazuh event shows:

| Field | Value |
|---|---|
| Source user | `labuser` |
| Destination user | `root` |
| Command | `/usr/bin/id` |
| TTY | `/dev/pts/1` |
| Working directory | `/home/labuser` |
| Rule ID | `5403` |
| MITRE Technique | `T1548.003` |

The raw sudo log records:

```text
labuser : TTY=/dev/pts/1 ; PWD=/home/labuser ; USER=root ; COMMAND=/usr/bin/id
```

This provides direct sudo-level evidence that `labuser` requested `/usr/bin/id` as `root`.

---

### 4. Root Whoami Execution

![Root Whoami Execution](screenshots/s​udo-root-whoami-event.png)

The event shows successful sudo execution of:

```text
/usr/bin/whoami
```

with:

- source user `labuser`
- destination user `root`
- working directory `/home/labuser`
- interactive TTY `/dev/pts/1`

The corresponding Auditd process executed with:

```text
auid=labuser
uid=root
euid=root
comm=whoami
ses=3
```

Together, the Wazuh and Auditd evidence confirms root-level execution.

---

## Evidence Chain

```text
SSH Session as labuser
        ↓
Pre-Escalation Identity Check
        ↓
sudo -l
        ↓
Privilege Enumeration
        ↓
sudo /usr/bin/id
        ↓
PAM Root Session Success
        ↓
id Executes as UID 0
        ↓
sudo /usr/bin/whoami
        ↓
PAM Root Session Success
        ↓
whoami Executes as UID 0
        ↓
SSH Session Closed
```

---

## Recommended Response

For an equivalent production incident, recommended actions would include:

1. Validate whether the sudo activity was authorized.
2. Review the affected user's sudo permissions.
3. Identify all privileged commands executed in the session.
4. Review PAM and sudo logs for additional elevation attempts.
5. Search for privileged file or configuration changes.
6. Investigate persistence mechanisms.
7. Review account and group modifications.
8. Review SSH activity from the originating source.
9. Rotate credentials if account compromise is suspected.
10. Preserve authentication, sudo, Auditd, and SIEM telemetry.

---

## Detection Engineering Lessons

This case demonstrated that detecting the `sudo` binary alone is insufficient to conclude successful privilege escalation.

A higher-confidence detection should correlate:

```text
Interactive user
      ↓
sudo execution
      ↓
target user = root
      ↓
specific command
      ↓
successful PAM sudo session
      ↓
child process uid/euid = root
```

The case also demonstrated the value of distinguishing:

**Privilege Enumeration**

from:

**Privilege Escalation**

`sudo -l` is an important signal, but successful root-level command execution provides much stronger evidence.

---

## Key Takeaways

- `sudo -l` is privilege enumeration, not proof of escalation.
- A sudo process with `euid=root` does not by itself prove that a privileged target command successfully executed.
- Successful PAM sudo session creation is strong supporting evidence.
- Resulting child process credentials provide endpoint confirmation.
- `auid` preserves attribution to the original authenticated user.
- Audit session IDs help correlate activity across privilege boundaries.
- Wazuh and Auditd provide complementary evidence.
- Privilege escalation conclusions should be based on correlated telemetry, not rule descriptions alone.

---

## Skills Demonstrated

- Wazuh SIEM investigation
- Linux sudo log analysis
- Linux Auditd analysis
- privilege-escalation investigation
- PAM session analysis
- process and session correlation
- alert validation
- false-positive avoidance
- root execution verification
- MITRE ATT&CK mapping
- SOC triage
- incident reconstruction
- detection engineering
- security incident documentation

---

## Detailed Analysis

Additional case documentation:

- [`soc-triage.md`](soc-triage.md) — initial alert validation and escalation decision
- [`investigation.md`](investigation.md) — detailed technical investigation
- [`detection.md`](detection.md) — detection analysis, limitations, and tuning opportunities

---

## Final Verdict

**Disposition:** True Positive — Authorized Security Testing

**Simulated Incident Classification:** Successful Linux Privilege Escalation via Sudo

**Severity:** High

**Initial Account:** `labuser`

**Elevated Account:** `root`

**Privilege Escalation:** Confirmed

**Privilege-Escalation Method:** `sudo`

**Privileged Commands:** `/usr/bin/id`, `/usr/bin/whoami`

**Root Shell:** Not obtained

**Persistence:** Not observed

**Credential Dumping:** Not observed

**Malware Execution:** Not observed

**Lateral Movement:** Not observed

The investigation successfully proved that an interactive `labuser` session used sudo to execute commands as `root`. The conclusion was supported by correlated Wazuh sudo telemetry, PAM session records, and Auditd process execution rather than by root-context fields alone.

---

### AI Assistance

ChatGPT by OpenAI was used to assist with report structure, technical explanation, and editorial review. All investigation steps, evidence collection, analysis, and final conclusions were performed and validated by the author.