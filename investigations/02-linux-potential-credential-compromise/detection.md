# Detection Analysis — SSH Authentication Followed by Post-Login Activity

## Detection Objective

Identify potentially compromised Linux accounts by correlating:

**Repeated SSH authentication failures**

with:

**subsequent successful authentication**

and:

**post-authentication process execution**

The objective is to provide stronger context than treating failed authentication, successful authentication, and endpoint activity as unrelated events.

---

## Data Sources

### SSH Authentication Telemetry

Authentication events were collected from Linux SSH/PAM logs through Wazuh.

Relevant detections included:

| Rule ID | Purpose                    |
| ------- | -------------------------- |
| `5760`  | SSH authentication failure |
| `5557`  | Password check failure     |
| `5503`  | PAM user login failure     |
| `2502`  | Repeated password failures |
| `5715`  | SSH authentication success |

---

### Linux Auditd

Auditd provided process-level visibility after authentication.

Relevant fields included:

| Field       | Detection Value                 |
| ----------- | ------------------------------- |
| `auid`      | Original authenticated identity |
| `uid`       | Process user                    |
| `euid`      | Effective process user          |
| `ses`       | Audit session ID                |
| `tty`       | Interactive terminal            |
| `comm`      | Process name                    |
| `exe`       | Executable path                 |
| `cwd`       | Working directory               |
| `EXECVE`    | Process arguments               |
| `PROCTITLE` | Command line                    |

---

## Authentication Correlation

The strongest authentication correlation was:

**Failed authentication**

* Account: `labuser`
* Source IP: `192.168.122.1`
* Source port: `59196`

followed by:

**Successful authentication**

* Account: `labuser`
* Source IP: `192.168.122.1`
* Source port: `59196`

The events also referenced the same SSH connection.

This is higher-confidence activity than either event viewed independently.

---

## Correlation Concept

A stronger SOC detection strategy can be represented as:

`Repeated Authentication Failures`

↓

`Same Valid Account`

↓

`Same Source IP`

↓

`Successful Authentication`

↓

`Interactive Session Established`

↓

`Discovery Commands Executed`

↓

`High-Priority Investigation`

This correlation answers a more useful question:

> Did repeated authentication failures eventually result in access?

rather than merely:

> Did authentication failures occur?

---

## Post-Authentication Detection

Custom Wazuh Auditd rules identified discovery commands executed by monitored users.

Observed commands included:

* `whoami`
* `id`
* `hostname`
* `uname`

These commands were associated with Rule `100101`.

The events were validated against raw Auditd records before being interpreted.

---

## User-Driven Execution Indicators

The manually executed commands shared several useful characteristics:

* `auid=labuser`
* `uid=labuser`
* `euid=labuser`
* `tty=pts0`
* `ses=4`
* `cwd=/home/labuser`
* parent process associated with the interactive Bash session

These characteristics helped distinguish interactive user activity from automatic login processes.

---

## Detection Noise Identified

Auditd captured a large number of helper and session-initialization processes.

Examples included:

* `systemd`
* `systemd-executor`
* `run-parts`
* `update-motd`
* `find`
* `grep`
* `uname`
* `systemctl`
* `gpg-agent`

Some of these commands overlapped with names commonly associated with attacker discovery or persistence activity.

Command name alone was therefore insufficient for reliable classification.

---

## Systemctl False-Positive Analysis

The existing custom rule treated execution of:

`systemctl`

as persistence-related activity.

Raw Auditd evidence showed examples such as:

`systemctl --user set-environment DBUS_SESSION_BUS_ADDRESS=...`

and:

`systemctl --user set-environment SSH_AUTH_SOCK=...`

These commands were associated with normal user-session initialization.

Executing `systemctl` alone does not establish persistence.

---

## Recommended Rule Tuning

Rule logic should distinguish between informational/session activity and stronger persistence indicators.

### Lower-Risk / Informational Examples

`systemctl --user set-environment`

`systemctl --user unset-environment`

`systemctl status`

`systemctl list-units`

`systemctl show`

These should not generate a high-severity persistence alert by themselves.

### Higher-Signal Examples

`systemctl enable <service>`

`systemctl reenable <service>`

creation or modification of a `.service` unit

followed by:

`systemctl daemon-reload`

and:

`systemctl enable <service>`

A combination of unit-file modification plus service enablement would provide substantially stronger evidence of persistence.

---

## Privilege-Escalation Detection Lesson

The investigation also showed why:

`auid=labuser`

combined with:

`uid=root`

or:

`euid=root`

must not automatically be classified as privilege escalation.

Normal privileged components of SSH/PAM login processing can retain the authenticated user's AUID while executing as root.

A stronger privilege-escalation detection should correlate:

* interactive terminal activity
* `sudo` or `su`
* command arguments
* successful PAM authorization
* execution identity changes
* parent/child process relationships
* subsequent root-context interactive activity

---

## Detection Enhancement Opportunity

A future custom correlation could prioritize:

`Multiple SSH Failures`

↓

`SSH Authentication Success`

↓

`Same Source IP`

↓

`Same Target Account`

↓

`Discovery Command within N Minutes`

↓

`High-Severity Potential Account Compromise`

This would provide a much more meaningful alert than separate notifications for each stage.

---

## MITRE ATT&CK Mapping

### T1078 — Valid Accounts

Supported because access was successfully obtained using the valid `labuser` account.

### T1082 — System Information Discovery

Supported by commands including:

`hostname`

and:

`uname -a`

### T1033 — System Owner/User Discovery

Supported by commands including:

`whoami`

and:

`id`

No privilege-escalation or persistence technique is assigned because the investigated evidence did not establish those behaviors.

---

## Detection Strengths

The combined detection strategy provides visibility across:

* authentication failures
* authentication success
* source IP correlation
* account correlation
* endpoint session creation
* post-login execution
* audit-session correlation

This provides significantly stronger incident context than analyzing individual alerts independently.

---

## Detection Limitations

### Legitimate Authentication Errors

A legitimate user may enter an incorrect password several times before successfully authenticating.

Context is therefore necessary before declaring account compromise.

### Shared or Trusted Source Infrastructure

Known administrative hosts may legitimately generate authentication failures followed by successful access.

Source reputation and asset context should be considered.

### Auditd Noise

Process-execution monitoring records both analyst-relevant commands and large numbers of system/helper processes.

Detection rules must account for parent process, arguments, TTY, working directory, and session context.

### Command Coverage

Shell builtins may not produce separate `execve` events.

Therefore, Auditd process telemetry should not be assumed to capture every command typed inside an interactive shell.

---

## Validation Result

**PASS**

The lab successfully demonstrated:

`Failed Authentication`

↓

`Successful Authentication`

↓

`Interactive Session`

↓

`Post-Authentication Discovery`

The investigation also demonstrated why raw-log validation and detection tuning are required before accepting alert descriptions at face value.

---

## Final Detection Assessment

The strongest SOC-002 detection is not any individual Wazuh rule.

It is the **correlation of multiple data sources and behaviors**:

* repeated authentication failures
* successful use of the same account
* same source IP
* interactive SSH session creation
* subsequent discovery commands

This combination provides strong evidence requiring investigation for potential valid-account compromise.
