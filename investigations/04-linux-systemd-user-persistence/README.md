# SOC-004 - Linux User-Level Persistence via systemd

## Executive Summary

SOC-004 investigated a controlled Linux persistence scenario in which the valid account `labuser` configured a **user-level systemd service** on `LINUX-SOC-01`.

Wazuh and Linux Auditd recorded the user executing:

```bash
systemctl --user daemon-reload
systemctl --user enable --now soc004-demo.service
systemctl --user is-enabled soc004-demo.service
systemctl --user status soc004-demo.service --no-pager
```

The SIEM evidence established that `labuser` attempted to enable and immediately start `soc004-demo.service`, but command execution alone was not treated as proof that persistence had actually been established.

The persistence state was independently verified from the endpoint. The investigation confirmed:

- the service unit existed under `/home/labuser/.config/systemd/user/`
- `default.target.wants/soc004-demo.service` existed as a symlink to the service unit
- the service's `ExecStart` directive created `/home/labuser/.soc004-persistence-ran`
- the execution artifact existed and was owned by `labuser`

This evidence confirmed **user-level systemd persistence** without requiring root privileges.

**Final Disposition:** True Positive — Authorized Security Testing
**Simulated Incident Classification:** Confirmed Linux User-Level systemd Persistence
**Severity:** High

---

## Incident Overview

| Field | Value |
|---|---|
| Case ID | SOC-004 |
| Incident Type | Persistence |
| Persistence Mechanism | systemd User Service |
| Target Host | `LINUX-SOC-01` |
| Target IP | `192.168.122.30` |
| Account | `labuser` |
| Access Method | SSH |
| Source IP | `192.168.122.1` |
| Service | `soc004-demo.service` |
| Service Unit | `/home/labuser/.config/systemd/user/soc004-demo.service` |
| Enablement Artifact | `/home/labuser/.config/systemd/user/default.target.wants/soc004-demo.service` |
| Execution Artifact | `/home/labuser/.soc004-persistence-ran` |
| Root Privileges Required | No |
| SIEM | Wazuh |
| Endpoint Telemetry | Linux Auditd |
| Severity | High |
| Disposition | True Positive — Authorized Security Testing |
| Investigation Date | 18 August 2026 |

---

## Scenario

The goal of SOC-004 was to distinguish:

```text
systemctl execution
```

from:

```text
confirmed durable persistence configuration
```

The lab intentionally created a harmless user-level systemd service:

```ini
[Unit]
Description=SOC-004 Persistence Demonstration

[Service]
Type=oneshot
ExecStart=/usr/bin/touch /home/labuser/.soc004-persistence-ran
RemainAfterExit=yes

[Install]
WantedBy=default.target
```

The service was enabled with:

```bash
systemctl --user enable --now soc004-demo.service
```

The payload was deliberately harmless and only created an empty marker file.

---

## Detection

Wazuh custom Rule `100105` generated alerts when `systemctl` was executed.

Relevant user-driven events included:

```text
systemctl --user daemon-reload
systemctl --user enable --now soc004-demo.service
systemctl --user is-enabled soc004-demo.service
systemctl --user status soc004-demo.service --no-pager
```

The strongest SIEM indicator was:

```text
a0="systemctl"
a1="--user"
a2="enable"
a3="--now"
a4="soc004-demo.service"
```

Auditd attributed this activity to:

```text
AUID="labuser"
UID="labuser"
EUID="labuser"
tty=pts1
```

This established that the persistence-related activity was performed by `labuser` without root execution.

---

## Important Analytical Distinction

### `systemctl` Does Not Equal Persistence

Execution of `systemctl` alone does not prove persistence.

Examples such as:

```bash
systemctl status ssh
systemctl --user status example.service
```

may be normal administrative or diagnostic activity.

Even a command such as:

```bash
systemctl --user enable --now soc004-demo.service
```

is initially evidence of an **attempt to change service state**.

The SIEM export showed that the command executed, but did not independently capture the command's stdout confirming the resulting state.

Therefore, the initial SOC assessment based on the Wazuh CSV alone was:

**Suspected persistence**

rather than:

**Confirmed persistence**

---

## Endpoint Verification

Persistence was promoted from suspected to confirmed only after the configuration artifacts were independently verified.

### Enabled Service Symlink

The endpoint contained:

```text
/home/labuser/.config/systemd/user/default.target.wants/soc004-demo.service
    ->
/home/labuser/.config/systemd/user/soc004-demo.service
```

This symlink is the durable configuration artifact demonstrating that the service was enabled for the user's `default.target`.

### Service Configuration

The unit file contained:

```ini
[Service]
Type=oneshot
ExecStart=/usr/bin/touch /home/labuser/.soc004-persistence-ran
RemainAfterExit=yes

[Install]
WantedBy=default.target
```

### Execution Artifact

The file:

```text
/home/labuser/.soc004-persistence-ran
```

existed on the endpoint.

Its metadata showed:

```text
Uid: 1001 / labuser
Gid: 1001 / labuser
Birth: 2026-08-18 21:30:19.783592477 +1000
```

This confirmed that the service payload executed.

---

## Evidence Chain

```text
SSH access as labuser
        ↓
User-level systemd configuration prepared
        ↓
systemctl --user daemon-reload
        ↓
systemctl --user enable --now soc004-demo.service
        ↓
Enablement attempted
        ↓
default.target.wants symlink verified
        ↓
Persistence configuration confirmed
        ↓
ExecStart payload executed
        ↓
.soc004-persistence-ran verified
```

---

## Investigation Timeline

| Time | Event | Assessment |
|---|---|---|
| 21:29:16 | SSH authentication/session for `labuser` | Initial access |
| 21:30:08 | `systemctl --user daemon-reload` | User systemd configuration reload |
| 21:30:19 | `systemctl --user enable --now soc004-demo.service` | Persistence enablement attempt |
| 21:30:19.783 | `.soc004-persistence-ran` created | Service execution confirmed |
| 21:30:47 | `systemctl --user is-enabled soc004-demo.service` | State verification command |
| 21:30:57 | `systemctl --user status soc004-demo.service --no-pager` | Service status inspection |
| Post-event verification | `default.target.wants` symlink inspected | Persistence confirmed |

> Times above are normalized to the endpoint's local AEST timeline. Wazuh display timestamps may appear approximately one second later for some Auditd events because of ingestion/display timing.

---

## User-Level vs System-Level Persistence

SOC-004 used:

```bash
systemctl --user
```

and stored the service under:

```text
/home/labuser/.config/systemd/user/
```

The service therefore belongs to `labuser`'s **systemd user manager**.

This differs from a system-wide service stored under locations such as:

```text
/etc/systemd/system/
```

which commonly requires administrative privileges.

### What Was Proven

The service was enabled for the user's:

```text
default.target
```

This establishes persistence across future applicable **user systemd sessions**.

### What Was Not Proven

The investigation did **not** separately establish that the user's systemd manager will start automatically at every machine boot without a login/session condition.

Therefore, this report does not claim unconditional boot-time persistence.

---

## Privilege Assessment

The relevant `systemctl --user` commands executed with:

```text
UID=labuser
EUID=labuser
```

No sudo or root execution was required for this persistence mechanism.

**Privilege escalation:** Not required for this persistence method.

This demonstrates an important SOC concept:

> Persistence can be established at user level without first obtaining root privileges.

---

## Noise Analysis

During SSH/login initialization, additional events such as:

```text
systemctl --user set-environment ...
systemctl --user unset-environment ...
```

were observed.

These were associated with user-session environment initialization and teardown.

They were **not** treated as evidence of persistence.

Rule `100105` therefore identifies a persistence-related utility, not persistence by itself.

Analysts must inspect:

- command arguments
- TTY
- session
- user identity
- target service
- filesystem/service artifacts
- resulting execution

before reaching a persistence conclusion.

---

## MITRE ATT&CK Mapping

### T1543.002 — Create or Modify System Process: Systemd Service

SOC-004 created and enabled a systemd service to obtain repeated future execution in the user's systemd environment.

**Tactic:** Persistence

No privilege-escalation technique is assigned because root privilege was neither required nor observed for the persistence mechanism.

---

## Analyst Assessment

### Confirmed Evidence

- `labuser` authenticated to `LINUX-SOC-01`.
- `labuser` executed `systemctl --user daemon-reload`.
- `labuser` executed `systemctl --user enable --now soc004-demo.service`.
- `labuser` later executed `is-enabled` and `status` checks.
- The service unit existed in the user's systemd configuration.
- The `default.target.wants` symlink existed and pointed to the service unit.
- The configured `ExecStart` payload produced `.soc004-persistence-ran`.
- The persistence mechanism operated under `labuser`, not root.

### Analyst Inference

The service was configured to be started when the applicable user systemd `default.target` is reached in future user-manager sessions.

### Not Established

- unconditional execution at every machine boot
- root-level persistence
- privilege escalation
- malware execution
- credential dumping
- lateral movement
- destructive activity

---

## Evidence

### 1. Persistence Timeline

![Persistence Timeline](screenshots/persistence-timeline.png)

The Wazuh timeline should show the relevant sequence:

```text
daemon-reload
        ↓
enable --now soc004-demo.service
        ↓
is-enabled soc004-demo.service
        ↓
status soc004-demo.service
```

Normal login-generated `set-environment` events should be excluded or clearly distinguished from the user-driven persistence sequence.

---

### 2. systemctl Enable Event

![systemctl Enable Event](screenshots/systemctl-enable-event.png)

The expanded Rule `100105` event should show:

```text
systemctl --user enable --now soc004-demo.service
```

with the important arguments:

```text
a1="--user"
a2="enable"
a3="--now"
a4="soc004-demo.service"
```

and user context:

```text
AUID="labuser"
UID="labuser"
EUID="labuser"
tty=pts1
```

This screenshot demonstrates the enablement action but is not used by itself as final proof of persistence.

---

### 3. Persistence Symlink

![Persistence Symlink](screenshots/persistence-symlink.png)

The endpoint verification should show:

```text
/home/labuser/.config/systemd/user/default.target.wants/soc004-demo.service
    ->
/home/labuser/.config/systemd/user/soc004-demo.service
```

This is the strongest durable configuration artifact proving that the service was enabled for the user's default systemd target.

---

### 4. Service Execution Artifact

![Service Execution Artifact](screenshots/service-execution-artifact.png)

The endpoint `stat` output should show the existence and metadata of:

```text
/home/labuser/.soc004-persistence-ran
```

This confirms execution of the service's harmless `ExecStart` payload.

---

## Recommended Production Response

For equivalent activity in a production environment:

1. Determine whether the user-level service is authorized.
2. Preserve the unit file and its metadata before modification.
3. Identify the service's `ExecStart`, `ExecStartPre`, and related directives.
4. Inspect symlinks under the user's systemd target directories.
5. Review user-level systemd journal activity.
6. Search for additional modified or newly created user service units.
7. Review SSH and authentication activity for the account.
8. Inspect payloads referenced by the service.
9. Search for additional persistence mechanisms.
10. Disable/remove malicious persistence only after evidence preservation.
11. Investigate account compromise if the activity was unauthorized.

---

## Detection Engineering Lessons

SOC-004 exposed an important weakness in a broad detection such as:

```text
systemctl executed
```

The same rule can alert on:

```text
systemctl --user set-environment
systemctl --user unset-environment
systemctl --user status
systemctl --user is-enabled
systemctl --user enable --now
```

These commands have very different security meanings.

A stronger detection should prioritize combinations such as:

```text
systemctl
+
enable / reenable / preset
+
specific unit name
+
interactive user context
```

Higher confidence can be obtained by correlating command telemetry with:

- creation/modification of `.service` files
- creation of `*.target.wants/` symlinks
- subsequent service execution
- unusual `ExecStart` targets
- unexpected user accounts
- non-standard unit paths

---

## Key Takeaways

- `systemctl` execution does not prove persistence.
- Rule descriptions must not substitute for artifact validation.
- `enable --now` is a strong persistence indicator but initially represents an attempted state change.
- A `*.target.wants/` symlink provides durable evidence of service enablement.
- Execution of the service payload is separate from proof that the service is configured for future execution.
- User-level persistence does not necessarily require root.
- `AUID`, `UID`, `EUID`, TTY, and command arguments are essential for attribution.
- Login-generated systemctl environment commands can create detection noise.
- Persistence claims should distinguish user-session persistence from unconditional boot-time execution.

---

## Detailed Analysis

- [`soc-triage.md`](soc-triage.md) — Tier-1 validation and escalation decision
- [`investigation.md`](investigation.md) — detailed technical investigation and evidence correlation
- [`detection.md`](detection.md) — detection logic, false positives, limitations, and tuning

---

## Final Verdict

**Disposition:** True Positive — Authorized Security Testing

**Simulated Incident Classification:** Confirmed Linux User-Level systemd Persistence

**Severity:** High

**Persistence:** Confirmed

**Persistence Mechanism:** systemd user service

**Service:** `soc004-demo.service`

**Account:** `labuser`

**Root Required:** No

**Service Execution:** Confirmed

**Privilege Escalation:** Not observed / not required

**Unconditional Machine-Boot Execution:** Not established

**Malware Execution:** Not observed

**Credential Dumping:** Not observed

**Lateral Movement:** Not observed

SOC-004 successfully demonstrated the difference between a persistence-related command and confirmed persistence. The final conclusion was based on correlation between Wazuh/Auditd command telemetry, the enabled-service symlink, the service configuration, and the resulting execution artifact.

---

### AI Assistance

ChatGPT by OpenAI was used to assist with report structure, technical explanation, and editorial review. All investigation steps, evidence collection, analysis, and final conclusions were performed and validated by the author.