# Investigation Report — Linux User-Level systemd Persistence

## Case Information

| Field | Value |
|---|---|
| Case ID | SOC-004 |
| Incident Type | Persistence |
| Asset | `LINUX-SOC-01` |
| IP | `192.168.122.30` |
| Account | `labuser` |
| Service | `soc004-demo.service` |
| SIEM | Wazuh |
| Endpoint Telemetry | Linux Auditd |
| Severity | High |
| Status | Closed |
| Disposition | True Positive — Authorized Security Testing |

---

## 1. Investigation Objective

Determine whether Wazuh persistence-related alerts represented:

1. normal `systemctl` usage,
2. an attempted persistence action,
3. or a successfully configured durable persistence mechanism.

The investigation intentionally separated **command execution** from **resulting system state**.

---

## 2. Authentication Context

Wazuh recorded successful SSH authentication for `labuser` from:

```text
192.168.122.1
```

to:

```text
LINUX-SOC-01 / 192.168.122.30
```

This established the user context preceding the persistence activity.

---

## 3. Normal systemd User-Session Noise

During login initialization, Wazuh/Auditd recorded commands such as:

```text
systemctl --user set-environment ...
```

and later:

```text
systemctl --user unset-environment ...
```

These events were associated with normal user-session environment handling.

They were not considered evidence of persistence.

This was important because Rule `100105` describes `systemctl` as a persistence-related utility even when the specific invocation is benign.

---

## 4. User-Driven Persistence Sequence

### daemon-reload

Auditd recorded:

```bash
systemctl --user daemon-reload
```

under:

```text
AUID=labuser
UID=labuser
EUID=labuser
tty=pts1
```

This indicated that the user systemd manager was instructed to reload unit configuration.

By itself, `daemon-reload` does not establish persistence.

---

### enable --now

The next high-value event was:

```bash
systemctl --user enable --now soc004-demo.service
```

Auditd captured:

```text
a0=systemctl
a1=--user
a2=enable
a3=--now
a4=soc004-demo.service
```

with:

```text
AUID=labuser
UID=labuser
EUID=labuser
tty=pts1
```

This was a strong indication of attempted persistence configuration.

However, process execution success was not treated as proof of the resulting enabled state.

**Assessment at this stage: Suspected persistence.**

---

## 5. Verification Commands

The user subsequently executed:

```bash
systemctl --user is-enabled soc004-demo.service
```

and:

```bash
systemctl --user status soc004-demo.service --no-pager
```

These commands supported the sequence but the CSV did not preserve their stdout.

Therefore, they established that verification was attempted, not the verification result itself.

---

## 6. Filesystem Persistence Artifact

Independent endpoint inspection identified:

```text
/home/labuser/.config/systemd/user/default.target.wants/soc004-demo.service
```

as a symbolic link to:

```text
/home/labuser/.config/systemd/user/soc004-demo.service
```

This was the decisive durable configuration artifact.

The symlink established that the service was enabled for the user's systemd `default.target`.

**Assessment updated: Persistence confirmed.**

---

## 7. Service Configuration

The service unit contained:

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

The configured action was intentionally harmless.

The important persistence-related configuration was:

```text
WantedBy=default.target
```

combined with the verified `default.target.wants` symlink.

---

## 8. Service Execution Confirmation

The file:

```text
/home/labuser/.soc004-persistence-ran
```

was present.

Its metadata included:

```text
Uid: 1001 / labuser
Gid: 1001 / labuser
Birth: 2026-08-18 21:30:19.783592477 +1000
```

The file matched the unit's configured:

```text
ExecStart=/usr/bin/touch /home/labuser/.soc004-persistence-ran
```

This confirmed execution of the service payload.

---

## 9. Privilege Analysis

The relevant user-driven `systemctl --user` events executed with:

```text
UID=labuser
EUID=labuser
```

No sudo or root privileges were required.

This is consistent with a user-owned systemd service under:

```text
/home/labuser/.config/systemd/user/
```

**Finding:** User-level persistence was established without privilege escalation.

---

## 10. Persistence Scope

The service was enabled for:

```text
default.target
```

in the `labuser` user systemd environment.

The evidence supports:

**Persistence across future applicable user systemd sessions.**

The investigation did not separately establish user lingering or another mechanism guaranteeing that the user's systemd manager starts at every machine boot without login.

Therefore:

**Unconditional machine-boot persistence was not established.**

---

## 11. Timeline

| Time | Event | Finding |
|---|---|---|
| 21:29:16 | SSH authentication/session for `labuser` | User context established |
| 21:30:08 | `systemctl --user daemon-reload` | Configuration reload |
| 21:30:19 | `systemctl --user enable --now soc004-demo.service` | Persistence attempt |
| 21:30:19.783 | Execution artifact created | Service payload executed |
| 21:30:47 | `systemctl --user is-enabled ...` | Verification command |
| 21:30:57 | `systemctl --user status ...` | Verification command |
| Post-event | `default.target.wants` symlink verified | Persistence confirmed |

---

## 12. Evidence Classification

### Confirmed Evidence

- successful SSH access as `labuser`
- `daemon-reload`
- `enable --now soc004-demo.service`
- `is-enabled` command
- `status` command
- activity executed as `labuser`
- user service unit present
- enablement symlink present
- execution marker file present

### Analyst Inference

The enabled service is configured for future execution when the applicable user `default.target` is reached.

### Unconfirmed / Not Observed

- automatic execution on every machine boot without a user-session condition
- root-level persistence
- privilege escalation
- malware
- credential access
- lateral movement
- destructive behavior

---

## 13. MITRE ATT&CK

### T1543.002 — Create or Modify System Process: Systemd Service

The persistence mechanism created and enabled a systemd service for repeated future execution.

**Tactic:** Persistence

---

## 14. Investigation Conclusion

Wazuh correctly surfaced `systemctl` as a persistence-related utility, but the alert description was insufficient to determine whether persistence had actually been established.

The investigation progressed through three analytical states:

```text
systemctl detected
        ↓
enable --now observed
        ↓
Suspected persistence
        ↓
enablement symlink verified
        ↓
service payload verified
        ↓
Confirmed persistence
```

This approach prevented an overconfident conclusion based only on a command name or rule description.

---

## Final Disposition

**True Positive — Authorized Security Testing**

### Simulated Incident Classification

**Confirmed Linux User-Level systemd Persistence**

### Severity

**High**
