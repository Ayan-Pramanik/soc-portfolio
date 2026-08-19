# Detection Analysis — Linux User-Level systemd Persistence

## Detection Objective

Detect meaningful Linux systemd persistence activity while reducing false positives caused by routine `systemctl` commands.

SOC-004 demonstrated that:

```text
systemctl executed
```

is a useful telemetry signal but not a sufficient persistence verdict.

---

## Data Sources

### Wazuh

Custom Rule `100105` alerted on execution of persistence-related utilities such as `systemctl`.

### Linux Auditd

Auditd captured:

- executable
- command arguments
- AUID
- UID/EUID
- TTY
- session context
- working directory
- process execution result

### Filesystem Artifacts

Endpoint verification provided:

- service unit
- target enablement symlink
- payload execution artifact

These were required to move from suspected to confirmed persistence.

---

## Observed Relevant Commands

```bash
systemctl --user daemon-reload
systemctl --user enable --now soc004-demo.service
systemctl --user is-enabled soc004-demo.service
systemctl --user status soc004-demo.service --no-pager
```

The highest-value command was:

```bash
systemctl --user enable --now soc004-demo.service
```

Auditd provided:

```text
a1=--user
a2=enable
a3=--now
a4=soc004-demo.service
```

---

## Noise Observed

The same broad rule also detected:

```text
systemctl --user set-environment ...
systemctl --user unset-environment ...
```

These were associated with session initialization/teardown rather than persistence.

This demonstrates why detections should evaluate arguments, not only executable names.

---

## Detection Confidence Model

### Low Confidence

```text
systemctl status
systemctl show
systemctl list-*
systemctl --user set-environment
systemctl --user unset-environment
```

These may be routine operational activity.

### Medium Confidence

```text
systemctl daemon-reload
systemctl --user daemon-reload
```

Potentially relevant when preceded by unit-file modification.

### High Confidence

```text
systemctl enable <unit>
systemctl reenable <unit>
systemctl --user enable <unit>
systemctl --user enable --now <unit>
```

These are strong persistence indicators but still require context and result validation.

### Very High Confidence

Correlate:

```text
new/modified service unit
        +
systemctl enable / enable --now
        +
*.target.wants symlink creation
        +
subsequent service execution
```

This provides strong evidence of persistence establishment.

---

## Recommended Detection Logic

A stronger analytic should consider:

```text
process = systemctl
AND
argument in (
    enable,
    reenable,
    preset
)
```

then correlate with:

```text
.service file creation/modification
OR
.target.wants symlink creation
```

Useful enrichment:

- username / AUID
- UID/EUID
- TTY
- SSH source
- service name
- unit path
- ExecStart target
- file owner
- first-seen service name
- whether the user normally manages services

---

## User-Level systemd Paths to Monitor

High-value locations include user-owned unit paths such as:

```text
~/.config/systemd/user/
~/.config/systemd/user/*.target.wants/
```

Detection should not focus only on:

```text
/etc/systemd/system/
```

because user-level persistence can be established without root.

---

## Service Content Analysis

When a new service is detected, inspect directives such as:

```text
ExecStart=
ExecStartPre=
ExecStartPost=
Environment=
EnvironmentFile=
WorkingDirectory=
WantedBy=
RequiredBy=
```

Suspicious signals may include:

- executables in writable user directories
- scripts under temporary directories
- hidden files
- interpreters with encoded commands
- network downloaders
- unexpected shell execution
- newly created binaries

SOC-004 deliberately used a benign marker-file action.

---

## ATT&CK Mapping

### T1543.002 — Create or Modify System Process: Systemd Service

The observed behavior created and enabled a systemd service for persistence.

---

## Detection Limitations

### Command Execution Does Not Prove State Change

Auditd `execve success=yes` establishes successful process execution, not necessarily successful semantic completion of the requested service operation.

### Legitimate Administration

Developers and administrators may legitimately enable user or system services.

### Incomplete Stdout

SIEM/Auditd process telemetry may not preserve the output of:

```bash
systemctl is-enabled
```

Therefore endpoint state or additional journal telemetry may be required.

### Session Noise

User-session initialization may invoke `systemctl --user` automatically.

### Boot Persistence Scope

An enabled user service does not automatically establish unconditional machine-boot execution. User-manager startup conditions must be considered separately.

---

## Detection Improvement for Rule 100105

Current broad behavior:

```text
systemctl → persistence-related utility alert
```

Recommended approach:

**Lower/noise tier**

```text
set-environment
unset-environment
status
show
list-*
is-active
```

**Investigation tier**

```text
daemon-reload
start
restart
```

**High-signal persistence tier**

```text
enable
reenable
preset
link
```

Further increase severity when correlated with new service-unit or target-wants filesystem activity.

---

## Validation Result

**PASS**

SOC-004 successfully demonstrated:

```text
systemctl command detection
        ↓
argument-level analysis
        ↓
suspected persistence
        ↓
filesystem validation
        ↓
confirmed persistence
```

---

## Final Detection Assessment

The best detection outcome is not:

> "`systemctl` was executed, therefore persistence occurred."

It is:

> "A user created/enabled a systemd unit, an enablement artifact was created for a target, and the configured service executed."

That distinction produces a much more defensible SOC finding.
