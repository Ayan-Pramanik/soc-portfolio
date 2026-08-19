# Detection Analysis - Linux Privilege Escalation via Sudo

## Detection Objective

Detect and validate user-driven Linux privilege escalation performed through `sudo`.

The objective is not merely to detect execution of the `sudo` binary, but to determine whether:

1. an interactive user invoked sudo,
2. the target execution identity was `root`,
3. authorization succeeded,
4. a target command actually executed as root.

---

## Data Sources

### Wazuh Sudo Telemetry

Wazuh parsed Linux sudo logs and exposed fields including:

- source user
- destination user
- command
- working directory
- TTY
- rule ID
- rule description

Relevant observed rules included:

| Rule ID | Detection Role |
|---|---|
| `5403` | Initial sudo command execution |
| `5402` | Successful sudo to root |

---

### Linux Auditd

Auditd provided low-level process and PAM session evidence.

Important fields included:

| Field | Purpose |
|---|---|
| `auid` | Original authenticated identity |
| `uid` | Current process user |
| `euid` | Effective process user |
| `ses` | Audit session identifier |
| `tty` | Terminal context |
| `comm` | Process name |
| `exe` | Executable |
| `EXECVE` | Command arguments |
| `USER_START` | PAM session open |
| `USER_END` | PAM session close |

---

## Detection Sequence

The observed escalation chain was:

```text
Normal labuser execution
        ↓
sudo -l
        ↓
sudo /usr/bin/id
        ↓
PAM session open for root
        ↓
id executes as uid=0
        ↓
sudo /usr/bin/whoami
        ↓
PAM session open for root
        ↓
whoami executes as uid=0
```

This sequence provides significantly stronger evidence than a standalone sudo alert.

---

## Privilege Enumeration vs Privilege Escalation

### Privilege Enumeration

```bash
sudo -l
```

was detected before the root commands.

Auditd showed the sudo process with an elevated effective identity because sudo is a privileged execution mechanism.

This should be interpreted as:

**Privilege capability discovery**

rather than:

**Confirmed privilege escalation**

---

### Confirmed Privilege Escalation

Higher-confidence evidence appeared when:

```bash
sudo /usr/bin/id
```

and:

```bash
sudo /usr/bin/whoami
```

were followed by successful PAM root sessions and resulting child processes with:

```text
uid=root
euid=root
```

while preserving:

```text
auid=labuser
ses=3
```

This correlation confirms that the original user caused root-level process execution.

---

## Strong Detection Conditions

A high-confidence sudo privilege-escalation analytic should prioritize correlation of:

```text
interactive user
      +
sudo invocation
      +
dstuser=root
      +
specific target command
      +
successful PAM session
      +
root child process
```

Useful additional correlation fields include:

- same audit session
- original AUID
- TTY
- working directory
- process ancestry
- command arguments
- timestamps

---

## False-Positive Considerations

Legitimate administrators frequently use sudo.

Therefore, successful sudo activity is not automatically malicious.

Production triage should consider:

- whether the user is authorized for privileged administration
- whether the command is expected
- whether the host is normally administered by that user
- whether the time and source are expected
- whether additional suspicious activity occurred before or after elevation

---

## Root-Context Noise

A Linux process can sometimes appear with:

```text
auid=<user>
uid=root
euid=root
```

during normal privileged system processing.

This pattern alone should not trigger a confirmed privilege-escalation conclusion.

The SOC-003 investigation demonstrated that strong confirmation requires command and session context.

---

## Detection Tuning Opportunity

A practical detection model could assign different severity levels:

### Lower Severity

```text
sudo -l
```

Interpretation:

**Privilege enumeration**

### Medium / Contextual

```text
sudo <expected-admin-command>
```

Interpretation:

**Privileged execution requiring user/context validation**

### High Severity

```text
non-admin user
+
successful sudo to root
+
unexpected command
+
root child process
```

Interpretation:

**Potential privilege escalation**

### Critical Context

Add higher priority when successful root execution is followed by:

- account creation
- sudoers modification
- SSH key modification
- persistence creation
- credential access
- security control tampering
- lateral movement

---

## MITRE ATT&CK Mapping

### T1548.003 — Abuse Elevation Control Mechanism: Sudo and Sudo Caching

Supported by the observed use of sudo to execute commands under the root account.

Wazuh also mapped the relevant sudo event to `T1548.003`.

---

## Detection Limitations

### Authorized Administration

Legitimate sudo use can match the same technical pattern.

Authorization context is required for final incident classification.

### Shell Builtins

Not every user action will generate a separate `execve` event.

### Sudo Configuration

Behavior varies depending on:

- sudoers configuration
- NOPASSWD settings
- command restrictions
- cached sudo credentials
- PAM configuration

### Root Identity Alone

A root UID does not identify how or why the process obtained privilege.

Correlation with authentication and parent process evidence is required.

---

## Validation Result

**PASS**

The lab successfully demonstrated detection and confirmation of:

```text
sudo enumeration
        ↓
successful sudo authorization
        ↓
root-level command execution
```

The exercise also validated the analytical distinction between sudo-related telemetry and confirmed privilege escalation.

---

## Final Detection Assessment

The strongest evidence in SOC-003 was the correlation of:

- `labuser` as the original AUID
- interactive sudo execution
- destination account `root`
- explicit privileged command
- successful PAM root session
- child process executing as root
- consistent audit session ID

This combination provides a defensible, high-confidence privilege-escalation detection.
