# Detection Analysis — Linux Account Creation and Privileged Group Assignment

## Detection Goal

Detect unauthorized account creation and privileged group changes while distinguishing command intent from actual resulting state.

---

## Relevant Data Sources

- Wazuh authentication events
- Linux Auditd process telemetry
- sudo/PAM logs
- user/group management logs
- `/etc/passwd`
- `/etc/shadow`
- `/etc/group`
- `/etc/gshadow`

---

## High-Value Utilities

```text
useradd
adduser
usermod
userdel
groupadd
groupmod
gpasswd
passwd
chpasswd
```

High-risk patterns include:

```text
usermod -aG sudo <user>
usermod -aG wheel <user>
usermod -u 0 <user>
```

---

## Confidence Model

### Medium/High

```text
useradd / adduser observed
```

Strong intent, but process execution alone may fail.

### High

```text
new user: name=<user> UID=<uid> ...
```

Direct outcome evidence.

### High

```text
usermod -aG sudo <user>
```

Strong privileged-group manipulation intent.

### Very High

```text
new account
+
privileged-group membership confirmed
+
password/key provisioned
+
successful login
```

---

## Detection Engineering Lessons

- Do not equate `execve success=yes` with business-level success.
- Preserve original attribution using AUID/session context.
- Alert more strongly on privileged group changes than ordinary account enumeration.
- Increase risk when a new account immediately receives a password, SSH key, or first successful login.
- Detect resulting state changes where possible, not only command execution.

---

## MITRE ATT&CK

### T1136.001 — Create Account: Local Account

SOC-005 directly demonstrated local account creation.

---

## Final Detection Lesson

```text
PROCESS TELEMETRY
      ↓
ACCOUNT-MANAGEMENT OUTCOME
      ↓
ENDPOINT STATE
      ↓
AUTHENTICATION CAPABILITY
      ↓
SUBSEQUENT USE
```

Each stage answers a different question and increases confidence.
