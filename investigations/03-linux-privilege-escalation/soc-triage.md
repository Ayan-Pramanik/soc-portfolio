# SOC Triage - Linux Privilege Escalation via Sudo

## Case Information

| Field | Value |
|---|---|
| Case ID | SOC-003 |
| Host | `LINUX-SOC-01` |
| Target IP | `192.168.122.30` |
| Source Account | `labuser` |
| Elevated Account | `root` |
| Technique | Sudo |
| Severity | High |
| Disposition | True Positive — Authorized Security Testing |

---

## Alert Validation

Sudo-related activity was detected for `labuser`.

Initial review showed that the account first performed normal identity checks and then executed:

```bash
sudo -l
```

This was classified as **privilege enumeration**, not successful privilege escalation.

Subsequent events showed privileged commands requested as `root`:

```bash
sudo /usr/bin/id
sudo /usr/bin/whoami
```

Wazuh sudo telemetry identified:

- source user `labuser`
- destination user `root`
- command path
- TTY `/dev/pts/1`
- working directory `/home/labuser`

---

## Endpoint Confirmation

Linux Auditd confirmed that before escalation:

```text
auid=labuser
uid=labuser
euid=labuser
tty=pts1
ses=3
```

For `sudo /usr/bin/id`, PAM opened a successful sudo session for `root`, after which `/usr/bin/id` executed with:

```text
auid=labuser
uid=root
euid=root
ses=3
```

The same pattern was observed for `/usr/bin/whoami`.

---

## Triage Assessment

**Sudo enumeration observed:** Yes

**Successful privileged execution:** Yes

**Privilege escalation confirmed:** Yes

**Original account:** `labuser`

**Target account:** `root`

**Privileged commands:**

- `/usr/bin/id`
- `/usr/bin/whoami`

**Root shell obtained:** No

**Persistence observed:** No evidence observed

**Malware execution observed:** No

**Lateral movement observed:** No

---

## Analyst Decision

The alert was escalated because the activity progressed beyond privilege enumeration.

The evidence chain was:

```text
labuser
  ↓
sudo -l
  ↓
sudo /usr/bin/id
  ↓
successful PAM root session
  ↓
id executes as root
  ↓
sudo /usr/bin/whoami
  ↓
whoami executes as root
```

This provides sufficient evidence to classify the event as confirmed privilege escalation.

---

## Final Triage Disposition

**True Positive — Authorized Security Testing**

### Simulated Classification

**Successful Linux Privilege Escalation via Sudo**

### Severity

**High**
