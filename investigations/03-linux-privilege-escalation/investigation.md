# Investigation Report - Linux Privilege Escalation via Sudo

## Case Information

| Field | Value |
|---|---|
| Case ID | SOC-003 |
| Incident Type | Linux Privilege Escalation |
| Affected Asset | `LINUX-SOC-01` |
| Target IP | `192.168.122.30` |
| Initial Account | `labuser` |
| Elevated Account | `root` |
| Audit Session | `ses=3` |
| Detection Source | Wazuh |
| Endpoint Telemetry | Linux Auditd |
| Severity | High |
| Status | Closed |
| Disposition | True Positive — Authorized Security Testing |

> Timeline timestamps use endpoint Auditd local time.

---

## 1. Investigation Objective

The investigation was designed to determine whether sudo-related telemetry represented actual privilege escalation or merely normal privileged system activity.

The investigation focused on:

1. Establishing the initial user context.
2. Identifying sudo enumeration.
3. Determining whether privileged execution was authorized by PAM.
4. Confirming the credentials of the resulting child processes.
5. Preserving attribution to the original user.
6. Checking for persistence or additional post-escalation activity.

---

## 2. Baseline User Context

Before sudo activity, the interactive session executed:

```bash
whoami
id
```

Auditd recorded both commands as:

```text
auid=labuser
uid=labuser
euid=labuser
tty=pts1
ses=3
cwd=/home/labuser
```

This established that the session began in a non-root context.

---

## 3. Privilege Enumeration

At `19:38:23.722`, Auditd recorded:

```text
a0=sudo
a1=-l
```

with:

```text
auid=labuser
uid=labuser
euid=root
tty=pts1
ses=3
```

The command:

```bash
sudo -l
```

enumerates permitted sudo operations.

Although the sudo process showed elevated effective privileges, this was not treated as proof that the user had successfully executed a target command as root.

**Finding:** Privilege enumeration confirmed; privilege escalation not yet confirmed.

---

## 4. Privileged Execution — `/usr/bin/id`

At `19:39:00.258`, the session executed:

```bash
sudo /usr/bin/id
```

The sudo invocation remained attributable to:

```text
auid=labuser
tty=pts1
ses=3
```

At `19:39:00.281`, Auditd recorded:

```text
PAM:session_open
acct=root
exe=/usr/lib/cargo/bin/sudo
res=success
```

At `19:39:00.284`, `/usr/bin/id` executed with:

```text
auid=labuser
uid=root
gid=root
euid=root
ses=3
comm=id
```

The process executed successfully.

This established the first confirmed privilege-escalation event.

---

## 5. Privileged Execution — `/usr/bin/whoami`

At `19:39:14.171`, Auditd recorded:

```bash
sudo /usr/bin/whoami
```

The command originated from the same original audit session.

At `19:39:14.200`, PAM opened a successful sudo session for:

```text
acct=root
```

At `19:39:14.203`, `/usr/bin/whoami` executed with:

```text
auid=labuser
uid=root
gid=root
euid=root
ses=3
comm=whoami
```

This independently confirmed a second successful root-level execution.

---

## 6. Wazuh Sudo Correlation

Wazuh sudo events provided readable authentication and execution context.

The `/usr/bin/id` event included:

| Field | Value |
|---|---|
| `srcuser` | `labuser` |
| `dstuser` | `root` |
| `command` | `/usr/bin/id` |
| `tty` | `/dev/pts/1` |
| `pwd` | `/home/labuser` |
| Rule ID | `5403` |

The underlying sudo log recorded:

```text
labuser : TTY=/dev/pts/1 ; PWD=/home/labuser ; USER=root ; COMMAND=/usr/bin/id
```

The `/usr/bin/whoami` event similarly identified:

```text
srcuser=labuser
dstuser=root
command=/usr/bin/whoami
```

with a successful sudo-to-root rule.

---

## 7. Attribution Across the Privilege Boundary

The most important attribution field was:

```text
auid=labuser
```

The AUID remained associated with the privileged child commands even after their process credentials changed to root.

The same audit session identifier:

```text
ses=3
```

also persisted across the activity.

This allowed the investigation to attribute root-level command execution to the original `labuser` SSH session.

---

## 8. TTY Analysis

The interactive sudo commands were issued from:

```text
tty=pts1
```

The resulting privileged child commands appeared on:

```text
tty=pts2
```

This did not invalidate the correlation.

The root child processes:

- occurred immediately inside the sudo/PAM root session
- retained `auid=labuser`
- retained `ses=3`
- matched the exact commands requested through sudo

The privilege-escalation chain therefore remained intact.

---

## 9. Why Root Context Alone Was Insufficient

Previous Linux investigations demonstrated that legitimate SSH/PAM processes may show:

```text
auid=labuser
uid=root
euid=root
```

without user-driven escalation.

For SOC-003, the conclusion was not based solely on these fields.

The evidence additionally included:

- interactive sudo invocation
- target user `root`
- exact requested command
- successful PAM root session
- resulting child process
- root UID and EUID
- preserved AUID
- preserved audit session

This combination supports a confirmed privilege-escalation finding.

---

## 10. Persistence Assessment

No persistence-related changes were identified during the investigated session.

No evidence was observed of:

- systemd service creation
- service enablement
- cron modification
- SSH-key persistence
- startup-file modification
- new privileged account creation

**Finding:** Persistence not observed.

---

## 11. Root Shell Assessment

The user did not execute:

```text
sudo bash
sudo sh
sudo su
su -
```

No persistent interactive root shell was established.

The escalation was limited to explicitly permitted privileged commands.

**Finding:** Root shell not obtained.

---

## 12. Investigation Timeline

| Time | Event |
|---|---|
| 19:38:04.586 | `whoami` executed as `labuser` |
| 19:38:06.267 | `id` executed as `labuser` |
| 19:38:23.722 | `sudo -l` executed |
| 19:39:00.258 | `sudo /usr/bin/id` executed |
| 19:39:00.281 | PAM root sudo session opened successfully |
| 19:39:00.284 | `/usr/bin/id` executed as root |
| 19:39:00.292 | Root sudo session closed |
| 19:39:14.171 | `sudo /usr/bin/whoami` executed |
| 19:39:14.200 | PAM root sudo session opened successfully |
| 19:39:14.203 | `/usr/bin/whoami` executed as root |
| 19:39:14.210 | Root sudo session closed |
| 19:39:25.099 | SSH session closed |

---

## 13. MITRE ATT&CK Mapping

### T1548.003 — Abuse Elevation Control Mechanism: Sudo and Sudo Caching

The activity used `sudo` to execute commands under the `root` account.

This mapping is directly supported by the sudo and Auditd telemetry.

---

## 14. Analyst Conclusion

The investigation confirmed that `labuser` successfully crossed from an unprivileged user context into root-level command execution through sudo.

The key distinction was between:

```text
sudo -l
```

which represented enumeration,

and:

```text
sudo /usr/bin/id
sudo /usr/bin/whoami
```

which resulted in successful PAM-authorized root execution.

No evidence of persistence, malware execution, lateral movement, credential dumping, or destructive activity was observed.

---

## Final Disposition

**True Positive — Authorized Security Testing**

### Simulated Incident Classification

**Successful Linux Privilege Escalation via Sudo**

### Severity

**High**
