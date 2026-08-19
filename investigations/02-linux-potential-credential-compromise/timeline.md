# SOC-002 Investigation Timeline

## Timeline Scope

**Date:** 18 August 2026

**Affected endpoint:** `LINUX-SOC-01`

**Target account:** `labuser`

**Source IP:** `192.168.122.1`

**SSH audit session:** `ses=4`

**Interactive terminal:** `pts0`

---

## Authentication Phase

| Approx. Time | Event                             | Evidence / Interpretation                                |
| ------------ | --------------------------------- | -------------------------------------------------------- |
| 14:41:18     | Authentication failure            | PAM login failure observed                               |
| 14:41:20     | SSH authentication failure        | Rule `5760`                                              |
| 14:41:22     | Password check failure            | Rule `5557`                                              |
| 14:41:24     | SSH authentication failure        | Rule `5760`                                              |
| 14:41:28     | Password check failure            | Continued authentication failures                        |
| 14:41:30     | Repeated password failures        | Rule `2502`, elevated severity                           |
| 14:41:34     | Additional authentication failure | Attempts continued against `labuser`                     |
| 14:41:35     | Failed SSH password               | `labuser` from `192.168.122.1:59196`                     |
| 14:41:39     | Successful SSH password           | Same account, source IP, source port, and SSH connection |

---

## Session Establishment

| Time              | Event                          | Evidence / Interpretation                                             |
| ----------------- | ------------------------------ | --------------------------------------------------------------------- |
| 14:41:39.671      | Audit login identity assigned  | `auid=labuser`, `ses=4`                                               |
| 14:41:39–14:41:40 | SSH/PAM login initialization   | MOTD and system helper processes executed                             |
| 14:41:40.453      | Successful user login          | `USER_LOGIN`, `labuser`, `192.168.122.1`, `/dev/pts/0`, `res=success` |
| 14:41:40.455      | Interactive Bash shell created | `bash`, `uid=1001`, `euid=1001`, `tty=pts0`, `ses=4`                  |

---

## Post-Authentication Activity

| Time         | Command           | Context                                     | Assessment                   |
| ------------ | ----------------- | ------------------------------------------- | ---------------------------- |
| 14:41:54.079 | `whoami`          | `labuser`, `pts0`, `ses=4`, `/home/labuser` | User discovery               |
| 14:41:56.431 | `id`              | `labuser`, `pts0`, `ses=4`, `/home/labuser` | Account/group discovery      |
| 14:42:01.656 | `hostname`        | `labuser`, `pts0`, `ses=4`, `/home/labuser` | Host discovery               |
| 14:42:05.467 | `uname -a`        | `labuser`, `pts0`, `ses=4`, `/home/labuser` | System information discovery |
| 14:42:10.564 | `ls --color=auto` | `labuser`, `pts0`, `ses=4`, `/home/labuser` | Directory enumeration        |

---

## Session Termination

| Time         | Event              | Evidence                                           |
| ------------ | ------------------ | -------------------------------------------------- |
| 14:42:13.782 | Shell cleanup      | `clear_console` executed from `pts0`               |
| 14:42:13.788 | SSH session closed | `USER_END`, `acct=labuser`, `ses=4`, `res=success` |

---

## Reconstructed Activity Chain

`Repeated SSH Failures`

↓

`Valid Account: labuser`

↓

`Successful SSH Authentication`

↓

`Source: 192.168.122.1`

↓

`Audit Session 4`

↓

`Interactive Bash — pts0`

↓

`whoami`

↓

`id`

↓

`hostname`

↓

`uname -a`

↓

`ls`

↓

`SSH Session Closed`

---

## Analyst Interpretation

The timeline establishes a direct progression from repeated authentication failures to successful use of the same valid account.

The successful session then performed interactive discovery activity.

Root-context processes observed immediately after authentication were investigated separately and attributed to SSH/PAM/system login initialization rather than confirmed privilege escalation.

No persistence, privilege escalation, malware execution, or lateral movement was identified during the investigated session.
