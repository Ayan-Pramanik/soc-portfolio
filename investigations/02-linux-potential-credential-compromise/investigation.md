# Investigation Report — Potential SSH Credential Compromise

## Case Information

| Field              | Value                                       |
| ------------------ | ------------------------------------------- |
| Case ID            | SOC-002                                     |
| Incident Type      | Potential SSH Credential Compromise         |
| Detection Source   | Wazuh SIEM                                  |
| Endpoint Telemetry | Linux Auditd                                |
| Affected Asset     | `LINUX-SOC-01`                              |
| Target IP          | `192.168.122.30`                            |
| Source IP          | `192.168.122.1`                             |
| Target Account     | `labuser`                                   |
| Service            | SSH                                         |
| Severity           | High                                        |
| Status             | Closed                                      |
| Disposition        | True Positive — Authorized Security Testing |

---

## 1. Investigation Objective

The objective of this investigation was to determine whether repeated SSH authentication failures against a valid Linux account resulted in successful access.

The investigation focused on answering the following questions:

1. Which account was targeted?
2. Where did the authentication attempts originate?
3. Did authentication eventually succeed?
4. Was the successful login related to the preceding failures?
5. What activity occurred after authentication?
6. Did the session perform privilege escalation?
7. Did the session establish persistence?
8. Which processes were user-driven and which were normal login activity?

---

## 2. Authentication Failure Analysis

Multiple SSH authentication failures were observed against:

`labuser`

The activity originated from:

`192.168.122.1`

The affected endpoint was:

`LINUX-SOC-01`

Related Wazuh detections included authentication-failure events such as:

* Rule `5760` — SSH authentication failed
* Rule `5557` — password check failed
* Rule `5503` — PAM login failed
* Rule `2502` — repeated password failures

One of the final failed SSH events contained evidence equivalent to:

`Failed password for labuser from 192.168.122.1 port 59196 ssh2`

The account was valid, which distinguishes SOC-002 from SOC-001, where nonexistent usernames were used.

---

## 3. Successful Authentication

Shortly after the failed attempts, Wazuh generated Rule `5715`, indicating successful SSH authentication.

The underlying authentication log showed:

`Accepted password for labuser from 192.168.122.1 port 59196 ssh2`

Important correlation fields were identical between the preceding failed authentication and the successful authentication:

| Field               | Failed Event        | Successful Event    |
| ------------------- | ------------------- | ------------------- |
| Account             | `labuser`           | `labuser`           |
| Source IP           | `192.168.122.1`     | `192.168.122.1`     |
| Source Port         | `59196`             | `59196`             |
| Target              | `LINUX-SOC-01`      | `LINUX-SOC-01`      |
| SSH Session Process | Same `sshd-session` | Same `sshd-session` |

This established that the successful authentication belonged to the same SSH connection that had previously generated failed password attempts.

---

## 4. Audit Session Identification

Auditd recorded the SSH login under:

`ses=4`

The login event identified:

* `auid=labuser`
* source address `192.168.122.1`
* terminal `/dev/pts/0`
* result `success`

An interactive Bash shell was then created with:

* `auid=labuser`
* `uid=labuser`
* `euid=labuser`
* `tty=pts0`
* `ses=4`
* `cwd=/home/labuser`

This provided a reliable correlation point for investigating processes belonging to the interactive SSH session.

---

## 5. Post-Authentication Process Activity

Auditd recorded several discovery commands executed from the interactive Bash session.

### `whoami`

Observed context:

* `auid=labuser`
* `uid=labuser`
* `euid=labuser`
* `tty=pts0`
* `ses=4`
* `cwd=/home/labuser`

Command:

`whoami`

This command identifies the current effective user.

---

### `id`

Observed context:

* `auid=labuser`
* `uid=labuser`
* `euid=labuser`
* `tty=pts0`
* `ses=4`
* `cwd=/home/labuser`

Command:

`id`

This command provides identity, UID, GID, and group membership information.

---

### `hostname`

Observed context:

* `auid=labuser`
* `uid=labuser`
* `euid=labuser`
* `tty=pts0`
* `ses=4`
* `cwd=/home/labuser`

Command:

`hostname`

This provided the endpoint hostname.

---

### `uname -a`

Auditd recorded:

`EXECVE argc=2 a0=uname a1=-a`

The event remained associated with:

* `auid=labuser`
* `uid=labuser`
* `euid=labuser`
* `tty=pts0`
* `ses=4`
* `cwd=/home/labuser`

This command collected operating-system and kernel information.

---

### `ls`

Auditd recorded:

`ls --color=auto`

The command executed from:

`/home/labuser`

with:

* `auid=labuser`
* `uid=labuser`
* `euid=labuser`
* `tty=pts0`
* `ses=4`

This represented basic directory enumeration.

---

## 6. Distinguishing User Commands from System Activity

A significant amount of process activity occurred immediately after the SSH login.

Examples included:

* `systemd`
* `systemd-executor`
* `systemctl`
* `sh`
* `run-parts`
* `uname`
* `find`
* `grep`
* `landscape-sysinfo`
* `gpg-agent`

At first glance, some of these events appeared suspicious because several processes showed:

`auid=labuser`

while simultaneously showing:

`uid=root`

and:

`euid=root`

This combination was investigated before drawing conclusions.

---

## 7. Root-Context Login Processes

Auditd revealed that the root-context processes were spawned during SSH session initialization.

One process chain included:

`sshd-session`

→ `sh`

→ `env`

→ `run-parts`

→ `/etc/update-motd.d/*`

The command line explicitly showed:

`run-parts --lsbsysinit /etc/update-motd.d`

Several helper commands including `uname`, `find`, `grep`, `date`, and other utilities were launched by the MOTD scripts.

These processes occurred immediately during session initialization and were not commands manually executed from the interactive shell.

The evidence therefore did not support privilege escalation.

---

## 8. Understanding AUID vs UID/EUID

This investigation highlighted an important Auditd concept.

### AUID

`auid` identifies the original authenticated login identity.

In this investigation:

`auid=labuser`

remained associated with processes originating from the SSH session.

### UID/EUID

`uid` and `euid` describe the execution identity of the current process.

Therefore:

`auid=labuser uid=root euid=root`

does not by itself prove that `labuser` obtained root privileges.

The process context, ancestry, command arguments, terminal, and session must also be examined.

---

## 9. Systemctl Investigation

Wazuh generated alerts for `systemctl` execution because the custom rule treated `systemctl` as a persistence-related utility.

Raw Auditd telemetry showed commands such as:

`systemctl --user set-environment DBUS_SESSION_BUS_ADDRESS=...`

and:

`systemctl --user set-environment SSH_AUTH_SOCK=...`

These commands were associated with the user's systemd environment during login initialization.

No evidence was identified of commands such as:

`systemctl enable <service>`

or:

`systemctl start <suspicious-service>`

No service file creation or modification was identified.

Therefore:

**The observed `systemctl` activity did not establish persistence.**

---

## 10. Privilege Escalation Assessment

The investigation searched for evidence that the interactive session changed execution identity or obtained elevated privileges.

The confirmed user-driven commands remained:

* `uid=labuser`
* `euid=labuser`
* `tty=pts0`
* `ses=4`

No confirmed interactive `sudo`, `su`, root shell, or privileged command execution was identified in the clean SOC-002 session.

**Privilege escalation was not observed.**

---

## 11. Session Termination

Auditd recorded the SSH session closing successfully.

The session-close event contained:

* `acct=labuser`
* `auid=labuser`
* `ses=4`
* source address `192.168.122.1`
* terminal `ssh`
* result `success`

This provided a clear endpoint for the investigated session.

---

## 12. Compromise Assessment

The following evidence was confirmed:

* repeated failed SSH authentication attempts
* valid target account `labuser`
* source IP `192.168.122.1`
* eventual successful authentication
* same source and account across failed and successful events
* interactive Bash shell creation
* Auditd session `ses=4`
* post-authentication discovery commands
* clean SSH session termination

The following activity was not identified:

* privilege escalation
* persistence
* malware execution
* credential dumping
* lateral movement
* destructive actions

---

## 13. Analyst Conclusion

The authentication sequence was materially more significant than an isolated brute-force alert because repeated failed authentication attempts were followed by successful access.

Auditd confirmed that the resulting SSH session established an interactive Bash shell and executed multiple discovery commands.

In a production environment, this pattern would support escalation as a suspected valid-account compromise.

However, authentication telemetry alone does not establish whether the user behind the credentials was authorized.

The appropriate analyst wording is therefore:

> Repeated failed SSH authentication attempts against the valid `labuser` account were followed by successful authentication from the same source IP. Auditd confirmed subsequent interactive discovery activity within the resulting SSH session. No evidence of privilege escalation or persistence was identified during the investigated session.

---

## Final Disposition

**True Positive — Authorized Security Testing**

### Simulated Incident Classification

**Suspected Valid Account Compromise**

### Severity

**High**
