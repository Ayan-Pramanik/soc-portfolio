# SOC-005 — Linux Local Account Creation and Privileged Group Assignment

## Executive Summary

SOC-005 investigated a controlled Linux account-manipulation scenario on `LINUX-SOC-01`.

The authenticated account `labuser` used `sudo` to execute:

```bash
/usr/sbin/useradd -m -s /bin/bash soc005svc
/usr/sbin/usermod -aG sudo soc005svc
```

Wazuh and Auditd confirmed the account-management sequence. Wazuh also generated a direct account-creation event confirming that `soc005svc` was created with UID/GID `1004`, home directory `/home/soc005svc`, and shell `/bin/bash`.

Endpoint verification then confirmed that the account belonged to group `27(sudo)` and inherited sudo policy allowing `(ALL : ALL) ALL`. However, the account password was locked, no `.ssh` directory was present, and no successful login or sudo execution by `soc005svc` was observed.

The activity therefore represented **confirmed local account creation and confirmed privileged group assignment**, creating a potential account-based persistence path. **Usable account-based persistence was not established.**

**Final Disposition:** True Positive — Authorized Security Testing
**Simulated Incident Classification:** Confirmed Privileged Local Account Creation / Account Manipulation
**Severity:** High

---

## Incident Overview

| Field | Value |
|---|---|
| Case ID | SOC-005 |
| Incident Type | Account Creation / Account Manipulation |
| Host | `LINUX-SOC-01` |
| Host IP | `192.168.122.30` |
| Source IP | `192.168.122.1` |
| Initiating Account | `labuser` |
| Created Account | `soc005svc` |
| UID | `1004` |
| Primary GID | `1004` |
| Privileged Group | `sudo` / GID `27` |
| Shell | `/bin/bash` |
| Home | `/home/soc005svc` |
| Password State | Locked |
| SSH Keys | Not observed |
| Successful Login as New Account | Not observed |
| Successful sudo by New Account | Not observed |
| Severity | High |
| Disposition | True Positive — Authorized Security Testing |

---

## Scenario

The controlled sequence was:

```text
SSH as labuser
     ↓
sudo useradd -m -s /bin/bash soc005svc
     ↓
new local account
     ↓
sudo usermod -aG sudo soc005svc
     ↓
privileged group membership
     ↓
endpoint state verification
```

The investigation deliberately separated:

```text
command execution
      ≠
resulting account state
      ≠
usable persistence
```

No password was configured, no SSH authorized key was added, and no login as `soc005svc` was performed.

---

## Detection Summary

Relevant Wazuh/Auditd activity included:

```text
sudo /usr/sbin/useradd -m -s /bin/bash soc005svc
/usr/sbin/useradd -m -s /bin/bash soc005svc
New user added to the system: soc005svc
New group added to the system: soc005svc
sudo /usr/sbin/usermod -aG sudo soc005svc
/usr/sbin/usermod -aG sudo soc005svc
```

The strongest account-creation evidence was the Wazuh event:

```text
new user: name=soc005svc, UID=1004, GID=1004,
home=/home/soc005svc, shell=/bin/bash
```

This confirms the account creation outcome rather than merely the execution of `useradd`.

---

## Evidence Progression

```text
CONFIRMED
labuser authenticated
        ↓
CONFIRMED
sudo useradd executed
        ↓
CONFIRMED
soc005svc created
UID 1004 / GID 1004
        ↓
CONFIRMED
sudo usermod -aG sudo soc005svc executed
        ↓
ENDPOINT VALIDATION
        ↓
CONFIRMED
soc005svc ∈ sudo
        ↓
CONFIRMED
sudo policy = (ALL : ALL) ALL
        ↓
PASSWORD LOCKED
NO SSH KEY OBSERVED
        ↓
USABLE ACCOUNT-BASED PERSISTENCE
NOT ESTABLISHED
```

---

## Endpoint Verification

### Account Record

```text
soc005svc:x:1004:1004::/home/soc005svc:/bin/bash
```

### Identity and Group Membership

```text
uid=1004(soc005svc) gid=1004(soc005svc) groups=1004(soc005svc),27(sudo)
```

### sudo Group

```text
sudo:x:27:socadmin,soc005svc
```

### Password State

```text
soc005svc L 2026-08-18 0 99999 7 -1
```

`L` indicates that password authentication is locked.

### SSH Authentication Material

No `.ssh` directory was present under:

```text
/home/soc005svc/
```

### sudo Policy

```text
User soc005svc may run the following commands on linux-soc-01:
    (ALL : ALL) ALL
```

This confirms sudo authorization, not successful privilege escalation.

---

## Critical Analytical Distinctions

### `useradd` execution vs account creation

Seeing `/usr/sbin/useradd` confirms the utility was invoked. It does not by itself prove the requested account was created.

In this case, Wazuh also reported a new-user event with UID/GID/home/shell metadata, so account creation was confirmed.

### `usermod -aG sudo` vs resulting membership

The command strongly indicates the intended group change, but endpoint validation was used to prove the resulting membership.

### sudo membership vs root account

`soc005svc` has UID `1004`, not UID `0`. It is a normal local account with privileged sudo-group membership, not a root account.

### sudo capability vs successful privilege escalation

`(ALL : ALL) ALL` means sudo policy allows privileged commands. It does not prove that `soc005svc` logged in, authenticated to sudo, or executed a root process.

### privileged account vs persistence

The account is durable and privileged-capable, but a usable future authentication path was not demonstrated.

---

## Timeline

| Time | Event | Assessment |
|---|---|---|
| 23:18:23 | SSH success for `labuser` from `192.168.122.1` | User session established |
| 23:18:35 | `whoami` | User validation |
| 23:18:37 | `id` | User validation |
| 23:19:21 | `sudo /usr/sbin/useradd -m -s /bin/bash soc005svc` | Account creation action |
| 23:19:21 | New group `soc005svc`, GID `1004` | Primary group creation confirmed |
| 23:19:21 | New user `soc005svc`, UID `1004`, GID `1004` | Account creation confirmed |
| 23:19:55 | `sudo /usr/sbin/usermod -aG sudo soc005svc` | Privileged group assignment |
| Post-event | `id` and `getent group sudo` | sudo membership confirmed |
| Post-event | `passwd -S soc005svc` | Password locked |
| Post-event | `.ssh` check | SSH key path not observed |
| Post-event | `sudo -l -U soc005svc` | sudo policy confirmed |

---

## MITRE ATT&CK Mapping

### T1136.001 — Create Account: Local Account

The simulation created a new local Linux account.

The privileged-group change should be documented as account manipulation, while successful privilege escalation by the new account remains unobserved.

---

## Analyst Assessment

### Confirmed Evidence

- `labuser` authenticated through SSH.
- `labuser` used sudo for account-management activity.
- `soc005svc` was created.
- UID/GID `1004` were assigned.
- `/usr/sbin/usermod -aG sudo soc005svc` executed.
- Endpoint state confirmed membership in `27(sudo)`.
- sudo policy allowed `(ALL : ALL) ALL`.
- password state was locked.
- no `.ssh` directory was present.

### Analyst Inference

The new account could become a durable privileged persistence mechanism if a usable authentication method were configured later.

### Not Established

- usable password authentication
- SSH key authentication
- successful login as `soc005svc`
- successful sudo execution by `soc005svc`
- UID 0/root account creation
- successful privilege escalation by the new account
- malware
- credential dumping
- lateral movement

---

## Evidence

### Account Manipulation Timeline

![Account Manipulation Timeline](screenshots/account-manipulation-timeline.png)

### New User Created Event

![New User Created Event](screenshots/new-user-created-event.png)

Expected fields:

```text
name=soc005svc
UID=1004
GID=1004
home=/home/soc005svc
shell=/bin/bash
```

### sudo Group Assignment Event

![sudo Group Assignment Event](screenshots/sudo-group-assignment-event.png)

Expected command:

```text
/usr/sbin/usermod -aG sudo soc005svc
```

### Account State Verification

![Account State Verification](screenshots/account-state-verification.png)

Recommended outputs:

```text
id soc005svc
getent group sudo
passwd -S soc005svc
```

---

## Recommended Production Response

1. Verify whether account creation was authorized.
2. Preserve relevant account and authentication evidence.
3. Identify the initiating user and source session.
4. Determine whether privileged elevation was used.
5. Verify privileged group membership.
6. Inspect password state and SSH authorized keys.
7. Search for successful logins using the new account.
8. Search for privileged execution by the new account.
9. Hunt for other newly created users/groups.
10. Investigate the initiating account for compromise.
11. Disable/remove unauthorized accounts after evidence preservation.

---

## Key Lessons

- `useradd` execution does not automatically prove account creation.
- Account-management outcome logs can provide stronger evidence than process telemetry.
- `usermod -aG sudo` should be followed by state verification.
- sudo-group membership does not make an account UID 0.
- sudo policy authorization does not prove privileged execution.
- account creation does not automatically prove usable persistence.
- endpoint state validation remains essential.

---

## Final Verdict

**Disposition:** True Positive — Authorized Security Testing
**Simulated Incident Classification:** Confirmed Privileged Local Account Creation / Account Manipulation
**Severity:** High

**Local account creation:** Confirmed
**Privileged group assignment:** Confirmed
**Potential account-based persistence:** Yes
**Usable account-based persistence:** Not established
**Successful privilege escalation by new account:** Not observed
