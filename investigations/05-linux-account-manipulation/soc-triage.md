# SOC Triage — Local Account Creation and Privileged Group Assignment

## Case Summary

| Field | Value |
|---|---|
| Case ID | SOC-005 |
| Host | `LINUX-SOC-01` |
| Initiating User | `labuser` |
| Created Account | `soc005svc` |
| UID | `1004` |
| Added Group | `sudo` |
| Severity | High |
| Disposition | True Positive — Authorized Security Testing |

---

## Alert Review

Relevant activity:

```bash
sudo /usr/sbin/useradd -m -s /bin/bash soc005svc
sudo /usr/sbin/usermod -aG sudo soc005svc
```

Wazuh also reported:

```text
New user added to the system.
name=soc005svc
UID=1004
GID=1004
home=/home/soc005svc
shell=/bin/bash
```

### Initial Tier-1 Assessment

**Account creation:** Confirmed by Wazuh outcome event.

**Privileged group assignment:** Initially suspected from command telemetry.

Endpoint validation later confirmed:

```text
groups=1004(soc005svc),27(sudo)
```

and:

```text
sudo:x:27:socadmin,soc005svc
```

### Authentication Review

```text
soc005svc L ...
```

Password authentication was locked.

No `.ssh` directory was observed.

No successful login or successful sudo execution by `soc005svc` was observed.

---

## Final Triage

**Account creation:** Confirmed
**Privileged group assignment:** Confirmed
**Privileged capability:** Confirmed
**Usable account-based persistence:** Not established
**Severity:** High
**Disposition:** True Positive — Authorized Security Testing
