# SOC Triage — Potential SSH Credential Compromise

## Alert Validation

Multiple SSH authentication failures were observed against the valid Linux account `labuser` on `LINUX-SOC-01`.

The authentication activity was reviewed to determine whether the failures were isolated unsuccessful attempts or whether they resulted in successful account access.

A subsequent SSH authentication success was identified.

---

## Scope

**Affected asset:**

`LINUX-SOC-01 (192.168.122.30)`

**Target account:**

`labuser`

**Observed source:**

`192.168.122.1`

**Service:**

SSH

---

## Authentication Outcome

The investigation identified repeated failed SSH authentication attempts against `labuser`.

The final failed authentication reviewed contained:

* Source IP: `192.168.122.1`
* Target account: `labuser`
* Source port: `59196`
* Result: Failed

Shortly afterward, the same SSH connection successfully authenticated using the same account.

The successful authentication contained:

* Source IP: `192.168.122.1`
* Target account: `labuser`
* Source port: `59196`
* Result: Successful

The failed and successful authentication events also referenced the same `sshd-session` process.

This established a direct relationship between the failed authentication activity and the subsequent successful login.

---

## Post-Authentication Activity

Linux Auditd telemetry showed that the successful SSH session created an interactive Bash shell associated with:

* `auid=labuser`
* `uid=labuser`
* `euid=labuser`
* `tty=pts0`
* `ses=4`

Post-authentication commands observed in this session included:

* `whoami`
* `id`
* `hostname`
* `uname -a`
* `ls`

This confirmed interactive activity after authentication.

---

## Privilege Escalation Assessment

Some processes associated with the login session were observed executing with root context.

These events were investigated rather than automatically classified as privilege escalation.

Process arguments and ancestry showed that the root-context processes were associated with normal SSH/PAM login initialization and `/etc/update-motd.d` processing.

No evidence was identified showing that the interactive `labuser` shell successfully elevated privileges.

**Privilege escalation: Not observed**

---

## Persistence Assessment

`systemctl` activity was observed immediately during session initialization.

Raw Auditd telemetry showed commands including:

`systemctl --user set-environment`

These operations were associated with user-session environment configuration.

No evidence was identified of:

* service creation
* service enablement
* cron modification
* scheduled persistence
* startup-file persistence

**Persistence: Not observed**

---

## Initial Analyst Decision

**Alert validity:** True Positive

**Authentication outcome:** Successful authentication following repeated failures

**Post-authentication activity:** Confirmed

**Privilege escalation:** Not observed

**Persistence:** Not observed

**Malware execution:** Not observed

**Lateral movement:** Not observed

**Severity:** High

**Escalation required in production:** Yes

---

## Disposition

**True Positive — Suspected Valid Account Compromise**

The activity was intentionally generated within the authorized SOC lab.

In a production environment, the combination of repeated authentication failures, subsequent successful authentication, and post-login discovery activity would require escalation and investigation for potential account compromise.
