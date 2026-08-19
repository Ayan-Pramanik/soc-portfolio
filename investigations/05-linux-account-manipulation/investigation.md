# Investigation Report — Linux Account Manipulation

## Objective

Determine whether a local account was created, whether privileged group membership was established, and whether the account constituted usable persistence.

---

## Session Attribution

The activity followed successful SSH authentication for `labuser` from `192.168.122.1`.

Auditd retained `AUID=labuser` even when later account-management utilities executed in root context, preserving attribution to the initiating account.

---

## Account Creation

Observed:

```bash
sudo /usr/sbin/useradd -m -s /bin/bash soc005svc
```

Wazuh later reported:

```text
new group: name=soc005svc, GID=1004
new user: name=soc005svc, UID=1004, GID=1004,
home=/home/soc005svc, shell=/bin/bash
```

**Finding:** Local account creation confirmed.

---

## Privileged Group Assignment

Observed:

```bash
sudo /usr/sbin/usermod -aG sudo soc005svc
```

The privileged execution context showed root UID/EUID while retaining `AUID=labuser`.

The command alone was not treated as final proof of the resulting group state.

Endpoint validation showed:

```text
uid=1004(soc005svc)
gid=1004(soc005svc)
groups=1004(soc005svc),27(sudo)
```

and:

```text
sudo:x:27:socadmin,soc005svc
```

**Finding:** Privileged group assignment confirmed.

---

## Authentication State

`passwd -S` returned:

```text
soc005svc L ...
```

No `.ssh` directory was found.

No successful login using `soc005svc` was observed.

**Finding:** Usable authentication was not established.

---

## Privilege Capability

`sudo -l -U soc005svc` returned:

```text
(ALL : ALL) ALL
```

This proves authorization, not successful privileged execution.

**Privileged capability:** Confirmed
**Successful privilege escalation by `soc005svc`:** Not observed

---

## Persistence Assessment

The account was durable and privileged-capable, but future access was not proven.

```text
Account exists          YES
sudo membership         YES
Password usable         NO — locked
SSH key present         NOT OBSERVED
Successful login        NOT OBSERVED
```

**Potential account-based persistence:** Yes
**Usable account-based persistence:** Not established

---

## Conclusion

A new privileged-capable local account was created and added to the `sudo` group. The account could become a persistence mechanism if a usable authentication path were later configured, but that condition was not demonstrated in this case.

**Severity:** High
**Disposition:** True Positive — Authorized Security Testing
