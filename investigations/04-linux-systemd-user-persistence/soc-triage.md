# SOC Triage — Linux User-Level systemd Persistence

## Case Information

| Field | Value |
|---|---|
| Case ID | SOC-004 |
| Host | `LINUX-SOC-01` |
| Target IP | `192.168.122.30` |
| Account | `labuser` |
| Source IP | `192.168.122.1` |
| Service | `soc004-demo.service` |
| Persistence Type | systemd User Service |
| Severity | High |
| Final Disposition | True Positive — Authorized Security Testing |

---

## Alert Summary

Wazuh Rule `100105` generated persistence-related utility alerts for `systemctl`.

The relevant user-driven sequence was:

```text
systemctl --user daemon-reload
systemctl --user enable --now soc004-demo.service
systemctl --user is-enabled soc004-demo.service
systemctl --user status soc004-demo.service --no-pager
```

The activity was attributed to:

```text
AUID=labuser
UID=labuser
EUID=labuser
tty=pts1
```

---

## Initial Tier-1 Assessment

The strongest indicator was:

```bash
systemctl --user enable --now soc004-demo.service
```

However, the Wazuh/Auditd CSV demonstrated that the command executed; it did not independently capture the resulting `systemctl` stdout or prove that the service remained enabled.

Therefore, based on SIEM command telemetry alone:

**Persistence classification: Suspected**

This avoided treating the Rule `100105` description as proof of persistence.

---

## Endpoint Validation

Persistence was independently verified from the endpoint.

### Service Enablement Artifact

The following symlink existed:

```text
/home/labuser/.config/systemd/user/default.target.wants/soc004-demo.service
    ->
/home/labuser/.config/systemd/user/soc004-demo.service
```

### Service Unit

The unit contained:

```ini
ExecStart=/usr/bin/touch /home/labuser/.soc004-persistence-ran
WantedBy=default.target
```

### Execution Artifact

The following file existed:

```text
/home/labuser/.soc004-persistence-ran
```

and was owned by `labuser`.

These artifacts established that the service was enabled and that its payload executed.

---

## Triage Decision

| Question | Assessment |
|---|---|
| Relevant user | `labuser` |
| Relevant service | `soc004-demo.service` |
| `systemctl` observed | Yes |
| `enable --now` observed | Yes |
| Root required | No |
| Enablement artifact verified | Yes |
| Payload execution verified | Yes |
| Persistence confirmed | Yes |
| Privilege escalation observed | No |

---

## Noise / False-Positive Review

Additional events such as:

```text
systemctl --user set-environment
systemctl --user unset-environment
```

were associated with normal user-session initialization or teardown.

They were not used as persistence evidence.

---

## Final Triage Assessment

**Persistence:** Confirmed

**Persistence Type:** User-level systemd service

**Service:** `soc004-demo.service`

**Account:** `labuser`

**Severity:** High

**Disposition:** True Positive — Authorized Security Testing

**Simulated Incident Classification:** Confirmed Linux User-Level systemd Persistence

The service was enabled for the user's `default.target`. Unconditional execution at every machine boot was not separately established.
