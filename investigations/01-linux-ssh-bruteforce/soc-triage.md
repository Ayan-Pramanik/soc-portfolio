## SOC Triage

### Alert Validation

The Rule 5712 alert was validated against the underlying SSH
authentication logs.

Multiple failed authentication attempts against nonexistent accounts
were confirmed.

### Scope

Affected asset:

`LINUX-SOC-01 (192.168.122.30)`

Observed source:

`192.168.122.1`

Attempted accounts included:

- administrator
- fakeadmin

### Authentication Outcome

The surrounding events were reviewed for evidence of successful SSH
authentication following the failed attempts.

No successful authentication was identified in the evidence reviewed.

### Source Context

The source IP was identified as the authorized Parrot OS/KVM host used
to generate controlled authentication attempts within the lab.

### Triage Decision

Alert validity: True Positive

Impact: No compromise identified

Source: Authorized lab infrastructure

Escalation required: No

Containment required: No

### Disposition

True Positive — Authorized Security Testing

In a production SOC, an equivalent alert originating from an unknown
source would remain open while the analyst searched for successful
authentication and post-login activity.