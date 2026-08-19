# Timeline — SOC-005

| Local Time | Event | Assessment |
|---|---|---|
| 23:18:23 | SSH success for `labuser` from `192.168.122.1` | User session established |
| 23:18:35 | `whoami` | User validation |
| 23:18:37 | `id` | User validation |
| 23:19:21 | `sudo useradd -m -s /bin/bash soc005svc` | Account creation action |
| 23:19:21 | New group `soc005svc`, GID 1004 | Primary group confirmed |
| 23:19:21 | New user `soc005svc`, UID/GID 1004 | Account creation confirmed |
| 23:19:55 | `sudo usermod -aG sudo soc005svc` | Privileged-group assignment |
| Post-event | `id soc005svc` | sudo membership confirmed |
| Post-event | `getent group sudo` | sudo membership confirmed |
| Post-event | `passwd -S soc005svc` | Password locked |
| Post-event | `.ssh` check | No SSH key path observed |
| Post-event | `sudo -l -U soc005svc` | sudo policy confirmed |

## Key Sequence

```text
labuser SSH session
        ↓
sudo useradd
        ↓
soc005svc created
        ↓
sudo usermod -aG sudo
        ↓
sudo membership verified
        ↓
password locked / no SSH keys
        ↓
potential persistence only
```
