# SOC Monitoring Lab

A small SOC setup I run at home with Wazuh. It collects logs from one Linux machine and two Windows machines, and raises alerts using Wazuh's own rules plus 8 rules I added.

![Agents connected to Wazuh](images/agents.jpg)

## Setup

| Machine | Role | Runs on |
|---|---|---|
| Ubuntu 22.04 | Wazuh 4.14.6 server (manager, OpenSearch-based indexer, dashboard) | Proxmox |
| Ubuntu 18.04 (lin.security) | Monitored Linux machine, vulnerable on purpose | Proxmox |
| Windows 11 with Sysmon | Monitored Windows machine | VirtualBox |
| Windows 10 | Monitored Windows machine | VirtualBox |

## Rules

| ID | What it detects | MITRE ATT&CK | Tested with |
|---|---|---|---|
| 100100 | 5 failed SSH logins from one IP in 60 seconds | T1110.001 | Real logins |
| 100101 | `/etc/shadow` opened with sudo | T1003.008 | Real command |
| 100102 | User added to the sudo group | T1098 | Real command |
| 100103 | Root crontab changed | T1053.003 | Sample log line |
| 100104 | PowerShell with an encoded command | T1059.001 | Real command |
| 100105 | LSASS memory opened by another process | T1003.001 | Not tested yet |
| 100106 | 5 failed Windows logons in 2 minutes | T1110.001 | Real logins |
| 100107 | PowerShell download command | T1105 | Real command |

Every rule is written twice: as a Wazuh rule in [`rules/wazuh`](rules/wazuh/homelab_rules.xml), which is what runs in the lab, and as a Sigma rule in [`rules/sigma`](rules/sigma), so it can be converted for another SIEM.

## Files

- [`SOC_Lab_Report.md`](SOC_Lab_Report.md): full report with setup, results and problems I had
- [`docs/triage.md`](docs/triage.md): what I check when each rule fires
- [`config`](config): Sysmon settings and the shared Wazuh agent settings
- [`tests`](tests): the commands used to trigger the rules

The tests are harmless, but run them only on machines you own.
