# SOC Monitoring Lab: Report

**Author:** Mahesh Kumar Kolla
**Lab running since:** July 2026
**Rules written and tested:** 22 December 2026
**All times are in UTC**

## 1. Summary

I built this lab to learn how alerts are made, not only how to read them. Wazuh collects logs from three machines: one Linux and two Windows. I wrote 8 detection rules for common attack steps such as password guessing, reading password files and running hidden PowerShell commands.

I tested 6 rules with real activity in the lab and all 6 raised an alert. One rule was checked with a sample log line only. One rule (LSASS) is loaded but not tested yet.

## 2. Lab setup

| Machine | OS | Where | Role |
|---|---|---|---|
| wazuh | Ubuntu 22.04 | Proxmox VM, 2 cores, 4 GB RAM | Wazuh 4.14.6 server |
| LLNSEC | Ubuntu 18.04 | Proxmox VM, 1 GB RAM | Monitored, vulnerable practice machine (lin.security) |
| win11 | Windows 11 Home | VirtualBox VM, 4 GB RAM | Monitored, with Sysmon |
| win10 | Windows 10 Home | VirtualBox VM, 2 GB RAM | Monitored |

The Wazuh server has four parts: the manager, which checks logs against rules; Filebeat, which ships the alerts; the indexer, which stores them and is based on OpenSearch; and the dashboard.

All machines are on my home network. They are not separated into VLANs, which I list as a limit below.

![Agents connected to Wazuh](images/agents.jpg)

## 3. Logs collected

- **Linux:** SSH logins, sudo use, new users and groups, package installs, and file changes.
- **Windows:** Security, System and Application event logs.
- **Windows 11 only:** Sysmon. It records every process with its full command line, network connections made by PowerShell, and any process that opens LSASS.

The Sysmon channel is added through Wazuh's shared agent settings, so I did not have to edit the Windows machines one by one.

## 4. What July looked like

I first ran the lab in July. In 6 days with data, Wazuh raised 14,476 alerts.

| Date | Alerts |
|---|---|
| 11 July | 234 |
| 12 July | 2,715 |
| 13 July | 11,456 |
| 14 July | 6 |
| 15 July | 43 |
| 17 July | 22 |

| Machine | Alerts |
|---|---|
| LLNSEC | 11,514 |
| win11 | 2,730 |
| wazuh | 140 |
| win10 | 92 |

The number looks big, but about 12,000 of these came from the vulnerability scanner, which reports known CVEs in installed software. LLNSEC is an old Ubuntu 18.04 machine, so it has the most. These are patching work, not attacks. The main thing I took from this is to split alerts by type before looking at the total.

## 5. Rules

| ID | Level | Detects | How it works |
|---|---|---|---|
| 100100 | 10 | SSH brute force | 5 logins with unknown users from one IP in 60 seconds |
| 100101 | 12 | Shadow file read | sudo log where the command contains `/etc/shadow` |
| 100102 | 10 | New sudo user | `usermod` or `gpasswd` adds a user to the sudo group |
| 100103 | 9 | Root crontab change | cron log shows root's crontab was replaced |
| 100104 | 12 | Encoded PowerShell | Sysmon process event with `-EncodedCommand` or a short form of it |
| 100105 | 13 | LSASS access | Sysmon event 10 on `lsass.exe` with rights that password dumpers ask for |
| 100106 | 10 | Windows password guessing | 5 failed logons (event 4625) in 2 minutes |
| 100107 | 10 | PowerShell download | command line has `Invoke-WebRequest`, `DownloadString` or similar |

The Sigma versions were checked with `sigma check`: 0 errors.

## 6. Tests and results

I used small, harmless actions instead of real attack tools.

| Rule | What I did | Alert time | Result |
|---|---|---|---|
| 100100 | 6 SSH logins with a fake user to LLNSEC, started 09:33:17 | 09:33:18 | Alert |
| 100101 | `sudo cat /etc/shadow > /dev/null` | 09:32:46 | Alert |
| 100102 | Added a temporary user to sudo, then deleted it | 09:32:50 | Alert |
| 100103 | Sample cron line in `wazuh-logtest` | n/a | Matched, not a live test |
| 100104 | PowerShell with an encoded "hello" text | 10:00:05 | Alert |
| 100105 | None | n/a | Not tested |
| 100106 | 6 direct logons with fake users | 10:01:38 | Alert |
| 100107 | PowerShell downloaded a small text file from my laptop | 09:44:16 | Alert |

![Alerts from the rules](images/rule_alerts.png)

Rule 100106 fired on the fourth login of that run, because one failed logon from an earlier test was still inside the 2 minute window.

Before adding my own SSH rule I ran 8 fake logins to see what Wazuh does by itself. Its built-in rule 5712 raised a brute force alert at the eighth login. My rule needs 5, so it alerts earlier.

## 7. Problems I had

**Wazuh manager did not start.** The service stopped with a timeout. I first thought the VM was slow and gave it more time, but it still failed. The log showed a lock left from an earlier shutdown. The lock had process number 608, and after the reboot that number belonged to another program, so Wazuh thought it was already running. I moved the lock away and it started.

**Sysmon install failed with error 4201.** It could not enable its event log while the Wazuh agent was running. I stopped the agent, installed Sysmon and started the agent again.

**Encoded PowerShell rule did not fire at first.** Wazuh's built-in rule 92057 matched the event first, so my rule was never checked. I placed my rule under 92057 and it worked.

**Only 1 of 6 failed Windows logons was seen.** My first test went through Windows file sharing. I think Windows reused the first failure and did not try again. With a direct logon call all 6 were recorded.

## 8. Limits

- Rule 100105 is not tested, and 100103 is tested only with a sample line.
- Sysmon is only on Windows 11.
- The lab is on a flat home network, with no separate network for the vulnerable machine.
- There is no network sensor, so only host logs are covered.
- The built-in Sysmon rule for `svchost.exe` fires often during normal use. I have not tuned it yet.
- Rule 100106 counts all failed logons together, so five users with one typo each could also trigger it.

## 9. Next steps

1. Tune the `svchost.exe` alerts.
2. Put the vulnerable machine on its own network.
3. Add Sysmon to Windows 10.
4. Test the crontab rule with a real change on LLNSEC.
