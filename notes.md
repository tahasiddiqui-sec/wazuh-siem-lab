# Wazuh SIEM Lab - Notes

## Step 1: Wazuh server installed

- Ubuntu Server 24.04.5 VM in VMware (6 GB RAM, 2 CPU, 50 GB disk)
- Wazuh 4.14 installed with the quickstart script
- Dashboard reachable at https://192.168.255.128 (self-signed certificate)

## Step 2: Windows agent connected

- Wazuh agent 4.14.9 installed on the Windows 11 host (agent name: win11-host, ID 001)
- Agent talks to the server over the VMware NAT network (server 192.168.255.128)
- First events: SCA scan against the CIS Windows 11 Enterprise benchmark (score 26%)

## Step 3: Sysmon enabled

- Built-in Sysmon enabled with DISM, then started with `sysmon -i`
- Added a localfile block for Microsoft-Windows-Sysmon/Operational (eventchannel) to the agent's `ossec.conf` (backup `ossec.conf.bak`)
- After restarting the agent, Sysmon events appear in Wazuh (`rule.groups: sysmon`)

## Step 4: Alert triage - SecEdit.exe (rules 92066, 92021, 92031)

- Alerts appeared right after the agent restart: "SecEdit.exe binary in a suspicious location" (92066), "Powershell was used to delete files" (92021), "Discovery activity executed" (92031)
- Evidence: currentDirectory `C:\Program Files (x86)\ossec-agent\`, parentImage 32-bit powershell.exe, user SYSTEM, parent command line exports a security policy to a temp file, checks ResetLockoutCount, then deletes the file
- Conclusion: false positive, the Wazuh agent's own SCA configuration check. The command is also a real attacker technique (T1201), so context decided it
- Screenshot: `screenshots/04-secedit-alert.png`

## Steps 5-6: File integrity monitoring

- Created `C:\fim-test` and added it to `<syscheck>` with realtime, check_all and report_changes (no backup taken for this edit)

| Test | Action | Rule | Level | Detected | Delay |
|---|---|---|---|---|---|
| Create | new file | 554 | 5 | Yes (11:45:45) | measured in Dec 1 retest |
| Modify | edit test1.txt | 550 | 7 | Yes (12:01:04) | measured in Dec 1 retest |
| Delete | delete test1.txt | 553 | 7 | Yes (18:23:26) | measured in Dec 1 retest |

Retest: see [notes-retests.md](notes-retests.md). Screenshots 05, 06, 07.

## Step 7: SSH failed-login detection

- From the Windows host, SSH attempts as nonexistent user `nosuchuser`
- Source journald; rule 5710 (level 5), source IP 192.168.255.1, 5 matching alert records
- Also rule 2502 (level 10, "User missed the password more than one time") at 18:51:15 on Oct 28, attributed to this test by source IP and date
- Existing journald collection was sufficient
- Limit: latency not measured; alert records are not necessarily distinct attempts
- Screenshots 08, 09, 10

## Step 8: SSH brute force from Kali

- Disposable low-privilege account `secitest` (not the primary admin account), password `TestPass123!` (lab only)
- 6-entry password list (5 wrong, 1 correct): `hydra -l secitest -P ~/test-passwords.txt ssh://192.168.255.128`
- 11 events, 11:10:21-11:10:23: 5760 x5, 5503 x5, 5715 x1, source 192.168.255.129
- 5710 did not fire (real account). 2502 did not fire in this test
- Kali's clock was set to EST during this run; Wazuh alert times were not affected
- Limit: 6 parallel tasks, so attempts cannot be mapped one to one
- Screenshots 11, 12

## Step 8b: Rule 5763

- Nov 2: `hydra -l secitest -P ~/test-passwords-2.txt ssh://192.168.255.128`, 9 attempts
- 5763 (level 10) at 11:55:32, after the 8th failure (frequency 8, timeframe 120)
- Screenshots 13, 14

## Step 9: Active Response (firewall-drop)

- Backup `ossec.conf.bak-pre-ar`. Whitelist: 192.168.255.1 and 192.168.255.128. `firewall-drop`, location local, rules 5712 and 5763, timeout 180 s. Validated with `wazuh-analysisd -t`
- Nov 3: sshpass loop set for 10 attempts as `nosuchuser` from Kali; 5 denials, then timeout
- 5712 at 11:56:00.865, 651 Host Blocked at 11:56:02.861, 652 Host Unblocked at 11:59:02.916
- iptables showed DROP while active and was empty afterwards. Kali ping: 0% loss before, 100% during, 0% after
- Lesson: first attempt did not fire because the response was scoped to 5763 only. A nonexistent-user brute force reaches 5712
- Dec 1: 5763 response and whitelist (192.168.255.1) verified, see [notes-retests.md](notes-retests.md). 192.168.255.128 whitelist entry not tested
- Screenshots 15, 16, 17, 23, 24

## Step 10: Windows failed logons (Event ID 4625)

- Nov 4, test 1: 3 failures, same username: one 4625 event, one 60122 alert. Reproduced Dec 2; cause not investigated
- Nov 4, test 2: 12 failures, 12 unique usernames: 12 events, 60122 x11 and 60204 (level 10) at the 8th (frequency 8, timeframe 240 s, same IP). Local source
- Dec 1: repeated from Kali over SMB with the same rule counts
- 60122 is tagged T1531 in the ruleset, which does not describe a failed logon; T1110 from 60204 is used
- Screenshots 18, 19, 28, 29

## Step 11: Custom rule 100010 (success after failures)

Goal: alert when an SSH login succeeds after repeated failures from the same IP. Backup `local_rules.xml.bak-pre-custom`. Rule source: [detections/local_rules.xml](detections/local_rules.xml).

- `wazuh-logtest` with captured lines (3 failed, 1 accepted): 100010 fired (level 12)
- Live Nov 4 and Nov 7 (`hydra -t 1`): sshd logged 3 failed and 1 accepted; failures alerted, but no 5715 or 100010 for the success
- Ruled out: rule logic (logtest), decoder and base rule 5715, event drops (`events_dropped=0`), queue usage (0.00%), EPS limiting (disabled)
- Not checked: whether the accepted line reached analysisd in the failed runs
- Live Dec 1: fired in two single-thread runs (11:11:56, 11:16:28)
- Conclusion: verified in two sequential runs on Dec 1. The cause of the earlier failures is unknown
- Dec 3 `wazuh-logtest` (sample lines, 9 failures then 1 success): 5763 on the 8th failure, stock rule 40112 on the success instead of 100010
- Screenshots 25, 26, 27

## Step 12: Cron persistence

- Added `/var/spool/cron/crontabs` to `<syscheck>` (backup `ossec.conf.bak-pre-cron-fim`)
- Nov 8: crontab created with `crontab -`: 554 x2 and 553 x1 at 12:30:09, consistent with a temporary file being written and replaced
- Dec 1 before/after: no file alert with the path removed; alerts with it restored
- Dec 2: custom rule 100020 (level 8, T1053.003) on top of 554 fired once on a new crontab file at 11:48:26. `tmp.` exclusion not exercised in that run
- Dec 3: empty `tmp.exclusiontest` file raised 554 and no 100020
- Screenshots 20, 22, 30

## Step 13: Process execution (Sysmon Event ID 1)

- `cmd.exe /c echo wazuh-process-test` from PowerShell on win11-host
- Rule 92004 (level 4) at 12:41:07.168: command line, parent PowerShell, image path, integrity Medium, SHA256
- No configuration change needed. T1059.003
- Screenshot 21
