# Test Results

Times are IST (UTC+05:30). Wazuh stores UTC and the dashboard shows IST. Evidence numbers refer to files in `screenshots/` (for example, 12 is `12-wazuh-bruteforce-alerts.png`).

**Environment:** Wazuh 4.14 all-in-one on Ubuntu Server 24.04 (VMware NAT, 192.168.255.0/24); Windows 11 agent `win11-host` (192.168.255.1) with Sysmon; Kali VM (192.168.255.129) as the attack source.

## Results

| Step | Date | Objective | Test | Observed | Result | Evidence |
|---|---|---|---|---|---|---|
| 4 | Oct 28 | Triage alerts after the agent restart | Reviewed alert details | 92066 (L4) and 92021 (L3) at 11:13:04 to 11:13:08; 92031 (L3) x4 at 11:13:10 on net.exe / net1.exe. SecEdit.exe ran from `ossec-agent\` as SYSTEM, started by 32-bit PowerShell; it exported a policy, checked ResetLockoutCount and deleted the file | False positive: the agent's own SCA check | 04 |
| 5 | Oct 28 | Detect file creation | Created `C:\fim-test\test1.txt` | 554 (L5) at 11:45:45.594 | Detected | 05 |
| 6 | Oct 28 | Detect file modification | Add-Content at 12:01 | 550 (L7) at 12:01:04.109 | Detected | 06 |
| 6 | Oct 28 | Detect file deletion | Deleted `test1.txt` (action time not recorded) | 553 (L7) at 18:23:26.068 | Detected | 07 |
| 7 | Oct 28 | Detect SSH login with a nonexistent user | SSH from the Windows host as `nosuchuser` | 5710 (L5) x5 records, 18:50:43 to 18:51:15, source 192.168.255.1, via journald; 2502 (L10) at 18:51:15 | Detected | 08, 09, 10 |
| 8 | Nov 2 | Log every attempt of a brute-force run | Hydra against disposable account `secitest`, 6 passwords (5 wrong, 1 correct) | 11 events, 11:10:21 to 11:10:23: 5503 x5, 5715 x1, 5760 x5, all from 192.168.255.129 | Detected | 11, 12 |
| 8b | Nov 2 | Trigger brute-force correlation | `hydra -l secitest -P ~/test-passwords-2.txt ssh://192.168.255.128`, 9 attempts | 5763 (L10) at 11:55:32.948, the second Hydra finished | Detected | 13, 14 |
| 9 | Nov 3 | Block a brute-force source automatically | `firewall-drop` on rules 5712 and 5763, timeout 180 s; sshpass loop set for 10 attempts as `nosuchuser` from Kali; 5 denials before the block | 5712 (L10) at 11:56:00.865; 651 "Host Blocked" at 11:56:02.861 (2.0 s later); 652 "Host Unblocked" at 11:59:02.916 (180.06 s later). Kali: SSH "Connection timed out", ping 100% loss, then replies after unblock | Detected, blocked, automatically unblocked | 15, 16, 17 |
| 10 | Nov 4 | Detect and correlate Windows logon failures | 12 failed logons, 12 unique usernames, local source | 12 events (Event ID 4625) over about 45 s: 60122 (L5) x11 and 60204 (L10) at 11:08:43.391, the 8th failure. Three attempts with the same username were logged as one 4625 event | Detected | 18, 19 |
| 11 | Nov 4, Nov 7 | Detect a successful login after repeated failures | Custom rule 100010, tested in `wazuh-logtest`, then live twice | Fired in logtest. Live: failures alerted, the successful login produced no 5715 or 100010 | Did not fire live; cause not found | [notes.md](notes.md) |
| 12 | Nov 8 | Detect crontab creation | Added `/var/spool/cron/crontabs` to FIM, created a crontab with `crontab -` | 554 (L5) at 12:30:09.804 and 12:30:09.812; 553 (L7) at 12:30:09.837 | Detected after extending FIM scope | 20 |
| 13 | Nov 8 | Capture process creation | `cmd.exe /c echo wazuh-process-test` from PowerShell | 92004 (L4) at 12:41:07.168. Full command line, parent PowerShell, image path, integrity Medium and SHA256 captured | Detected, no configuration change | 21 |
| 6 (retest) | Dec 1 | Measure FIM alert delay | Scripted create, modify, delete of `latency-test4.txt` with UTC action times | Alert minus action time: create -0.100 s, modify 0.000 s, delete -0.131 s. Negative values reflect clock difference | Timestamps within 0.14 s | [notes-retests.md](notes-retests.md) |
| 12 (retest) | Dec 1 | Prove the FIM path change closed the gap | Created a crontab with the path removed, then with it restored | Removed: no file alert in 60 s. Restored: 554 (L5) x2 and 553 (L7) x2 at 09:59:43 | Confirmed | 22 |
| 9 (whitelist) | Dec 1 | Confirm a whitelisted host is not blocked | Failed SSH logins as `nosuchuser` from the Windows host (192.168.255.1) | 5712 (L10) at 10:10:16.738; no 651, no iptables DROP at 10:11:25, no Active Response log entry that day | Detected, not blocked | 23 |
| 9 (5763) | Dec 1 | Active Response on rule 5763 | Parallel Hydra from Kali against `secitest` | 5760 x7; 5763 at 10:59:22.814; 651 at 10:59:24.416 (+1.60 s); 652 at 11:02:24.453 (180.04 s later). Ping 100% loss, then replies. Password found before the block; no 5715 or 100010 | Blocked and unblocked; iptables and SSH timeout not checked in this run | 24 |
| 11 (retest) | Dec 1 | Rule 100010 live | Two `hydra -t 1` runs, 3 wrong passwords and 1 correct | 100010 (L12) at 11:11:56.276 and 11:16:28.428; no separate 5715 | Fired in both runs | 25, 26, 27 |
| Alert counts | Dec 1 | Compare alerts with attempts | Same single-thread runs | Each run: 4 attempts, 5 sshd lines, 5 alerts (5503 x1, 5760 x3, 100010 x1) | Alert counts are not attempt counts | 25, 26 |
| 10 (remote) | Dec 1 | Remote Windows logon failures | 12 `smbclient` failures from Kali, usernames `kalitest01` to `kalitest12` | 12 x 4625 (logon type 3): 60122 x11, 60204 at 11:29:03.144 (8th) | Detected | 28 |
| 10 (same user) | Dec 2 | Repeat the same-username case | 3 failures for one username with `net use \\localhost\IPC$` | One 4625 event and one 60122 (L5) at 11:16:05.804. An earlier run that day also logged one 4625, but the server VM was off | Reproduced; cause not investigated | 29 |
| 12 (rule) | Dec 2 | Dedicated crontab rule 100020 | Created a user crontab after adding the rule | 100020 (L8) once at 11:48:26.433, T1053.003 | Fired; `tmp.` exclusion tested Dec 3 | 30 |
| 12 (exclusion) | Dec 3 | Confirm 100020 ignores `tmp.` files | Created an empty `tmp.exclusiontest` in the crontab path with `sudo touch` | 554 (L5) for the file; no 100020. 5402 logged the sudo command | Excluded as intended | [notes-retests.md](notes-retests.md) |
| 11 (vs 40112) | Dec 3 | Compare rule 100010 with stock rule 40112 | `wazuh-logtest` with sample lines: 9 failed SSH logins, then 1 accepted, same source IP | 5760 on failures 1-7 and 9, 5763 (L10) on the 8th, 40112 (L12) on the success | 40112 took the success, not 100010; logtest only, not live | [notes-retests.md](notes-retests.md) |

## Limits

- Parallel Hydra runs do not allow per-attempt timing. Alert counts are alert records, not distinct attempts.
- FIM delay is bounded by the clock difference between the two machines.
- Rule 100010 failed to fire live on Nov 4 and Nov 7, and the cause is unknown.
- This is a small single-network lab and shows detection behaviour, not production coverage.
