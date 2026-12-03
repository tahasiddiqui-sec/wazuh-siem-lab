# Retests - Dec 1 to Dec 3, 2026

Times are IST unless marked UTC.

## FIM alert delay (C:\fim-test, real-time) - Dec 1

| Action | Action time (UTC) | Alert time (UTC) | Difference |
|---|---|---|---|
| Create | 04:18:46.441 | 04:18:46.341 | -0.100 s |
| Modify | 04:19:06.454 | 04:19:06.454 | 0.000 s |
| Delete | 04:19:26.461 | 04:19:26.330 | -0.131 s |

An earlier run (latency-test3) was excluded: the create and modify alerts arrived 70.7 s and 50.8 s after the actions, 0.2 s apart, and no delete time or alert was captured. Cause not identified.

## Crontab before/after - Dec 1

- Backups: `ossec.conf.bak-pre-beforeafter`, `crontab.bak-before-test`.
- Path removed from `<syscheck>`, manager restarted, crontab recreated after 04:25:56 UTC: no cron file alert in the following 60 s.
- Config restored, manager restarted, crontab recreated: 554 x2 and 553 x2 at 04:29:43 UTC.
- Correction: I first recorded the test cron job as removed. On Dec 2 it was still present (not removed, or recreated; unknown). It was backed up and removed on Dec 2.

## Whitelist - Dec 1

- Failed SSH logins from 192.168.255.1 as `nosuchuser`.
- Rule 5712 (level 10) at 10:10:16.738.
- `iptables -L INPUT -n` at 10:11:25 showed no rules; no rule 651; no Active Response log entry for the day.

## Active Response on rule 5763 - Dec 1

- Parallel Hydra from Kali against `secitest`: 5760 x7, 5763 at 10:59:22.814.
- 651 at 10:59:24.416 (+1.60 s); 652 at 11:02:24.453 (180.04 s later). Ping showed 100% loss, then replies.
- Hydra found the password before the block. No 5715, 5503 or 100010 alert for it, although the journal shows the accepted login, logged before the failed lines.
- iptables and SSH timeout were not checked in this run.

## Rule 100010 live - Dec 1

- Two `hydra -t 1` runs: 100010 (level 12) at 11:11:56.276 (`logall` on, line seen in archives) and 11:16:28.428 (`logall` off).
- Each run: 4 attempts, 5 sshd lines, 5 alerts (5503 x1, 5760 x3, 100010 x1).
- `logall` restored to `no`. The Nov 4 and Nov 7 failures remain unexplained.

## Remote Windows logons - Dec 1

- 12 `smbclient` failures from 192.168.255.129: 12 x 4625 (logon type 3), 60122 x11, 60204 at 11:29:03.144 (8th).
- The temporary SMB firewall rule was removed afterwards.

## Same-username logon failures - Dec 2

- 10:44 run: 3 failures, one 4625 event. No alert; the server VM was off.
- 11:16 run (server up): 3 failures, one 4625 event, one 60122 alert at 11:16:05.804.
- Cause of the single event not investigated.

## Custom rule 100020 - Dec 2

- Backup `local_rules.xml.bak-pre-cronrule`; `wazuh-analysisd -t` exit 0; manager restarted.
- `wazuh-logtest` not used: FIM events are decoded by syscheck, not from plain log lines.
- Crontab created at 11:48:26: 100020 fired once at 11:48:26.433 (level 8, T1053.003).
- The `tmp.` exclusion was not exercised (no temporary-file alerts appeared in this run).
- Test crontab removed at 12:02.

## Rule 100020 `tmp.` exclusion - Dec 3

- `sudo touch /var/spool/cron/crontabs/tmp.exclusiontest`, then searched `alerts.json` for the filename after 15 s.
- Matches: 554 (level 5, file added) and 5402 (level 3, the sudo command). No 100020.
- This used an empty test file, not a temporary file written by `crontab`.

## Rule 100010 compared with stock rule 40112 - Dec 3

- `wazuh-logtest`, one session, sample log lines: 9 `Failed password` then 1 `Accepted password` for `secitest` from 192.168.255.129.
- Failures 1-7: 5760. Failure 8: 5763 (level 10). Failure 9: 5760. Success: 40112 (level 12).
- 100010 did not take the success in this case. With 3 failures in the Dec 1 live runs, 100010 fired.
- Limit: logtest with constructed lines, not a live attack. A 3-failure case was not run in this comparison.
