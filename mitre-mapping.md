# MITRE ATT&CK Mapping

Each detection verified in the lab, mapped to ATT&CK tactic and technique. For stock rules, technique IDs are the `<mitre>` tags in the Wazuh 4.14 ruleset, read from the server. For my custom rules (100010, 100020), I chose the tag. Evidence files are in `screenshots/`.

## Attack detections

| Step | Test | Rule | Level | Tactic | Technique | Evidence |
|---|---|---|---|---|---|---|
| 7 | SSH login as nonexistent user | 5710 | 5 | Credential Access; Lateral Movement | T1110.001 Password Guessing; T1021.004 SSH | 08, 09, 10 |
| 7 | Repeated SSH password failures | 2502 | 10 | Credential Access | T1110 Brute Force | notes.md |
| 8 | Hydra: failed SSH password | 5760 | 5 | Credential Access; Lateral Movement | T1110.001; T1021.004 | 11, 12 |
| 8 | Hydra: PAM login failure | 5503 | 5 | Credential Access | T1110.001 | 12 |
| 8 | Hydra: successful login | 5715 | 3 | Initial Access; Persistence; Privilege Escalation; Defense Evasion; Lateral Movement | T1078 Valid Accounts; T1021 Remote Services | 12 |
| 8b, 9 | Brute force against a real user | 5763 | 10 | Credential Access | T1110 Brute Force | 13, 14, 24 |
| 9 | Nonexistent-user brute force, with Active Response | 5712 | 10 | Credential Access | T1110 Brute Force | 16, 17 |
| 10 | 8 Windows logon failures from one source | 60204 | 10 | Credential Access | T1110 Brute Force | 18, 19, 28 |
| 10 | Individual Windows logon failure | 60122 | 5 | not used | Wazuh tags this T1531, which does not describe a failed logon. T1110 from 60204 is used instead | 18, 29 |
| 11 | Success after repeated SSH failures | **100010** (custom) | 12 | Credential Access | T1110 Brute Force | 25, 26, 27 |
| 12 | Crontab file changes, path under FIM | 554, 553 | 5, 7 | Execution; Persistence; Privilege Escalation | T1053.003 Cron (my mapping; stock rules are generic) | 20, 22 |
| 12 | New user crontab file | **100020** (custom) | 8 | Execution; Persistence; Privilege Escalation | T1053.003 Cron | 30 |
| 13 | cmd.exe launched from PowerShell (Sysmon) | 92004 | 4 | Execution | T1059.003 Windows Command Shell | 21 |

## File integrity monitoring tests (Steps 5-6)

| Action | Rule | Level | Wazuh technique tag | Tactic |
|---|---|---|---|---|
| Create | 554 | 5 | none | n/a |
| Modify | 550 | 7 | T1565.001 Stored Data Manipulation | Impact |
| Delete | 553 | 7 | T1070.004 File Deletion; T1485 Data Destruction | Defense Evasion; Impact |

These tests used a harmless file, to validate monitoring. The tags belong to the rules.

## Alert triage (Step 4)

| Rule | Level | Wazuh technique tag | Verdict |
|---|---|---|---|
| 92066 | 4 | T1059.001 | False positive |
| 92021 | 3 | T1070.004 | False positive |
| 92031 | 3 | T1087 Account Discovery | False positive |

The activity was the Wazuh agent's own SCA check. The SecEdit command it ran is also a real attacker technique (T1201 Password Policy Discovery), so the verdict rested on parent process, working directory, account and timing.

## Response events (Step 9)

Rules 651 (Host Blocked) and 652 (Host Unblocked) record the Active Response action and have no ATT&CK technique.

## Coverage

| Tactic | Status |
|---|---|
| Credential Access | Tested: SSH and Windows brute force, correlation, success after failures |
| Execution | Tested: process creation via Sysmon; cron path monitored |
| Persistence | Tested: crontab file creation via FIM and rule 100020 |
| Initial Access, Lateral Movement | Rule tags observed on SSH logins; no intrusion or pivot simulated |
| Defense Evasion, Impact | Rule tags on FIM tests only |
| Discovery | Triaged as a false positive (Step 4) |
| Other tactics | Not in scope for this lab |
