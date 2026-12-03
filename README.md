# Wazuh SIEM Home Lab

A home SOC lab on Wazuh 4.14: log collection from Linux and Windows, simulated SSH and Windows logon attacks from Kali, custom correlation rules, and automatic response. Every result below comes from real alerts, with rule IDs, levels and timestamps (IST).

All attacks were run against my own VMs on an isolated VMware NAT network. The `secitest` account is disposable and its password is a lab-only credential. The account was locked and expired after testing (Dec 3).

## Dashboard overview

![Wazuh Threat Hunting dashboard, Oct 28 to Dec 3, 2026](screenshots/31-dashboard-overview.png)

Both monitored systems from Oct 28 to Dec 3, 2026. The totals include routine system activity, not only my attack tests; the verified detections are listed below.

## Architecture

```mermaid
flowchart LR
    K["Kali VM<br/>Hydra, sshpass, smbclient"]
    subgraph SRC["Monitored systems"]
        L["wazuh-server (Ubuntu)<br/>sshd via journald<br/>FIM: crontabs"]
        W["win11-host<br/>Event Log 4625, Sysmon<br/>FIM: C:\fim-test"]
    end
    subgraph MGR["Wazuh manager"]
        R["Decoders and rules<br/>5712, 5763, 60204<br/>custom 100010, 100020"]
    end
    D["Dashboard alerts<br/>Threat Hunting"]
    AR["Active Response on wazuh-server<br/>firewall-drop, 180 s"]

    K -- "SSH brute force" --> L
    K -- "SMB logon failures" --> W
    W -- "SSH failed-login and whitelist tests" --> L
    L -- "logs and FIM events" --> R
    W -- "agent 001" --> R
    R --> D
    R -- "level 10 trigger" --> AR
    AR -- "iptables DROP on Kali IP" --> L
```

Lab network: VMware NAT 192.168.255.0/24. Server 192.168.255.128 (Ubuntu 24.04, 6 GB RAM, Wazuh all-in-one), Kali 192.168.255.129, Windows 11 host 192.168.255.1 (agent 4.14.9, whitelisted from blocking).

## Verified results

| Area | Test | Result |
|---|---|---|
| Alert triage | SecEdit.exe alerts (92066, 92021, 92031) | False positive: the agent's own SCA check, decided by parent process, working directory, account and timing |
| File integrity | Create, modify, delete in `C:\fim-test` | 554, 550, 553 raised in real time, timestamped within 0.14 s of each action |
| SSH detection | Failed logins as a nonexistent user | 5710 (L5) with correct source IP, plus 2502 (L10) |
| Brute force | Hydra, 6 attempts (5 wrong, 1 correct) | 11 events, source IP correct: 5760 x5, 5503 x5, 5715 x1 |
| Brute-force correlation | Hydra, 9 attempts | 5763 (L10) at the 8th failure |
| Active Response, rule 5712 | Nonexistent-user brute force | Block 2.0 s after the alert, unblock 180.06 s later; ping 100% loss and SSH timeout while blocked |
| Active Response, rule 5763 | Hydra against a real user | Block 1.60 s after the alert, unblock 180.04 s later; ping 100% loss while blocked. Hydra found the password before the block applied |
| Whitelist | Failed SSH logins from the Windows host | 5712 fired, no 651 block, no iptables DROP |
| Windows logons | 12 failed logons (4625), local and from Kali over SMB | 60122 x11 and correlation 60204 (L10) at the 8th failure, both times |
| Process telemetry | `cmd.exe` launched from PowerShell | 92004 with command line, parent, SHA256 and integrity level, no config change needed |
| Persistence | Crontab creation | No alert with the path unmonitored; 554 and 553 once `/var/spool/cron/crontabs` was added to FIM |
| Custom rule 100010 | Success after 3 failures from one IP | Passed `wazuh-logtest`; fired live twice (L12) |
| Custom rule 100020 | New file in the crontab path | Fires (L8) on a new crontab file, T1053.003 |
| Alerts vs attempts | Single-thread Hydra, 4 attempts | 5 sshd lines and 5 alerts (5503 x1, 5760 x3, 100010 x1): alert counts are not attempt counts |

## Highlights

- **Full detect, correlate, respond chain.** Failed logins (5710 for a nonexistent user, 5760 for a real one) lead to a level 10 alert (5712 or 5763), which triggers `firewall-drop` (651 Host Blocked) and unblocks on its own (652).
- **Debugging Active Response.** The first attempt did not fire because it was scoped to 5763. A nonexistent-user attack reaches 5712 instead, so I added it.
- **Monitoring scope is a detection decision.** Crontab creation produced no alert until the path was added to FIM; before and after both tested.
- **Windows logging.** Three same-user failures produced one 4625 event and one alert (60122), reproduced in a second run; 12 unique usernames produced 12 events and the correlation alert. I did not investigate why same-user failures collapse.
- **MITRE mapping.** Technique IDs are from the Wazuh ruleset (mostly T1110); where Wazuh's tag fits poorly (60122 tagged T1531), I used T1110 from 60204. Full table: [mitre-mapping.md](mitre-mapping.md).

## Alert triage example (Step 4)

After restarting the agent, Wazuh raised "SecEdit.exe binary in a suspicious location" (92066), "Powershell was used to delete files" (92021) and "Discovery activity executed" (92031). The command (export a security policy, check ResetLockoutCount, delete the file) is also a real attacker technique, password policy discovery (T1201). I checked the context instead of the rule name: the working directory was `ossec-agent\`, the parent was 32-bit PowerShell, the account was SYSTEM, and the timing matched the agent restart. Verdict: false positive, the agent's own SCA check.

## Custom rule: success after repeated failures (100010)

Built-in rule 5763 only flags the failures. This rule raises a level 12 alert when a login succeeds after 3 failures from the same source IP within 120 s, which is the case that matters most to an analyst.

```xml
<rule id="100010" level="12" frequency="3" timeframe="120">
  <if_sid>5715</if_sid>
  <if_matched_sid>5760</if_matched_sid>
  <same_source_ip />
  <description>sshd: successful login after repeated failed logins from the same source IP (possible brute-force success).</description>
  <mitre><id>T1110</id></mitre>
  <group>authentication_success,authentication_failures,</group>
</rule>
```

Tested in `wazuh-logtest` first, then live with single-thread Hydra runs (3 wrong passwords, 1 correct). The rule is SSH-specific.

**Compared with stock rule 40112** (authentication failures followed by a success): in `wazuh-logtest` on Dec 3, with sample lines of 9 failures and then 1 success, 5763 fired at the 8th failure and the success raised 40112 (level 12), not 100010. In the Dec 1 live runs, with only 3 failures, the success raised 100010. So 100010's value here is the earlier, lower threshold; after enough failures to trigger 5763, the stock rule took the event in this test.

## Custom rule: new user crontab file (100020)

The default Wazuh FIM scope did not cover crontabs, so I added the path to FIM and wrote a rule on top of the generic "file added" alert (554). It raises a level 8 alert when a user crontab file appears, with a pattern written to exclude the temporary files that `crontab -` creates (T1053.003).

```xml
<rule id="100020" level="8">
  <if_sid>554</if_sid>
  <field name="file" type="pcre2">^/var/spool/cron/crontabs/(?!tmp\.)[^/]+$</field>
  <description>FIM: user crontab file created (possible cron persistence).</description>
  <mitre><id>T1053.003</id></mitre>
</rule>
```

Verified live: a new crontab file raised 100020 once (level 8, T1053.003) at 11:48:26 IST. The `tmp.` exclusion was tested on Dec 3: an empty file named `tmp.exclusiontest` in the same path raised 554 and no 100020.

## Configuration changes

| Change | Backup |
|---|---|
| Sysmon event channel (agent `ossec.conf`) | `ossec.conf.bak` |
| FIM on `C:\fim-test` (agent `ossec.conf`) | none taken |
| Active Response and whitelist | `ossec.conf.bak-pre-ar` |
| Custom rule 100010 | `local_rules.xml.bak-pre-custom` |
| FIM on `/var/spool/cron/crontabs` | `ossec.conf.bak-pre-cron-fim` |
| Custom rule 100020 | `local_rules.xml.bak-pre-cronrule` |

## Lessons learned

- Scope a response to the rule an attack path really reaches: a nonexistent-user attack hit 5712, not 5763.
- Automatic blocking is not prevention by itself: in the 5763 run, Hydra found the password before the block applied.
- Passing `wazuh-logtest` does not guarantee a rule fires live, so test both.
- A path that is not monitored raises no alert.
- Alert counts are not attempt counts.

## Next improvements

- Test what rule 100020 does when an existing crontab is edited.
- Repeat the 100010 and 40112 comparison with a live attack.
- Find out why 100010 did not fire on Nov 4 and Nov 7.
- Tune one rule against a false positive and record alert counts before and after.

## Reproduce the tests

The custom rules are in [detections/local_rules.xml](detections/local_rules.xml). Commands for the Hydra, sshpass and smbclient tests are in [detections/test-commands.md](detections/test-commands.md). Config snippets are in [detections/ossec-snippets.md](detections/ossec-snippets.md).

## Scope notes

Small single-network lab: it demonstrates detection behaviour, not production coverage. Rule 100010 did not fire in two earlier live runs (Nov 4, Nov 7) and fired in two runs on Dec 1; I did not find the cause of the earlier failures. In the parallel Hydra run used to test Active Response on 5763, the accepted login also produced no 5715 or 100010 alert, although the journal shows it, logged before the failed attempts. The remote Windows test used a temporary SMB firewall rule, removed afterwards. Details are in [notes.md](notes.md).

## Evidence

![Brute-force alerts from Kali](screenshots/12-wazuh-bruteforce-alerts.png)
![Active Response: 5712, 651 Host Blocked, 652 Host Unblocked](screenshots/16-ar-dashboard-events.png)
![Rule 60204 at the 8th failed Windows logon](screenshots/19-rule60204-details.png)
![Sysmon process creation, rule 92004](screenshots/21-sysmon-process-execution-details.png)
![Custom rule 100010 on the dashboard](screenshots/27-rule100010-dashboard.png)
![Custom rule 100020 on a new crontab file](screenshots/30-rule100020-cron-persistence.png)

## Skills demonstrated

Log collection (journald, Windows Event Log, Sysmon) · file integrity monitoring · attack simulation (Hydra, smbclient) · alert triage · custom correlation rules with `wazuh-logtest` and live testing · Active Response · MITRE ATT&CK mapping · evidence-based documentation

## Repository

| Path | Contents |
|---|---|
| `results-table.md` | Every test with rule IDs, levels, timestamps and evidence |
| `mitre-mapping.md` | ATT&CK mapping |
| `notes.md`, `notes-retests.md` | Step-by-step notes and Dec retests |
| `detections/` | Custom rules, config snippets, test commands |
| `screenshots/` | Dashboard and terminal evidence |
