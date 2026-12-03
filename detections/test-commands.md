# Test commands

Commands used in the lab, copied from Kali's shell history (2026-12-02) and the notes. Rule IDs are the ones observed in the results table. Only run these against your own lab VMs.

Attacker: Kali 192.168.255.129. Target: wazuh-server 192.168.255.128. `secitest` is a disposable lab account.

## SSH brute force with Hydra (Steps 8, 8b, 11)

```bash
# Step 8: 6-entry list (5 wrong, 1 correct). Observed: 5760 x5, 5503 x5, 5715 x1
hydra -l secitest -P ~/test-passwords.txt ssh://192.168.255.128

# Step 8b and Dec 1 Active Response test. Observed: 5763 (level 10); on Dec 1 also 651 then 652
hydra -l secitest -P ~/test-passwords-2.txt ssh://192.168.255.128

# Step 11, one task at a time. Custom rule 100010 fired live on Dec 1 (level 12)
hydra -t 1 -l secitest -P ~/test-passwords.txt ssh://192.168.255.128
```

## Nonexistent user and Active Response (Steps 7 and 9)

```bash
# Observed: 5712 (level 10), then 651 Host Blocked, then 652 Host Unblocked after 180 s
for i in $(seq 1 10); do sshpass -p 'wrongpass' ssh -o StrictHostKeyChecking=no -o PreferredAuthentications=password -o PubkeyAuthentication=no nosuchuser@192.168.255.128; done
```

The same command from the Windows host (192.168.255.1) was used for the whitelist test: 5712 fired and no block was applied.

## Remote Windows failed logons (Dec 1)

```bash
# 12 unique usernames from Kali to the Windows host. Observed: 4625 x12, 60122 x11, 60204 at the 8th
for i in $(seq -w 1 12); do echo "kalitest$i:"; smbclient -L //192.168.255.1 -U "kalitest$i%WrongPass123" -m SMB3 2>&1 | head -n 3; sleep 2; done
```

## Windows host (PowerShell)

```powershell
# Step 13: Sysmon process creation. Observed: 92004
cmd.exe /c echo wazuh-process-test

# Step 10 Test 1 retest: 3 failed logons with the same username (net use needs a wrong password). Observed: one 4625, one 60122
net use \\localhost\IPC$ /user:sameuser02 <wrong-password>

# Read 4625 events (needs an elevated PowerShell)
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625} -MaxEvents 15
```

## Cron persistence on wazuh-server (Step 12, rule 100020)

```bash
# Create a crontab (example entry). Observed: 100020 (level 8) at creation
echo '* * * * * echo after-test >> /tmp/cron-test.log' | crontab -

# Remove it afterwards. Observed: 553 file deleted
crontab -r
```

## Checks on the server

```bash
# Active Response block while it is active, and after the timeout
sudo iptables -L INPUT -n
sudo tail /var/ossec/logs/active-responses.log

# Validate rule changes before restarting
sudo /var/ossec/bin/wazuh-analysisd -t
```
