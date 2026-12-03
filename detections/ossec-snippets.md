# Configuration snippets

Copied from the live configs on 2026-12-02 (Wazuh 4.14). Only the parts changed or relevant to the tests are shown. Stock defaults (placeholder email settings, localhost whitelist, the default `active-response options here` block) are left out. See the backup table in the README for the backup files.

## Server: `/var/ossec/etc/ossec.conf` (wazuh-server)

### Active Response whitelist (inside the existing `<global>` block)

```xml
<white_list>192.168.255.1</white_list>
<white_list>192.168.255.128</white_list>
```

192.168.255.1 is the Windows host and 192.168.255.128 is the Wazuh server. The Dec 1 whitelist test used the Windows host.

### Active Response: firewall-drop

```xml
<active-response>
  <command>firewall-drop</command>
  <location>local</location>
  <rules_id>5712,5763</rules_id>
  <timeout>180</timeout>
</active-response>
```

The `firewall-drop` command was already defined in the default config. It runs on the Wazuh server and blocks the attacker's IP with iptables.

### File integrity monitoring: crontab path (Step 12)

```xml
<directories realtime="yes" check_all="yes" report_changes="yes">/var/spool/cron/crontabs</directories>
```

## Windows agent: `C:\Program Files (x86)\ossec-agent\ossec.conf` (win11-host)

### File integrity monitoring: test folder (Step 5)

```xml
<directories check_all="yes" realtime="yes" report_changes="yes">C:\fim-test</directories>
```

### Sysmon event channel (Step 3)

```xml
<localfile>
  <location>Microsoft-Windows-Sysmon/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```
