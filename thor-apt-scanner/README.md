# THOR APT Scanner → Wazuh

> Ingest THOR scan findings into Wazuh — either agentless (live syslog TCP/TLS or offline JSON reports) or agent-based (live and offline reports from endpoints). This integration ensures THOR’s detections of hacking tools, backdoors, remnants of attacker activity (artifact & configuration changes), YARA / IOC matches, and log anomalies are immediately available in Wazuh for alerting, correlation, and threat hunting.

---

## Prerequisites

| Requirement                                                   | Version / Notes              |
| ------------------------------------------------------------- | ---------------------------- |
| [**Wazuh Manager**](https://wazuh.com/)                       | 4.x (tested 4.12)            |
| [**THOR APT Scanner**](https://www.nextron-systems.com/thor/) | JSON formats v1.x.x – v2.x.x |


---
![THOR Findings Ingestion Methods into Wazuh](ingestion-methods/images/THOR_Findings_Ingestion_Methods_into_Wazuh.jpg)

## 1. Method A – Agentless Ingestion
Agentless mode is used when no Wazuh agent is installed on the endpoint. It is best suited for scenarios where THOR findings are sent via Syslog (live ingestion over TCP/TLS) or when offline THOR JSON reports are dropped directly on the Wazuh manager for processing.

### 1.A Live TCP Syslog

**Step 1**. Enable syslog reception on Wazuh Manager (`/var/ossec/etc/ossec.conf`):

Add the folowing stanza in /var/ossec/etc/ossec.conf

```
<ossec_config>
...
  <remote>
    <connection>syslog</connection>
    <port>514</port>
    <protocol>tcp</protocol>
    <allowed-ips>ipv4-scanned-host</allowed-ips>
  </remote>
...  
</ossec_config>
```
**Step 2**. Load Decoders and Rules:

Provides Wazuh with necessary decoders and rules for parsing, classifying, and alerting on incoming THOR log events.

```bash
cp thor_decoders.xml /var/ossec/etc/decoders/
cp thor_rules.xml    /var/ossec/etc/rules/
```
**Step 3**. Restart Wazuh Manager:
```
sudo systemctl restart wazuh-manager
```
**Step 4**. Run THOR with syslog output:
Ingest THOR findings via Syslog by running THOR with the following minimal command:
```
.\thor64.exe --syslog 172.31.42.144:514:SYSLOGJSON:TCP --utc
```

### 1.B Live TCP/TLS Syslog
When confidentiality and integrity of THOR findings are required, use syslog over TLS. The setup follows the [official Wazuh documentation](https://wazuh.com/blog/integrating-sentinelone-xdr-with-wazuh/#:~:text=While%20the%20Wazuh%20remote%20service,the%20Wazuh%20manager%20for%20analysis).

**Step 1**. Install syslog-ng.

**Step 2**. Generate self-signed TLS certificates
> Note: THOR will fail to establish a TLS connection if the certificate does not include a valid Common Name (CN), such as the server’s FQDN or hostname.

**Step 3**. Configure syslog-ng to receive THOR logs:

```
source s_thor_tls {
    network(
        transport("tls")
        ip("wazuh-host-ipv4")
        port(514)
        tls(
            key-file("/etc/syslog-ng/key.pem")
            cert-file("/etc/syslog-ng/server-cert.pem")
            peer-verify(optional-untrusted)
        )
    );
};

destination d_thor_tls_file {
    file("/var/log/thor_tls_syslog.json"
         create-dirs(yes)
         owner("wazuh") group("wazuh") perm(0640));
};

log { source(s_thor_tls); destination(d_thor_tls_file); };
```

**Step 4**. Add the following <localfile> stanza inside the `/var/ossec/etc/ossec.conf` to enable collection of THOR TLS syslog findings.
```
<localfile>
  <log_format>syslog</log_format>
  <location>/var/log/thor_tls_syslog.json</location>
  <label key="@source">thor-syslog</label>
</localfile>
```
**Step 5**. Load Decoders and Rules

```bash
cp thor_decoders.xml /var/ossec/etc/decoders/
cp thor_rules.xml    /var/ossec/etc/rules/
```
**Step 6**. Restart Wazuh manager:

```
sudo systemctl restart wazuh-manager.service
```
**Step 7**. Run THOR with TLS syslog:
Execute THOR with the following minimal command-line options:
```.\thor64.exe --syslog 172.31.42.144:6514:SYSLOGJSON:TCPTLS --utc``

## 1.2 Offline THOR Reports → Wazuh Manager
Used when THOR reports are generated offline and later ingested by Wazuh Manager.
**Step 1**. Add file monitor stanza:
```
<localfile>
  <location>/var/log/thor/thor_report_offline.json</location>
  <log_format>json</log_format>
  <label key="@source">thor-offline</label>
</localfile>
```
**Step 2**. Create monitored file:
```
sudo touch /var/log/thor/thor_report_offline.json
```
**Step 3**. Load Decoders and Rules:

```bash
cp thor_decoders.xml /var/ossec/etc/decoders/
cp thor_rules.xml    /var/ossec/etc/rules/
```
**Step 4**. Restart Wazuh manager:
```
sudo systemctl restart wazuh-manager.service
```
**Step 5**. Copy TTHOR findings into monitored file: 
```
sudo cp thor_report.json /var/log/thor_report_offline.json
```
## 2. Method B - Agent-Based (Windows, Linux, macOS)
Agent-based ingestion runs through deployed Wazuh agents on endpoints. This supports both live scan output and offline report ingestion.

### 2.1 Live THOR Scans → Agent

**Step 1**. Configure the agent’s `ossec.conf` to monitor the file path where THOR writes its findings. 

```
<localfile>
  <location>C:\THOR\thor_live_scan.json</location>
  <log_format>json</log_format>
  <label key="@source">thor-agent</label>
</localfile>
```
**Step 2**. Create the monitored file (Windows) with the exact name and path specified in the ossec.conf stanza.
 ```
 Out-File -FilePath "C:\THOR\thor_live_scan.json" -Encoding utf8
 ```
**Step 3**. Load Decoders and Rules into Wazuh Manager
```bash
cp thor_decoders.xml /var/ossec/etc/decoders/
cp thor_rules.xml    /var/ossec/etc/rules/
```
**Step 4**. Restart the Wazuh Agent:
```
Restart-Service WazuhSvc
```

### 2.2 Offline THOR Reports → Agent

**Step 1**. Configure the Wazuh agent to monitor THOR JSON logs:
```
<localfile>
    <location>C:\THOR\*.json</location>
    <log_format>json</log_format>
    <only-future-events max-size="2GB">no</only-future-events>
    <label key="@source">thor-agent</label>
  </localfile>
```
**Step 2**. Load Decoders & Rules into Wazuh Manager:
```bash
cp thor_decoders.xml /var/ossec/etc/decoders/
cp thor_rules.xml    /var/ossec/etc/rules/
```
**Step 3**. Restart the Wazuh Agent
```
Restart-Service WazuhSvc
```
**Step 4**. Drop THOR report(s) into monitored folder → automatically ingested.

## Decoder Logic
Decoder types used:
* Syslog-based (agentless live TCP/TLS)
* Agent-based/Offline THOR reports (agent and offline JSON THOR reports)

### Syslog-based

When THOR sends logs over syslog, each finding includes a syslog header. The parent decoder `thor-syslog` matches the program name `^THOR$` to identify THOR findings. During pre-decoding, Wazuh extracts the timestamp, hostname, and program name from that header. After this step, the JSON object of the finding is parsed using the `JSON_Decoder`  Wahuh's plugin. This extracts all THOR fields from the JSON body. The decoder also checks the "log_version" value to detect whether the json finding is `v1`, `v2` format. The versioned decoder keeps its own name in Wazuh (`use_own_name=true`) and removes empty fields (`json_null_field=discard`). The version tag is important because THOR JSON structures differ between versions, and this ensure that rules map to the correct THOR JSON fields to trigger an alert.

### Agent-based/Offline THOR reports
In this case, the decoder logic relies on the default Wazuh JSON parent decoder (`<parent>json</parent>`) to detect JSON logs.
A `PCRE2` prematch on the `log_version` field determines whether the log belongs to a THOR finding and identifies its version (`v1`, `v2`).
Once the version is matched, the `JSON_Decoder` plugin extracts all THOR fields.
The configuration includes `json_array_structure=array` to correctly handle any JSON array elements and `json_null_field=discard` to remove empty fields.
The setting `use_own_name=true` preserves the decoder name, allowing rules to link each event with the correct THOR version and field schema.
This ensures that alerts are triggered for that specific version.

## Rule Logic
Decoders only parse and normalize, they do not create alerts. Wazuh stores all parsed events in `/var/ossec/logs/archives/` `archives.json` / or/and `archives.log` when archive logging is enabled. Only events that match a rule and meet the alert threshold are written to alerts index (`wazuh-alerts-*`) and shown in dashboards.By default, alerts are generated for level ≥ 3 and saved to `alerts.json / alerts.log`, then indexed for dashboards.
Each THOR JSON version has a base rule that binds to the decoder via `<decoded_as>` (for example, `thor-json-v1`, `thor-json-v2`). The base runs with level="0" and noalert="1", so it never raises an alert, it only scopes the children through `<if_sid>`. This cleanly separates json schemas per version and makes adding a new THOR JSON version a simple add (new base + children rules).
Child rules match the THOR `level` field (`PCRE2`: `Alert, Warning, Notice`) and set [Wazuh severity](https://documentation.wazuh.com/current/user-manual/ruleset/rules/rules-classification.html): 

* Alert → 12
* Warning → 8
* Notice → 4 

Rule descriptions include `$(module)` and `$(message)` for quick context, and rules are grouped (alert, warning, notice) for filtering and dashboards.

> Dashboards focus on alerts for triage and KPIs.
Use archives for deep hunting and forensic context, since archives contain all decoded events regardless of alerting.