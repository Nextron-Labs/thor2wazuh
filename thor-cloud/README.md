# THOR Cloud → Wazuh

This integration brings the findings of [THOR Cloud](https://www.nextron-systems.com/thor-cloud/) scans into
Wazuh 4.14. A collector on one Linux host polls the THOR Cloud API for finished scans, normalizes every THOR
event and writes it to a local spool file. The Wazuh agent of that host sends the events to the Wazuh manager,
where a decoder and rules turn them into alerts. The integration installs nothing on the scanned endpoints.

![THOR Cloud to Wazuh architecture](docs/architecture.svg)

## Requirements

| Item | Requirement |
|---|---|
| Wazuh | 4.14 manager, indexer and dashboard. On the manager, `log_alert_level` stays at 3 or lower (the default): rules 115004, 115005, 115010 and 115012 have level 3 |
| THOR Cloud | Scans that write THOR JSON log format v2, with logs that are not encrypted; an API key |
| Collector host | A Linux VM (1 vCPU, 2 GB RAM) with `/usr/bin/python3` 3.9 or later and systemd 250 or later (check with `systemctl --version`; 247 to 249: see step 6). Not a domain controller, a jump host or a Wazuh server |
| Network | From the collector host: HTTPS (443) to THOR Cloud, directly or through an `http://` proxy; TCP 1514 and 1515 to the Wazuh manager |
| Disk | Below `/var/lib/thor-cloud`: about 2.1 KB per THOR event for 8 days of spool files (100,000 events a day: about 1.7 GB), plus up to 256 MiB for one download |

One collector serves one THOR Cloud tenant, and the rules accept one collector per Wazuh deployment.

To create the API key, open the THOR Cloud dashboard, go to **General Settings** → **API Key** and click
**Generate**. Copy the key at once: it cannot be copied later. Also note the **API Endpoint URL** (default:
`https://thor-cloud.nextron-services.com/api`).

Run the commands from the root of this repository, copied to the host named in each step.

## Deployment

### Step 1. Wazuh manager: decoder and rules

On the Wazuh manager (in a cluster, on the master node: it synchronizes rules and decoders to the workers),
copy the decoder and the rules:

```bash
sudo cp thor-cloud/wazuh/decoders/thor_cloud_decoders.xml /var/ossec/etc/decoders/
sudo cp thor-cloud/wazuh/rules/thor_cloud_rules.xml /var/ossec/etc/rules/
```

The rules accept THOR Cloud events only from the agent named `thor-cloud-relay` (step 3). If the collector
host's agent has another name, put it into the rules (in this command, write a dot as `\\.`):

```bash
sudo sed -i 's/thor-cloud-relay/<agent name>/g' /var/ossec/etc/rules/thor_cloud_rules.xml
```

Set owner and permissions, then test the configuration; the manager restarts only when the test passes:

```bash
sudo chown wazuh:wazuh /var/ossec/etc/decoders/thor_cloud_decoders.xml /var/ossec/etc/rules/thor_cloud_rules.xml
sudo chmod 660 /var/ossec/etc/decoders/thor_cloud_decoders.xml /var/ossec/etc/rules/thor_cloud_rules.xml
sudo /var/ossec/bin/wazuh-analysisd -t && sudo systemctl restart wazuh-manager
```

Check the decoder and the rules with a test event (with another agent name, use it in `-l` as well):

```bash
echo 'Jan  1 00:00:00 thor-cloud thor-cloud: {"integration":"thor-cloud","thor":{"level":"Alert","module":"Filescan","hostname":"test-host","message":"logtest check"}}' \
  | sudo /var/ossec/bin/wazuh-logtest -l '(thor-cloud-relay) any->/var/lib/thor-cloud/spool/thor-cloud-00000000.log'
```

Expected: decoder `thor-cloud`, rule `115001`, level `12`.

### Step 2. Wazuh indexer: index template

The template gives the THOR date, number and IP fields their types. It only adds mappings below `data.thor`
and `data.thor_cloud`; the Wazuh template is not changed. It applies only to the daily indices created after
it, and today's index already exists (the manager restart of step 1 wrote an alert): run the first
collection (step 8) on the next UTC day. Steps 3 to 7 can be done today.

On the Wazuh manager, read the indexer address and the CA file from Filebeat, then install the template
(`curl` asks for the password of the indexer user):

```bash
sudo grep -E -A1 'hosts|certificate_authorities' /etc/filebeat/filebeat.yml
sudo curl --cacert <CA file> -u admin -X PUT "https://<indexer address>:9200/_template/wazuh-thor-cloud" \
  -H 'Content-Type: application/json' -d @thor-cloud/wazuh/indexer/wazuh-thor-cloud-template.json
```

Expected: `{"acknowledged":true}`.

### Step 3. Collector host: Wazuh agent

Install the Wazuh agent 4.14 on the collector host with the agent name `thor-cloud-relay`, as the Wazuh
documentation describes (see References). The agent must not be newer than the manager: Wazuh guarantees
compatibility only when the manager version is the same or later. On Debian or Ubuntu with the Wazuh
repository configured (the last command holds the package against accidental upgrades, as Wazuh recommends):

```bash
sudo WAZUH_MANAGER="<manager address>" WAZUH_AGENT_NAME="thor-cloud-relay" apt-get install wazuh-agent
sudo systemctl daemon-reload
sudo systemctl enable --now wazuh-agent
echo "wazuh-agent hold" | sudo dpkg --set-selections
```

### Step 4. Install the collector

On the collector host:

```bash
sudo thor-cloud/deploy/install.sh
```

The installer creates the user `thor-cloud`, installs the collector in `/usr/local/libexec/thor-cloud`, writes
`/etc/thor-cloud/collector.ini`, prepares `/var/lib/thor-cloud` and installs the systemd units. It does not
enable the timer, and it can be run again (it keeps the configuration).

### Step 5. Configure the Wazuh agent

On the collector host, append the spool files and the reader settings to the agent configuration:

```bash
sudo tee -a /var/ossec/etc/ossec.conf < thor-cloud/deploy/agent/ossec.conf.snippet > /dev/null
sudo tee -a /var/ossec/etc/local_internal_options.conf < thor-cloud/deploy/agent/local_internal_options.snippet > /dev/null
```

The internal options also turn off remote configuration (`agent.remote_conf=0`): this agent does not apply the
shared configuration (`agent.conf`) of its groups.

In `/var/ossec/etc/ossec.conf` (`sudoedit /var/ossec/etc/ossec.conf`), set these two existing blocks:

```xml
<client_buffer>
  <disabled>no</disabled>
  <queue_size>50000</queue_size>
  <events_per_second>500</events_per_second>
</client_buffer>

<active-response>
  <disabled>yes</disabled>
  <!-- keep the other lines of this block -->
</active-response>
```

The larger buffer absorbs the backlog after a manager outage; active response stays off because this host only
forwards events. Keep `agent.state_interval` at its default of 5 seconds: a collection run starts only while
the agent is connected, its state file is less than 60 seconds old and at most 5,000 events wait in its
buffer.

Restart the agent and check it:

```bash
sudo systemctl restart wazuh-agent
sudo grep 'thor-cloud-' /var/ossec/logs/ossec.log
sudo grep '^status' /var/ossec/var/run/wazuh-agentd.state
```

Expected: the log names the files `/var/lib/thor-cloud/spool/thor-cloud-<date>.log`, and the state is
`status='connected'` (if it still shows `pending`, wait a few seconds and run the last command again).

### Step 6. Store the THOR Cloud API key

On the collector host, store the key as a systemd credential, never in the configuration file. With systemd
250 or later (encrypted at rest, bound to the TPM2 when the host has one):

```bash
sudo install -d -m 0700 /etc/credstore.encrypted
sudo systemd-ask-password -n "THOR Cloud API key:" \
  | sudo systemd-creds encrypt --name=thor_cloud_api_key - /etc/credstore.encrypted/thor-cloud-api-key
```

With systemd 247 to 249 (no encrypted credentials), use a root-only file:

```bash
sudo install -m 0400 -o root -g root /dev/null /etc/thor-cloud/api_key
sudo systemd-ask-password -n "THOR Cloud API key:" | sudo tee /etc/thor-cloud/api_key > /dev/null
sudo systemctl edit thor-cloud-collector.service
```

In the editor, add these two lines and save:

```ini
[Service]
LoadCredential=thor_cloud_api_key:/etc/thor-cloud/api_key
```

### Step 7. Configure the collector

On the collector host, edit `/etc/thor-cloud/collector.ini` (`sudoedit /etc/thor-cloud/collector.ini`):

```ini
[thor_cloud]
url = https://thor-cloud.nextron-services.com/api
; only with an HTTP proxy, http:// only (user and password are optional; percent-encode special
; characters, @ as %40):
; proxy = http://user:password@proxy.example.local:3128
; only with a TLS-inspecting proxy: its CA bundle, which replaces the system CA store:
; ca_file = /etc/thor-cloud/proxy-ca.pem
```

`url` is the API Endpoint URL of your THOR Cloud tenant; the installed file has the default, so change it only
if yours differs. Through a proxy, the connection to THOR Cloud stays encrypted end to end; only the proxy's
own user and password reach the proxy unencrypted.

Check the configuration, the key and the access to THOR Cloud at least 5 minutes after step 4: the collector
uses a new spool file only when it is 5 minutes old. If step 4 was three or more UTC days ago, first run
`sudo /usr/local/libexec/thor-cloud/spool-helper` and wait 5 minutes (step 4 created the spool files of its own
UTC day and the next two days only). Then run:

```bash
sudo systemd-run --pipe --wait --quiet -p User=thor-cloud \
  -p LoadCredentialEncrypted=thor_cloud_api_key:/etc/credstore.encrypted/thor-cloud-api-key \
  /usr/local/libexec/thor-cloud/thor-cloud-collector check
```

With systemd 247 to 249, use `-p LoadCredential=thor_cloud_api_key:/etc/thor-cloud/api_key` instead.
Expected: the output ends with `"api": "ok", "scans_visible": <number>`.

### Step 8. First collection

Run this step on a later UTC day than step 2. On the Wazuh manager, with the CA file and the indexer address
of step 2, check that today's alert index has the field types of step 2:

```bash
sudo curl --cacert <CA file> -u admin \
  "https://<indexer address>:9200/wazuh-alerts-4.x-$(date -u +%Y.%m.%d)/_mapping/field/data.thor_cloud.collector.counts.emitted"
```

Go on when the answer contains `"type":"long"` or `index_not_found_exception`. If it shows `"mappings":{}` or
another type, today's index is older than the template: wait until after 00:00 UTC and check again.

On the collector host, choose how far back the first collection goes (`24h`, `7d` or `@<epoch seconds>`) and
run it once. If step 4 was three or more UTC days ago, first run
`sudo /usr/local/libexec/thor-cloud/spool-helper` and wait 5 minutes:

```bash
sudo -u thor-cloud /usr/local/libexec/thor-cloud/thor-cloud-collector init --since 24h
sudo systemctl start thor-cloud-collector.service
sudo journalctl -u thor-cloud-collector.service -n 30 --no-pager
```

Expected: `run finished: status=ok`. A run ends after at most 20 minutes; a larger backlog continues in the
next runs.

### Step 9. Timer and monitors

On the collector host, enable the timer (a new run starts one minute after the previous one ended):

```bash
sudo systemctl enable --now thor-cloud-collector.timer
```

On the Wazuh manager, with the CA file and the indexer address of step 2, install the two alerting monitors:

```bash
sudo curl --cacert <CA file> -u admin -X POST "https://<indexer address>:9200/_plugins/_alerting/monitors" \
  -H 'Content-Type: application/json' -d @thor-cloud/deploy/monitoring/heartbeat-monitor.json
sudo curl --cacert <CA file> -u admin -X POST "https://<indexer address>:9200/_plugins/_alerting/monitors" \
  -H 'Content-Type: application/json' -d @thor-cloud/deploy/monitoring/completeness-monitor.json
```

| Monitor | Alerts when |
|---|---|
| THOR Cloud collector heartbeat missing | the collector wrote no heartbeat for 30 minutes (host down, timer stopped, agent disconnected) |
| THOR Cloud scan completeness | a scan has fewer THOR alerts in the index than its scan summary says, or no summary 26 hours after its last event |

Both monitors appear in the dashboard's Alerting plugin; add a notification action to each.

## Check the result

In the Wazuh dashboard, search `wazuh-alerts-*`:

| Query | Expected |
|---|---|
| `rule.id:115010` | one alert per collector run |
| `rule.id:115012` | one alert per ingested scan |
| `rule.groups:thor_alert` | the THOR Alerts of the ingested scans |
| `rule.id:(115007 or 115011 or 115013 or 115016 or 115090)` | nothing |
| `rule.id:115014` | only expected skips, such as encrypted scans (`data.thor_cloud.collector.reason:encrypted`) |

About an hour after the first run, the monitor "THOR Cloud scan completeness" shows no alert.

## Next

* Operation, troubleshooting, upgrade and uninstall: [docs/operations.md](docs/operations.md)
* How it works and why: [docs/design.md](docs/design.md)
* Tests and lab: [dev/README.md](dev/README.md)

## References

Wazuh documentation:

* Agent: [installation on Linux](https://documentation.wazuh.com/current/installation-guide/wazuh-agent/wazuh-agent-package-linux.html), [components compatibility](https://documentation.wazuh.com/current/upgrade-guide/index.html), [deployment variables](https://documentation.wazuh.com/current/user-manual/agent/agent-enrollment/deployment-variables/deployment-variables-linux.html), [`client_buffer`](https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/client-buffer.html), [`localfile`](https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/localfile.html), [internal options](https://documentation.wazuh.com/current/user-manual/reference/internal-options.html), [`wazuh-agentd.state`](https://documentation.wazuh.com/current/user-manual/reference/statistics-files/wazuh-agentd-state.html)
* Manager: [custom rules](https://documentation.wazuh.com/current/user-manual/ruleset/rules/custom.html), [custom decoders](https://documentation.wazuh.com/current/user-manual/ruleset/decoders/custom.html), [`wazuh-logtest`](https://documentation.wazuh.com/current/user-manual/reference/tools/wazuh-logtest.html), [`alerts` (`log_alert_level`)](https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/alerts.html), [server cluster](https://documentation.wazuh.com/current/user-manual/wazuh-server-cluster/how-server-cluster-works.html)
