# THOR Cloud → Wazuh: operations

Daily operation, troubleshooting, upgrade and reference, after the deployment in the [README](../README.md).
Commands run on the collector host unless the text names the Wazuh manager. Collector commands run as the user
`thor-cloud` (the collector refuses to run as root); only the helpers `drain` and `spool-helper` run as root.

## Daily use

```bash
sudo -u thor-cloud /usr/local/libexec/thor-cloud/thor-cloud-collector status   # ledger: open and skipped scans
sudo journalctl -u thor-cloud-collector.service --since today                     # run logs (the key is never logged)
```

| Task | Command | Note |
|---|---|---|
| Stop a running collection | `sudo systemctl stop thor-cloud-collector.service` | The run commits and writes its heartbeat; the next run continues without duplicates |
| Start a run now | `sudo systemctl start thor-cloud-collector.service` | Skipped while the agent is not connected, more than 5,000 events wait in its buffer, or its state file shows no buffer number or is older than 60 seconds |
| Pause and resume | `sudo systemctl stop thor-cloud-collector.timer`, later `sudo systemctl start thor-cloud-collector.timer` | Nothing expires while paused |
| Ingest a scan again | `sudo -u thor-cloud /usr/local/libexec/thor-cloud/thor-cloud-collector reingest-scan <scan UUID>` | The next run ingests it from line 1, so its events exist twice (with the same `data.thor_cloud.event.id`); no help for a scan skipped as `too_large` |
| Rotate the API key | Repeat the key commands of README step 6 (systemd 247 to 249: the first two only; the drop-in stays) | The next run uses the new key |

## Planned restart of the Wazuh manager or of the collector host's agent

For an upgrade or new rules, drain first, then restart, then start the timer again:

```bash
sudo /usr/local/libexec/thor-cloud/drain       # prints "drained: ..." (exit code 0)
# restart the manager or the agent here
sudo systemctl start thor-cloud-collector.timer
```

`drain` stops the timer and a running collection (the run commits and writes its heartbeat), then waits up to
10 minutes until the agent is connected and has sent everything. Exit code 1 means not drained: the agent is
not connected or still has events to send, and the timer stays stopped. Check the agent, without restarting it
while it is disconnected (next section), and run `drain` again. If the timer is not started again, the
heartbeat monitor reports it after about 30 minutes.

## Manager or agent outage

Nothing to do: runs are skipped while the agent is disconnected, and the agent sends the rest when it is back.

Do not restart the collector host's agent, or reboot the collector host, while its agent is disconnected: the
lines it queued meanwhile would be lost (up to one run of 10,000 lines). The few events in flight when the
manager or the agent stops are lost too. The completeness monitor names the scans that lost events
("Incomplete scan"); Limitations lists what it cannot see.

## Incomplete scan

An alert of the monitor "THOR Cloud scan completeness" names one scan: the alert's bucket key is the scan
UUID. On the Wazuh manager, count the scan's events (CA file and indexer address as in README step 2):

```bash
sudo curl --cacert <CA file> -u admin -X GET \
  "https://<indexer address>:9200/wazuh-alerts-4.x-*/_search?size=0&filter_path=_shards.failed,aggregations" \
  -H 'Content-Type: application/json' -d '{"query": {"term": {"data.thor_cloud.scan.id": "<scan UUID>"}},
  "aggs": {"thor_events": {"filter": {"terms": {"rule.id": ["115001","115002","115003","115004","115005","115006","115007"]}}},
           "summary_emitted": {"max": {"field": "data.thor_cloud.collector.counts.emitted"}},
           "other_level": {"max": {"field": "data.thor_cloud.collector.counts.other_level"}},
           "unexpected_level": {"filter": {"terms": {"rule.id": ["115006","115007"]}}}}}'
```

| Value | Meaning |
|---|---|
| `thor_events.doc_count` | the scan's THOR events in the index |
| `summary_emitted.value` | the events the collector wrote (`null`: no scan summary) |
| `other_level.value` | the scan's events without a usable THOR level (`null`: none) |
| `unexpected_level.doc_count` | those of them that raised an alert (rules 115006 and 115007) |
| `_shards.failed` | above 0: the numbers are incomplete (see Troubleshooting) |

Alert "fewer events in the index than its scan summary":

* `thor_events.doc_count` is not smaller than `summary_emitted.value`: nothing was lost. The scan's ingestion
  was interrupted for more than a day (a pause, an outage, `drain` without starting the timer again), so its
  first events are older than the 72 hours the monitor counts. Do not reingest; the alert ends when the summary
  is 48 hours old.
* The difference is not larger than `other_level.value` minus `unexpected_level.doc_count`: the missing events
  have no THOR level, or another level and no module, and raise no THOR alert. Do not reingest; the alert ends
  after about two days.
* Otherwise events were lost after the collector (an agent restart, a manager stop): ingest the scan again
  (Daily use). The alert ends at the monitor's next run after the events are indexed.

Alert "without scan summary 26 hours after its last event": on the collector host, run `status` (Daily use).
If the scan is listed under `attention` as `pending` or `partial`, the collector has not finished it: see
rules 115011 and 115016 and the journal. Otherwise its summary was lost after the collector, usually with its
last events: ingest the scan again.

An alert that nobody handles ends after about two days; the alert history keeps it.

## Lost or broken state

When `/var/lib/thor-cloud/state/state.json` is lost or broken, runs stop with `not_initialized` or
`state_error` (rule 115016). Move the file away and initialize again from the watermark of the last good
heartbeat (`data.thor_cloud.collector.run.watermark`, in epoch seconds: take it from the alert's JSON, because
the dashboard shows this field as a date):

```bash
sudo mv /var/lib/thor-cloud/state/state.json /var/lib/thor-cloud/state/state.json.broken
sudo -u thor-cloud /usr/local/libexec/thor-cloud/thor-cloud-collector init --since @<watermark>
```

The scans updated at or after the watermark are ingested again (duplicates with the same event ids).

## Correlate with other Wazuh events

* **Host:** `data.thor.hostname` ↔ `agent.name`. THOR's spelling is kept; use a wildcard search when one side
  has a fully qualified name and the other a short name.
* **File:** `data.thor.file.sha256` (also `data.thor.image.sha256`, `data.thor.app.sha256`,
  `data.thor.files.sha256`) ↔ `syscheck.sha256_after`.
* **IP:** `data.thor.ip`, `data.thor.remote_ip` ↔ `data.srcip`, `data.dstip` (Suricata: `data.src_ip`,
  `data.dest_ip`).
* **Time:** `data.thor.time` is the time of the finding; `timestamp` is the time of ingestion.
* THOR Cloud alerts belong to the agent `thor-cloud-relay`, so they do not appear in an endpoint's agent view;
  search by host name.
* There are no XML correlation rules: across agents and with the polling delay they would not be reliable.

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| No rule 115010 for more than 10 minutes | The timer is not enabled (or was stopped by `drain`); the runs are skipped because the Wazuh agent is not connected, more than 5,000 events wait in its buffer, or its state file shows no buffer number (`client_buffer` disabled) or was not updated in the last 60 seconds; or `log_alert_level` on the manager is above 3 | `systemctl status thor-cloud-collector.timer thor-cloud-collector.service`; `sudo grep -e '^status=' -e '^msg_buffer=' /var/ossec/var/run/wazuh-agentd.state`; `sudo stat -c %y /var/ossec/var/run/wazuh-agentd.state; date`; check the agent's configuration (README step 5) and the README requirements. While the agent is disconnected, do not restart it or reboot the collector host |
| Journal: `spool not ready` | Today's spool file is younger than 5 minutes or missing | Wait 5 minutes; the spool helper creates the files before every run |
| Rule 115016 `auth_failed` | API key wrong or revoked, or the proxy refused its credentials (`407`) | Repeat README step 6, or fix `proxy` in `collector.ini` |
| Rule 115016 `not_initialized` | `init` was not run, or the state was lost | README step 8, or "Lost or broken state" |
| Rule 115016 `config_error` | `collector.ini` has an error (the message names the setting or the line, never its content), or the API key credential is missing or empty | Fix `collector.ini` (README step 7), or repeat README step 6 |
| Rule 115011 `listing_incomplete` | THOR Cloud API errors, more than 200 result pages, listed scans whose id is not a UUID, or a result page not sorted by last update (the message says which) | Read the journal; the next run continues. An unsorted page stops all ingestion until the API sorts again: report it |
| Rule 115011 `no_progress` | A scan's `thor.json` is not available or cannot be downloaded | `status` shows the scan; after 24 hours it is skipped (rule 115014) |
| Journal: `TLS certificate verification failed` | A TLS-inspecting proxy | Set `ca_file` (README step 7) |
| Rule 115014 `encrypted` | The scan logs are encrypted | Expected: encrypted logs cannot be read |
| Rule 115014 `too_large` | `thor.json` is larger than 256 MiB | Not ingested; `reingest-scan` does not help |
| Rule 115014 `changed_after_ingestion` | THOR Cloud changed a log after it was ingested, or changed the lines already ingested of a scan that was being ingested (the message says which lines) | Ingest the scan again with `reingest-scan` (duplicates) |
| Rule 115013 | Counts differ from THOR Cloud's, or lines could not be ingested (the message says which) | See `data.thor_cloud.collector.counts` |
| Rule 115090 | A THOR Cloud event from another agent or file: a forged event, or the collector agent has another name | README step 1 (agent name) |
| A manual command exits with code 4 | A run of the timer holds the lock | Wait until the run has ended |
| `drain` ends with exit code 1 | Within 10 minutes the agent was not connected, did not send everything, or its state file was not updated | Check the agent's configuration (README step 5) and the manager, without restarting the agent or rebooting the collector host while the agent is disconnected, then run `drain` again; the timer stays stopped until you start it |
| An alert of the monitor "THOR Cloud scan completeness" | Events or the summary of that scan were lost after the collector, or its ingestion was interrupted for more than a day | "Incomplete scan" |
| Completeness alerts "without scan summary" for nearly every scan | `log_alert_level` on the manager is above 3, so the scan summaries (rule 115012) and THOR Error and Info events raise no alert | README requirements |
| Completeness alerts, and the check of "Incomplete scan" shows `_shards.failed` above 0 | Shards of the alert indices did not answer: a primary shard is unassigned (indexer red), a circuit breaker tripped, or a daily index was created before README step 2 (its THOR Cloud fields are typed `keyword`). Their scans are counted partly or not at all, which can raise alerts and also hide them. A yellow indexer on one node (replicas unassigned, normal once the monitors exist) answers completely | Repair the indexer; the alerts end at the next complete monitor run. An index created before README step 2 cannot be repaired: it is why step 8 waits for the next day |

## Upgrade

1. Copy the new release to the Wazuh manager and to the collector host, next to the previous one, and run the
   commands below from the root of the new release. `diff -rq <previous>/thor-cloud/deploy thor-cloud/deploy`
   lists the files that the release changes (items 3 and 6).
2. On the collector host, run `sudo /usr/local/libexec/thor-cloud/drain`; it must print `drained: ...` (exit
   code 0).
3. On the collector host, run `sudo thor-cloud/deploy/install.sh` (it keeps `collector.ini`, the state and the
   key). Do not repeat README step 5: if the release changes a file in `deploy/agent`, edit the lines that step
   5 added to match it, and restart the agent now, while the collector is drained.
4. On the Wazuh manager, repeat README steps 1 and 2 (with the `sed` command for another agent name).
5. On the collector host, start the timer again: `sudo systemctl start thor-cloud-collector.timer`.
6. If the release changes a file in `deploy/monitoring`, delete that monitor in the dashboard's Alerting plugin
   and install it again (README step 9).

## Uninstall

```bash
# collector host
sudo systemctl disable --now thor-cloud-collector.timer
sudo systemctl stop thor-cloud-collector.service     # a running collection commits and ends
sudo rm /etc/systemd/system/thor-cloud-collector.service /etc/systemd/system/thor-cloud-collector.timer
sudo rm -r /etc/systemd/system/thor-cloud-collector.service.d    # only after README step 6 for systemd 247-249
sudo systemctl daemon-reload
sudo rm -r /usr/local/libexec/thor-cloud /etc/thor-cloud /var/lib/thor-cloud
sudo rm /etc/credstore.encrypted/thor-cloud-api-key           # only with systemd 250 or later
sudo userdel thor-cloud
# then remove the THOR Cloud <localfile> block and the THOR Cloud lines added in README step 5,
# and restart the agent

# Wazuh manager
sudo rm /var/ossec/etc/decoders/thor_cloud_decoders.xml /var/ossec/etc/rules/thor_cloud_rules.xml
sudo systemctl restart wazuh-manager
sudo curl --cacert <CA file> -u admin -X DELETE "https://<indexer address>:9200/_template/wazuh-thor-cloud"
# and delete the monitors "THOR Cloud collector heartbeat missing" and "THOR Cloud scan completeness"
# in the dashboard's Alerting plugin
```

## Reference

### Alerts

| Rule | Level | Groups | Meaning |
|---|---|---|---|
| 115001 | 12 | `thor_cloud`, `thor_alert` | THOR event of level Alert |
| 115002 | 8 | `thor_cloud`, `thor_warning` | THOR event of level Warning |
| 115003 | 4 | `thor_cloud`, `thor_notice` | THOR event of level Notice |
| 115004 | 3 | `thor_cloud`, `thor_error` | THOR event of level Error |
| 115005 | 3 | `thor_cloud`, `thor_info` | THOR event of level Info |
| 115006 | 5 | `thor_cloud`, `thor_unexpected_level` | THOR event with another level |
| 115007 | 5 | `thor_cloud`, `thor_unexpected_level` | THOR event whose level is not text |
| 115010 | 3 | `thor_cloud`, `thor_cloud_collector` | Collector run finished (heartbeat `ok`) |
| 115011 | 5 | `thor_cloud`, `thor_cloud_collector` | Collector run degraded (heartbeat `degraded`, see `reason`) |
| 115012 | 3 | `thor_cloud`, `thor_cloud_collector` | Scan ingested (`scan_summary`) |
| 115013 | 7 | `thor_cloud`, `thor_cloud_collector` | Scan ingested incompletely (`scan_summary` degraded) |
| 115014 | 7 | `thor_cloud`, `thor_cloud_collector` | Scan not ingested (`scan_skipped`, see `reason`) |
| 115016 | 10 | `thor_cloud`, `thor_cloud_collector` | Collector run failed (heartbeat `error`, see `reason`) |
| 115090 | 10 | `thor_cloud`, `thor_cloud_forged` | THOR Cloud event from another agent or file |

THOR alert descriptions read `THOR Cloud <level> on <hostname>: [<module>] <message>`. Debug events are never
ingested. Rule 115000 (level 0) is the base rule. Level-based active responses can be limited with
`rules_group` or `rules_id`.

### Fields

Everything is below `data.` in the alert.

| Field | Content |
|---|---|
| `integration` | `thor-cloud` |
| `thor.*` | the THOR event, normalized: THOR's field names, one name, shape and type per field ([design.md](design.md)) |
| `thor_cloud.scan.*` | the THOR Cloud scan: `id`, `hostname`, `campaign_id`, `last_launcher_update`, `thor_version`, `signature_version` |
| `thor_cloud.event.id`, `thor_cloud.event.line` | a deterministic event id (the same line of the same scan always has the same id) and the line in `thor.json` |
| `thor_cloud.original` | the raw THOR line (stored, not searchable); `original_sha256` and `original_bytes` are always present |
| `thor_cloud.truncated.*` | only for an event that had to be shortened: what was shortened |
| `thor_cloud.collector.*` | collector events: `event` (`heartbeat`, `scan_summary`, `scan_skipped`), `status`, `reason`, `message`, `stopped`, `counts.*`, `api_counts.*`, `counts_match`, `run.*` |

### Files and paths

| Path | Content |
|---|---|
| `/usr/local/libexec/thor-cloud/` | the collector and the root helpers `spool-helper`, `agent-connected` and `drain` (root-owned) |
| `/etc/thor-cloud/collector.ini` | the configuration (root:thor-cloud, 0640) |
| `/etc/credstore.encrypted/thor-cloud-api-key` | the encrypted API key |
| `/var/lib/thor-cloud/state/` | `state.json` (floor, watermark, scan ledger) and the run lock |
| `/var/lib/thor-cloud/spool/thor-cloud-YYYYMMDD.log` | the daily spool files (UTC): today and the 7 days before are kept, the next 2 days are pre-created |
| `/etc/systemd/system/thor-cloud-collector.{service,timer}` | the systemd units |

### Commands and exit codes

```
thor-cloud-collector init --since 24h|7d|@EPOCH   create the state once (how far back the first run goes)
thor-cloud-collector run                          one collection run (started by the timer)
thor-cloud-collector check                        check configuration, API key, state, spool and API access
thor-cloud-collector status                       summary of the scan ledger
thor-cloud-collector reingest-scan UUID           ingest a scan again from line 1 in the next run
```

Exit codes: 0 ok, 1 degraded, failed or spool not ready, 2 configuration or state error, 3 authentication
failed, 4 another run is active.

`sudo /usr/local/libexec/thor-cloud/drain` (planned restarts) stops the timer and a running collection and
waits until the agent is connected and has sent everything. Exit codes: 0 drained, 1 not drained within 10
minutes (the timer stays stopped), 2 not run as root, an argument given, or `systemctl` failed.

### Limitations

* THOR JSON log format v2 only. A scan without v2 events is reported as skipped (`unsupported_log_version`).
* Encrypted scan logs cannot be read; they are reported as skipped.
* Wazuh 4.14.x only, tested with Wazuh 4.14.11 (manager, indexer, dashboard and agent).
* The Wazuh agent has no per-event acknowledgment: the events in flight to the manager when the manager stops,
  and the few events in the agent's memory when the agent restarts, are lost, and Wazuh raises no alert for
  them. An agent that restarts while the manager is unreachable also loses what it queued since the outage
  began: up to one collector run of 10,000 lines. The collector keeps these numbers small (at most 400 lines
  per second and 10,000 lines per run), `drain` avoids them for planned restarts, and the completeness monitor
  reports the scans that kept their summary or some of their events. A scan that lost all its events and its
  summary leaves no trace in the index.
* The completeness monitor counts documents: duplicates of a scan (after `reingest-scan`, a new `init`, a hard
  crash, or a restart of Filebeat on the Wazuh manager, which can index its last alerts again) can hide an
  equal loss in that scan. It does not check THOR Cloud alerts in an index created before README step 2.
* Only `http://` proxies are supported; HTTPS to THOR Cloud runs inside the proxy's `CONNECT` tunnel.
* Tested against a mock of the THOR Cloud API that serves real THOR reports. Some API behaviour is still to be
  confirmed with a real key ([design.md](design.md), "Open API points").
