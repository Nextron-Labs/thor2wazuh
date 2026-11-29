# THOR Cloud → Wazuh: design notes

How the integration works and why, its limits, and the Wazuh behaviour it relies on (verified in the lab).
The deployment guide is [../README.md](../README.md), operation and troubleshooting are in
[operations.md](operations.md), and the lab guide is [../dev/README.md](../dev/README.md).

Scope: Wazuh 4.14.x (XML decoders and rules), THOR JSON log format v2, THOR Cloud API as used by the Elastic
THOR Cloud integration.

## How it works

```
THOR Cloud API ──HTTPS 443 (pull)──▶ COLLECTOR HOST (Linux VM + Wazuh agent 4.14, agent name thor-cloud-relay)
   thor-cloud-collector.timer (1 min after each run) → .service (oneshot, user thor-cloud, sandboxed)
   → /var/lib/thor-cloud/spool/thor-cloud-YYYYMMDD.log   (pre-created by root, append-only)
   → Wazuh agent (logcollector) ──AES, TCP 1514──▶ Wazuh manager
   → decoder thor-cloud → rules 115000–115099 → alerts → Filebeat → wazuh-alerts-4.x-*
                                                        (typed by the template overlay wazuh-thor-cloud)
```

1. The unit starts a run only while the local Wazuh agent is connected and its state file shows a nearly
   empty event buffer; a state file without that number skips the run.
2. The collector lists the finished scans (`successful` or `failed`) whose `last_launcher_update` (llu) is
   at or after the watermark minus 6 hours, sorted by llu, with the request of the Elastic integration's CEL
   program.
3. It downloads each new scan's `thor.json` to one staging file (`download.tmp`, size-limited, SHA-256
   hashed). Encrypted scans and scans without `thor.json` are reported, never skipped silently.
4. Every line is parsed. Debug events are dropped. THOR JSON v2 events are normalized, checked against
   the field catalog, wrapped in an envelope, framed with a fixed syslog header and appended to today's
   spool file, at most 400 lines per second:
   `<Mmm dd hh:mm:ss> thor-cloud thor-cloud: {"integration":"thor-cloud","thor":{…},"thor_cloud":{…}}`
5. The Wazuh agent reads the spool file and forwards the lines. On the manager, the decoder matches the
   program name `thor-cloud` (never THOR content) and the rules alert by THOR level.
6. Every ingested scan ends with a `scan_summary`, every scan that is not ingested gives one
   `scan_skipped`, and every run ends with one `heartbeat`. Two indexer monitors check the result: one
   reports missing heartbeats, the other reports scans with fewer THOR alerts in the index than their
   summary says, or without a summary 26 hours after their last event.

### Why this design

* The Wazuh 4.14 server has no generic API poller, and its decoders cannot transform data, so a
  collector is needed. Everything after the collector is native Wazuh.
* The collector hands its events to a standard Wazuh agent through a local file. The agent keeps its reading
  position, buffers and encrypts the channel to the manager: lines it has not read yet survive an agent
  restart (lab finding #12), and lines written while the manager is unreachable wait in logcollector's queue
  until it is back (#13b), unless the agent restarts meanwhile (#30). The agent has no per-event
  acknowledgment: the events in its memory when it restarts (#26) and those in flight when the manager stops
  (#27) are lost; "Transport" says how the integration keeps them few and makes them visible.
* The THOR Cloud API key and the internet-facing parser never sit on a Wazuh server.
* One collector host serves all endpoints: nothing new is installed on the scanned endpoints.

## Delivery

| Mechanism | Prevents |
|---|---|
| Ledger keyed by scan UUID, plus the SHA-256 of each ingested log and, for a partly ingested scan, of the lines already ingested | Duplicates (Wazuh has no Elastic-style `_id` deduplication); a partly ingested scan given up because its log grew |
| Watermark held below open scans, 6 h overlap, `>=` search condition | Missed scans after outages, a late final status, timestamp ties |
| Keyset paging: each page starts at the llu of the previous page's last scan and reads that group again; every page is checked for ascending llu | A scan shifted out of the list while it is paged: equal llu values returned in another order, a scan updated or removed between two requests; scans skipped for good when the API does not sort |
| Pruning raises the floor | A forgotten scan listed again and taken for a new one |
| 5-minute settle | Reading a log that is still being written (API behaviour not verified) |
| 24 h window for open scans (one rule, below) | Silent drops; a watermark stuck forever |
| Spool fsync before the state save; commit every 500 lines; a failed fsync blocks every later save | A ledger that claims lines a power loss or a disk error erased |
| State saved before the first line of a run | The same events repeated by every run when the state cannot be saved |
| Repair of a half-written last line on open | A fragment glued to the next event |
| Daily spool files pre-created by root; no writes to an empty file younger than 5 minutes | All lines lost when written before the agent registers the file (#10, #11) |
| `only-future-events=no`, `max-size=1GB` | Backlog lost after an agent restart (#12) |
| Writes paced at 400 lines per second (the agent sends 500) | A run's lines waiting in the agent's in-memory buffer, lost by an agent restart (#26); an agent buffer overflow when runs follow each other (#25) |
| Agent check before every run: connected, at most 5,000 events in the agent buffer; a state file without that number skips the run | Drops during a manager outage (#13b); a run on top of a buffer filled by other agent modules; a run while the buffer state is unknown |
| `logcollector.queue_size=65536`; at most 10,000 lines per run and a 1-minute pause between runs | Drops during a manager outage (#13b); more than about one run's lines lost when the agent restarts during a manager outage (#30) |
| `drain` before planned restarts: timer and running collection stopped, then the agent connected with an empty buffer in two readings 6 s apart | Events in the agent's memory lost by a planned agent restart (#26), or in flight at a planned manager stop (#27); a reading from a state file that lags (#25) |
| `client_buffer` 50,000 events at 500 EPS, `logcollector.max_lines=1000` | Loss when a full run arrives at once (#13) |
| Line ≤ 60,000 B, ≤ 200 fields, strings ≤ 8,000 B, NUL and broken characters cleaned, every scalar a string | Agent drop at ≥ 65,500 B (#14); decoder field limit (#8); keyword limits; `N.000000` numbers (#4) |
| Arrays of objects turned into one array per field | Opaque values that Wazuh rules cannot use (#5) |
| Normalization, shape guard, template overlay | `mapper_parsing_exception`, which loses the whole document (#18) |
| Decoder keyed on the program name; base rule bound to the agent name and spool path; forgery rule 115090 | Interference with other sources; forged events (#2, #15, #16) |
| Run lock; run deadline (20 min) below the systemd start timeout (25 min) | Two writers; a run killed without a heartbeat |
| Heartbeat, scan summary, scan skipped, heartbeat-absence monitor | Silent failures; a dead collector |
| Completeness monitor: per scan, the THOR alerts in the index against the scan summary | Losses after the spool that the scan summary cannot show: an agent restart (#26) and a manager stop (#27), which no counter and no rule report; a buffer overflow (#25), which rules 202–204 report without the scans it hit; and the summaries lost with them (#28) |

**Ledger and watermark.** `state.json` holds the floor, the watermark and one entry per scan: llu, status
(`pending` or `partial` while open, `done` or `skipped` when finished), the reason of a skip or of the last
failed attempt, the last source line whose event is durably in the spool, the SHA-256 of that log, per-level
counts and, for open scans, the time they opened, the scan host name, for a partly ingested scan the SHA-256
of the lines already ingested, and for a finished scan that opened again its previous status and reason. The
watermark is the highest llu of finished scans, held one second below the oldest open scan. A search starts at
the watermark minus 6 hours, never below the floor, so scans with equal or late-moving llu are listed again;
the ledger recognizes the ones already done. Finished scans more than 30 days below the watermark are
forgotten, and the floor rises to that limit. The floor is set by `init`.

**Listing.** The search is paged by llu: each next page asks for the scans at or after the llu of the
previous page's last scan, so it reads that group of equal llu values again, and repeated scans are dropped.
A scan updated or removed while the list is paged, or equal llu values in another order, therefore never
shift a scan out of the list. Only a group of more than 100 scans with the same llu is continued by offset.
A failed page (other than an authentication error) or the page budget (200 pages) keeps the scans listed so
far and makes the run degraded (`listing_incomplete`); nothing expires then. Scans with an id that is not a
UUID are not processed (the id goes into a request) and make the run degraded too.

Keyset paging needs results sorted by llu: if the API ignored the order, the next page would start above
scans it never returned, the run would finish the scans it got, and the watermark would pass the others for
good, without any message (a unit test shows it on the code without the check). So every page is checked:
its llu values must start at or after the page's start and never go down. One page that fails makes the
whole listing unused, the pages before it included, since they may look sorted only by chance: no scan is
processed, nothing expires, the watermark stays, and the run is degraded (`listing_incomplete`, rule 115011)
until the API sorts.

**Open scans: one rule.** A scan entry is created before its download, so it holds the watermark. An open
scan is given up only when

* an attempt of the current run failed for a reason that can heal (`download_failed`,
  `download_incomplete`, `no_thor_json`) and the scan has been open for more than 24 hours, or
* a complete listing of the current run no longer returns it and it has been open for more than 24 hours
  (`not_returned_by_api`).

Then it is skipped, with one `scan_skipped` event; a finished scan that opened again returns to its previous
status instead. Progress resets the open time. A paused timer, an agent outage or a host that is down means
no attempts, so nothing expires. Failures that cannot heal skip the scan at once: `too_large` (thor.json above
256 MiB) and `processing_failed`. A download cut by the run deadline counts as a failed attempt
(`download_incomplete`). Scans whose last attempt failed are processed after the others, and every failed
attempt makes the run's heartbeat `degraded` (`no_progress`).

**Finished scans that THOR Cloud updates.** When the llu of a finished scan moves, its log is downloaded
again. The same SHA-256 only updates the llu (status and reason stay); a different SHA-256 gives one
`scan_skipped` with reason `changed_after_ingestion`, and the log is not ingested again. A finished scan that
no longer lists `thor.json` keeps its status. A finished scan whose recheck download fails opens again,
keeping what it ingested and its previous status: a later recheck with the same log, or 24 hours of failed
rechecks, return it to that status, and a skip reason it already reported is not reported again. A scan that
was skipped before any ingestion (for example without `thor.json`) and gets its log later is ingested then.

**Partly ingested scans.** A scan stopped by the line budget, the deadline or a stop continues in a later run
after the lines already ingested, when its new download starts with exactly those bytes: the ledger keeps the
SHA-256 of lines 1 to n as they were read, and the new download is compared before anything is written. A log
that grew is therefore continued without a gap or a repeat (the line numbers, and so the event ids, stay the
same). A changed line, a shorter log, or a last ingested line that had no newline and has one now gives one
`scan_skipped` with `changed_after_ingestion`, and the message says which lines differ. A ledger entry
without that digest keeps the rule of finished scans (the whole log must be byte-identical).

**Commit and stop.** The spool is fsynced before the ledger is saved, every 500 lines and at the end of
every scan; once an fsync failed, the ledger is not saved again in that run. A collector event is written
before the ledger change it reports (the summary before `done`, the skip event before `skipped`). SIGTERM
(`systemctl stop`) and SIGINT only set a flag: the run commits, writes its heartbeat with `stopped: signal`
and ends. The same happens at the 20-minute deadline (`deadline`) and after 10,000 spool lines (`budget`).
Retry waits run in steps of one second and downloads read one network chunk at a time, so a stop takes
effect within seconds (at most one 60-second network read). A spool write error, including one on a scan
summary, commits the lines written before it and ends the run; the next run continues after them. Only a
hard crash (`kill -9`, power loss), a failed spool fsync or a failed state save can repeat events: up to 500
of the interrupted scan, all with the same `data.thor_cloud.event.id`, and its scan summary or skip event
(accepted). A spool fsync that keeps failing repeats them in every run, each ending with a `spool_error`
heartbeat, until the disk is repaired.

**Transport.** After the collector, the events travel in the Wazuh agent: logcollector reads new spool lines
within seconds into the agent's event buffer, which is in memory, and the agent sends 500 events per second
without a per-event acknowledgment. The collector therefore writes at most 400 lines per second, so the
buffer stays nearly empty and an agent restart loses at most the few events in it (#26). The events in
flight when the manager stops are lost as for every Wazuh agent source (#27). While the manager is
unreachable, logcollector reads the spool into its own queue, also in memory, and its saved file position
moves past those lines: an agent restart before the manager is back loses that queue. The agent check stops
new runs while the agent is disconnected, so this is at most about one run of 10,000 lines (#30). Before a
planned restart of the manager or of the collector host's agent, `drain` stops the timer and a running
collection, waits 10 seconds (logcollector checks its files every 2 seconds, wazuh-agentd rewrites its state
file every 5 seconds), then waits until the agent is connected with an empty buffer in two readings 6
seconds apart, because the state file lags (#25, #31). The completeness monitor reports the scans that lost
some events or their summary; a scan that lost all its events and its summary leaves nothing to compare
(#28, #30).

**Heartbeat.** One per run, `status` `ok`, `degraded` or `error` with a `reason`: `listing_incomplete` and
`no_progress` (degraded); `auth_failed`, `spool_error`, `state_error` and `crashed` (error); a run that
cannot start writes one error heartbeat with `not_initialized`, `state_error` or `config_error`. A run
skipped by the agent check writes nothing.

**Scan summary.** `counts_match` compares the ingested events per level with the API's `log_levels`
(`unknown` without them). The summary is `degraded` when the counts differ or when any line was not
valid JSON, longer than 1 MiB, not THOR JSON v2, or had an unexpected level.

**Completeness monitor.** The scan summary counts what the collector wrote, so losses after the spool
(#25–#27, #30) do not show in it. `deploy/monitoring/completeness-monitor.json` runs every 30 minutes over the
THOR Cloud alerts of the last 72 hours, grouped by scan id (composite aggregation; the plugin reads every
page), and raises one alert per scan:

* *fewer events*: a summary between 30 minutes and 48 hours old says more events (the maximum of
  `counts.emitted`) than the index holds THOR alerts (rules 115001–115007) for the scan. The 30 minutes let
  the last events reach the index. The maximum, not the sum, lets the alert end once `reingest-scan` has
  filled the gap (the reingest writes a second summary with the same count);
* *no summary*: the scan has THOR alerts, none in the last 26 hours, and no summary or skip. Summaries are
  lost with the events around them (#28). 26 hours is more than the 24-hour window for open scans, so a
  scan that is still being worked on does not fire.

It counts documents, which is exact; `cardinality` is approximate and can make the search fail partially
(#29). Duplicates of a scan (after `reingest-scan`, a new `init`, a hard crash, or a restart of Filebeat on
the manager, which can index its last batch of alerts again, #30) can therefore hide an equal loss in that
scan. A scan whose events and summary were all lost leaves nothing to compare (any scan smaller than the lost
block: 121 lines after an agent restart in the lab, #28, but up to about one run of 10,000 lines after an
agent restart during a manager outage: 11 whole scans of 522 to 676 events in the lab, #30). A search with
failed shards still answers HTTP 200 and the plugin reports no error: it leaves out those shards' documents,
which can give alerts and also hide them until the next complete run; an index created before the template
overlay (its summary count is `keyword`) fails this way on every run. It counts the THOR alerts of the last 72
hours only, so a scan whose ingestion was interrupted for more than 24 hours (a partial scan never expires
while no run attempts it) is reported as *fewer events* from 72 hours after its first events until its summary
is 48 hours old; the per-scan check of [operations.md](operations.md), which has no time range, then shows no difference. Events whose
THOR level is missing, or not one of the five levels and without a module, are counted in the summary
(`other_level`, rule 115013) but raise no THOR alert, so such a scan keeps its alert. An alert that nobody
handles ends after about two days and stays in the alert history.

## Normalization (THOR source fields only)

THOR writes some keys in different forms depending on the module. Every key gets one name, one shape and
one type, so that the indexer can never reject an alert because of a mapping conflict. The rules mirror
the THOR source-field handling of the Elastic THOR Cloud integration (`default.yml`,
`pipeline_custom_fields.yml`, field names and types of `fields.yml`), re-implemented and checked against
its pipeline test fixtures (9,954 of 9,954 values identical). Its ECS projection is not used: Wazuh 4.x
alerts are not ECS. THOR's spelling of `hostname` is kept.

| THOR writes | Becomes |
|---|---|
| `file` / `archive` as text in some modules, an object in others | always an object: `thor.file.path`, `thor.archive.path` |
| `process` as text (Eventlog) | `thor.process_text` |
| `duration`, `size` as text in some modules | `thor.duration_text`, `thor.size_text` (numbers stay in `duration`, `size`) |
| `active` as a number (NetworkSessions) | `thor.session_active` |
| `license` as a host name | `thor.license_host` |
| `installed_on` as M/D/YYYY (HotfixCheck) | `thor.installed_on_text` |
| `sigtype` 0 / 1 | `thor.signature_type`: `internal` / `custom` |
| `listen_ports` "445,5985" | list of ports |
| `user` "name, S-1-5-18" | `thor.user` (names) and `thor.user_id` (SIDs) |
| Firewall `rule` text | additionally `thor.firewall.rule.*` (12 parts) |
| abbreviations (`rip`, `ppid`, `scanid`, `MFT_FILE_NAME_*`, …) | readable names (`remote_ip`, `parent_pid`, `scan_id`, `ntfs.file_name.*`, …) |
| lists of objects: `reasons`, `reasons[].matched`, `files` | one list per field: `thor.reasons.name`, `thor.reasons.score`, `thor.reasons.signature.rule_name`, `thor.files.sha256`, … (the per-item structure is in `thor_cloud.original`) |
| placeholders (`""`, `(not set)`, `-`, `never`, `0001-01-01T00:00:00Z`, the epoch start, …) | removed |

Values of unexpected types never stop normalization (checked with random input); a digit string longer than
18 digits stays text.

**Shape guard.** The field catalog (`collector/thor_cloud/catalog.py`, generated by
`dev/tools/build_catalog.py` from the reports and the Elastic field definitions) knows 365 paths. A
value in an unexpected shape - for example from a new THOR module - is kept as `<key>_text` (a value where
an object is expected) or as compact JSON in `<key>_json` (an object where a value is expected, or a list
that holds lists or objects) and counted in the scan summary (`counts.shape_moved`). It never breaks
ingestion. Over the 100,051 events of the test reports the guard moves nothing. A THOR level that is not text
ends up in `thor.level_json` and is alerted by rule 115007.

**Types.** Every value is written as a string (Wazuh would otherwise print large numbers as `N.000000`).
The template overlay `wazuh-thor-cloud` (order 1, `wazuh-alerts-4.x-*` and `wazuh-archives-4.x-*`) types
101 THOR fields (45 date incl. `yyyy/MM/dd`, 44 long, 9 date_nanos, 2 ip, 1 float) and 34 collector
fields, all with `ignore_malformed`, so a malformed value is skipped instead of rejecting the alert. No
boolean type is used (OpenSearch booleans have no `ignore_malformed`). `data.thor_cloud.original` is
stored but not indexed. The shipped JSON is generated with `python3 -m thor_cloud.schema`; a unit test
fails when they differ.

## Limits

| Limit | Value | When it is reached |
|---|---|---|
| Framed line | 60,000 bytes | the raw original is dropped first (its hash and size stay), then the THOR object becomes a stub of `time, hostname, level, module, message, score, scan_id, reason, process_text, file.path` (strings ≤ 500 bytes); if the metadata alone is too large, only the stub, the collector event's essentials and the scan and event ids stay. The event is never dropped. |
| Fields per event | 200 | THOR keys are dropped from the end of the event (never the essential ones); still too many: the stub |
| String value | 8,000 bytes | cut, ending in `[...]` |
| Raw original | 30,000 bytes | not kept (below the 32,766-byte keyword limit even without the template) |
| Source line | 1 MiB | not parsed: `counts.oversized_source_lines`, summary degraded |
| Scan log | 256 MiB | scan skipped at once: `too_large` |
| Lines per run | 10,000 | the run stops (`stopped: budget`); the next run continues one minute later |
| Run time | 20 minutes | the run stops (`stopped: deadline`); the next run continues |
| Search | 100 scans per page, 200 pages per run | the run is degraded (`listing_incomplete`); the next run continues |

`thor_cloud.truncated` counts what was shortened (`original`, `strings`, `fields`, `stub`). In the 100,051
events of the test reports the largest line is 36 KB with 77 fields: none of these limits is reached.

**Large tenants.** One run lists at most about 20,000 scans (200 pages of 100) and writes at most 10,000
lines, which takes at least 25 seconds at 400 lines per second; the next run starts one minute after it
ended. A backlog (first run, long outage) is therefore worked off at up to about 420,000 lines an hour, far
above the rate of a normal tenant. A `thor.json` of more than 10,000 lines is downloaded again by every run
that continues it (there are no range requests). The state keeps one entry of about 250 bytes per scan for 30
days below the watermark (10,000 scans a month give about 2.5 MB; lab: 49,513 bytes for 197 scans) and is
saved at every commit.

**Disk.** The spool keeps today's file and the files of the 7 days before (`RETENTION_DAYS=7` in
`spool-helper`), plus the files of the next 2 days, empty until they are used. A spool line takes 2,076 bytes
on average in the lab (one daily spool file of the relay: 1,457,791,166 bytes for 702,257 lines). With at most
10,000 lines per run and about 1,000 runs a day (25 seconds of writing and one minute of pause each), the
collector writes at most about 10 million lines a day; at the lab average that is about 21 GB (more with
larger lines: a line can have up to 60,000 bytes). The staging file `download.tmp` in the state directory
holds one `thor.json` of at most 256 MiB.

## Security

* No third-party code: Python and OpenSSL from the OS vendor, standard library only. The collector runs as
  `/usr/bin/python3 -ISB` from a root-owned directory.
* The service runs as `thor-cloud` (no shell, not in the `wazuh` group) in a strict systemd sandbox (no
  capabilities, read-only system, no access to `/var/ossec`, no link-local or metadata addresses, memory
  and CPU limits). Only three small shell helpers run as root: `agent-connected` and `spool-helper` before
  every run, and `drain` when an operator starts it.
* The API key is a systemd credential (encrypted at rest with `systemd-creds`), sent only in the
  `Authorization` header to the configured host over TLS 1.2 or later. Redirects are refused, proxy
  environment variables are ignored, responses are size-limited. The key and the proxy password never
  appear in logs, error messages or heartbeats; configuration errors name the line, never its content.
* Proxies are reached with `http://` only: THOR Cloud traffic stays inside the TLS tunnel opened with
  `CONNECT`, but the proxy's own credentials reach the proxy unencrypted. The Elastic integration also
  accepts `https://` proxy addresses; Python's standard library cannot open TLS to a proxy, so that would
  need a TLS layer of its own inside the tunnel, which was not built.
* The collector can only append to pre-created spool files in a root-owned directory: no symlink or rename
  tricks against the root-run logcollector. JSON is produced only by the serializer, never by string
  concatenation. Rule 115090 flags THOR Cloud events from any other agent or file.
* THOR data can contain command lines and user names: restrict access to the alert indices.

**Accepted limitations.** The collector code is not monitored by FIM. A group of more than 100 scans with the
same llu is paged by offset, so a change inside such a group while it is paged, or equal llu values returned
in another order, can shift a scan out of that run's list. The 6 h overlap lists it again in the next run only
if that run did not also finish scans more than 6 hours newer than the group: in a backlog (the first run
after `init`, or after an outage of more than 6 hours) the scan is then never listed again and is lost without
any message, and the completeness monitor cannot see it either. An API that does not sort, but whose pages
happen to look sorted (for example pages of one scan, or a newest page whose scans share one llu), is not
recognized by the page check.

## Open API points

Not covered by the available sources; handled defensively, to confirm against the real THOR Cloud API with
a real key before go-live:

* `log_levels` equals the per-level counts of `thor.json` (checked by every scan summary);
* the same `thor.json` downloaded twice is byte-identical (the recheck of finished scans by SHA-256 depends on
  it; a partly ingested scan only needs the lines already ingested to stay the same), and whether the log of
  a scan can still grow after the scan is listed as finished;
* search results are sorted by llu, ascending, and llu is an integer (the keyset paging depends on it;
  an unsorted page stops ingestion with rule 115011 at once); the maximum page size (100 is Elastic's
  default); then freeze the page size and the 5-minute settle time;
* whether more than 100 scans can share one llu, and whether equal llu values come back in the same order on
  every request (a group larger than a page is paged by offset, see "Accepted limitations");
* 429 responses and `Retry-After`, and the request rate the API accepts per key: every run, also when nothing
  is new, lists every scan from the watermark minus 6 hours (one search request per 100 scans, plus one), and
  a run starts one minute after the previous one ended (the Elastic integration polls every 5 minutes by
  default);
* whether failed scans ever get a `thor.json` (if never, skip them at once, as Elastic does);
* what happens to disposed scans;
* the spelling of `thor_cloud.scan.hostname` compared with `thor.hostname`.

## Lab findings (Wazuh 4.14.11)

Official `wazuh-docker` single-node v4.14.11 (manager, indexer = OpenSearch 2.19.7, dashboard) plus the
official `wazuh/wazuh-agent:4.14.11` image as the collector host (agent `thor-cloud-relay`), see
[../dev/README.md](../dev/README.md).

| # | Question | Result | Design consequence |
|---|---|---|---|
| 1 | arm64 images | manager, indexer, dashboard **and agent** 4.14.11 images are multi-arch (amd64 + arm64) | No emulation needed in the lab |
| 2 | Decoder isolation | Syslog-framed line `<Mmm dd hh:mm:ss> thor-cloud thor-cloud: {json}` is decoded by the `program_name` parent + `JSON_Decoder` child, alone and with other THOR decoders installed next to it (children of the built-in `json` decoder, and a syslog decoder for program `THOR`); hostile THOR content (FortiGate/syslog look-alikes, `"log_version":"v2.0.0"` inside values) does not change decoding | Header framing adopted |
| 3 | Bare prefix framing `thor-cloud: {json}` | **Not decoded by any decoder** (no syslog header → no program name) | Bare prefix rejected |
| 4 | Value rendering | Values outside arrays become strings; `85942996123` → `"85942996123.000000"`, `5717.51` → `"5717.510000"` | Collector serializes every scalar as a string |
| 5 | Arrays | Arrays of scalars are kept as arrays; an array of objects is passed through as one opaque value (no inner fields for rules) | Arrays of objects are transposed to per-field arrays |
| 6 | Static field `user` | Nested `thor.user` stays `thor.user` (not mapped to `dstuser`) | Namespacing under `thor.` is sufficient |
| 7 | NUL / UTF-8 | `"abc\u0000def"` is cut to `abc`; UTF-8 (é, –) is preserved | Collector replaces NUL with a visible marker |
| 8 | Field budget | JSON decoder keeps **256** fields in parse order, drops the rest, logs `ERROR: Too many fields for JSON decoder.` | Collector caps events at 200 fields, critical fields first |
| 9 | Child decoders of the built-in `json` decoder | With JSON child decoders of another integration installed, an unrelated JSON event is decoded as `json` with **0 fields** (4 fields without them); a Suricata EVE alert then does not reach rule 86601 | THOR Cloud adds no child of the `json` decoder: its lines are matched by program name (#2) |
| 10 | New file written before logcollector registers it | **All 100 lines lost** (file found by the 64 s rescan and opened at its end, even with `only-future-events=no`) | Spool files are pre-created and only written once registered |
| 11 | Pre-created file, written after registration | 100/100 delivered | — |
| 12 | Agent stopped while 100 lines are written, then started | 100/100 delivered, no duplicates | `only-future-events=no` + bookmarks work |
| 13 | Unpaced burst of 30,000 lines (`logcollector.max_lines=1000`, `client_buffer` 50,000/500 EPS) | 30,000/30,000 exactly once in ~70 s; logcollector drops 0, no rules 202–205, analysisd `events_dropped` 0 | Reader settings shipped in the agent snippet; the collector still paces its writes (#26) |
| 13b | Manager stopped for ~90 s while 20,000 / 50,000 new spool lines wait | Agent buffer stays empty (`msg_buffer='0'`); logcollector reads into its own queue and **drops lines when it is full**: `logcollector.queue_size=16384` → 16,384 of 20,000 delivered (3,616 lost, `WARNING: Target 'agent' message queue is full`); `queue_size=65536` → 50,000 of 50,000 delivered exactly once | Agent snippet sets `logcollector.queue_size=65536`; one run writes at most 10,000 lines (#30); `ExecCondition` skips runs while the agent is disconnected |
| 14 | Line size | 55,000 / 60,000 / 65,000 B delivered; **65,500 / 66,000 / 70,000 B lost** (`ERROR: Large message size … length = 65501`) | 60,000 B line budget with a never-drop degradation path |
| 15 | Alert `location` | Alert JSON shows the file path; rule `<location>` matches `(thor-cloud-relay) any->/var/lib/thor-cloud/spool/…` | Base rule bound to relay agent name + spool path |
| 16 | `negate` | Works on `<location>` (forgery rule 115090 fired for a framed line in `active-responses.log`) and on `<field>` (unexpected level → 115006) | Forgery and unexpected-level rules kept |
| 17 | Sibling rule order | Higher-level siblings are evaluated first (level-1 probe lost to level-3 Info rule; level-13 probe won) | Catch-all rules need explicit conditions |
| 18 | Index template | Base `wazuh` template: order 0, patterns alerts+archives, dynamic strings → `keyword` (no `ignore_above`), `data.file`=keyword, `data.process`=object, `data.timestamp`=date. Raw THOR `file` object at `data.file` → **mapper_parsing_exception** (document lost). An overlay `_template` with `order: 1` merges; `"120"` coerces to `long`; malformed date/ip/long values are ignored (`ignore_malformed`), document kept; `index:false, doc_values:false` keyword works | Overlay template adopted; no booleans |
| 19 | `wazuh-agentd.state` | `status='connected'` and `msg_buffer` (events in the agent buffer) as key='value' lines, rewritten about every 5 s; the file's own comment says `msg_buffer` is empty when the anti-flooding buffer is disabled | Used by the systemd `ExecCondition` and by `drain`, and fails closed: no `status='connected'`, a file older than 60 s, or no number in `msg_buffer` skips the run |
| 20 | `wazuh-analysisd -t` | Accepted a structurally broken rules file | Strict XML check in the unit tests; the lab install stops when the test fails |
| 21 | Alerting | `opensearch-alerting` 2.19.7 + `alertingDashboards` present; the heartbeat monitor fired 36 minutes after the last heartbeat and cleared after the next run | Heartbeat-absence monitor (`deploy/monitoring/heartbeat-monitor.json`): installing it is a required step |
| 22 | systemd hardening | Not testable in this lab (Ubuntu/Amazon Linux package mirrors unreachable from the lab network) | Check on a real Linux host before go-live: `systemd-analyze security`, one timer run with `status=ok`, a clean `systemctl stop`, one `drain` with the real `systemctl`, and a run skipped by `ExecCondition` when `msg_buffer` is missing |
| 23 | Rule variable inside `<location>` | `<var name="THOR_CLOUD_AGENT">` used as `^\($THOR_CLOUD_AGENT\) …` is rejected: `Unknown variable: 'THOR_CLOUD_AGENT\)'` (the variable name runs up to the next space) | Agent name written literally in rules 115000 and 115090; the README gives one `sed` command to change it |
| 24 | `<field negate="yes">` on a missing field | Does not match: an event whose `thor.level` is an object (moved to `thor.level_json` by the shape guard) stops at rule 115000 (level 0); a list as level matches 115006 | Rule 115007 matches `thor.level_json` |
| 25 | Three collector runs started back to back (no timer gap), 100,051 lines | Logcollector read each run's 40,000 lines within about 4 s; the agent buffer reached 90 %, then overflowed: about 28,000 events lost (`msg_count` 102,538, `msg_sent` 74,406; rules 202, 203, 204, then 205). Unpaced, a run's lines reach the buffer faster than the agent sends them, and the agent state file lags a few seconds, so even a check of `msg_buffer` let the second run start 5 s after the first (verified) | The collector paces its writes below the agent's rate (#26), and the agent check skips a run while the buffer holds more than 5,000 events |
| 26 | Agent restarted 7 s after an unpaced run (40,000 lines read into the agent buffer within seconds) | About 19,300 of 100,051 events lost: the agent buffer is in memory; no drop counter, no rule | The collector writes at most 400 lines per second, below the agent's 500 EPS, so the buffer stays nearly empty. Re-tests with pacing: 121 and 1 of 100,051 events lost (restart 30 s into a run of 40,000 lines), 0 (restart 10 s into a run of 10,000 lines) |
| 27 | Manager stopped while the agent was sending | 8 of 100,051 events lost (in flight; the 6,857 buffered events were delivered after the restart); no counter | Accepted Wazuh agent limitation (no per-event acknowledgment); planned restarts with `drain` (#31). Re-test with pacing (manager stopped for 90 s, 30 s into a run): 0 of 100,051 lost |
| 28 | Scans in the index after the loss tests (#25–#27) | 112 of 2,663 scans with THOR alerts had no scan summary and no skip. For 106 of them another scan's summary was indexed within 60 s of their last THOR alert: their summary had been written and was lost after the spool, often together with most of the scan (one scan: 2 THOR alerts for at least 10,674 lines). The other 6 were partial scans left by lab resets. One scan lost all 280 events but kept its summary. A paced agent restart lost one block of 121 consecutive lines | The completeness monitor builds its groups from THOR alerts and summaries, and reports a scan without a summary |
| 29 | Counting per scan in the indexer | A composite aggregation by scan id gives exact document counts (2,746 scans and about 1.45 million documents in 72 hours: 4 requests of 1,000 scans, each under 0.25 s). `cardinality` of the event id was wrong for 24 of the 60 largest scans at `precision_threshold` 40,000 (−3 to +1) and for all 60 at the default; under a 1,000-scan composite it tripped the circuit breaker on 7 of 9 shards, and the search still answered HTTP 200 with partial counts | The completeness monitor counts documents; duplicates can only raise the count |
| 30 | Manager stopped during a run; the collector host's agent restarted before the manager was back | The agent reported `disconnected` within 2 s. Logcollector kept reading the spool into its in-memory queue (`lc_events` grew by 40,001, the whole run, but `msg_count` only by 10,040, all before the stop) and saved its position at the end of the file; after the restart it went on from there, so the queued lines were never sent. With 40,000 lines per run (manager stopped 30 s into the run): 30,013 of 100,051 events lost in 14 scans, 12 of them with nothing in the index, and the run's heartbeat too; 50 alerts written 4 s before the stop were indexed twice (each pair with one timestamp: Filebeat sent them again after the restart). With 10,000 lines per run (stopped 10 s into the run): 7,221 lost in 13 scans, 11 with nothing in the index. The paced re-test of #27 (manager outage, no agent restart) lost nothing | At most 10,000 lines per run and a 1-minute pause between runs: the agent check stops new runs while the agent is disconnected, so the loss stays within about one run. The operations guide says not to restart this host's agent while it is disconnected. The completeness monitor sees only the scans that kept their summary or some events |
| 31 | `drain` before a planned restart (a lab stand-in for `systemctl`) | Started 30 s into a run: `drained` after 17 s, and the run's heartbeat had `stopped: signal`. A following agent restart, and in a second test a manager restart: 100,051 of 100,051 events exactly once. With the manager stopped: exit code 1 after 611 s, the timer left stopped | `drain` is the procedure for planned restarts ([operations.md](operations.md)) |
| 32 | Completeness monitor (`deploy/monitoring/completeness-monitor.json`) | Installed with HTTP 201. Every scheduled run raised exactly the alerts of a read-only recount for the same time, over 4 and 5 composite pages of up to 1,000 scans: first 19 "fewer events" (8,055 events missing) and 80 "without scan summary", then one more for a scan that lost 1 event in an agent-restart test. No alert for the scans of the exact tests, nor for 108 duplicates after a hard crash; 0 failed shards. After `reingest-scan` of a scan with 85 of 772 events indexed and one run, the next monitor run set its alert to COMPLETED (857 THOR alerts, the first 85 twice) | Installing it is a required step (README step 9) |
