# THOR Cloud → Wazuh: tests and lab

For maintainers. The deployment guide is [../README.md](../README.md), operation is in
[../docs/operations.md](../docs/operations.md), and the design notes are [../docs/design.md](../docs/design.md).

## Requirements

* Python 3.9 or later (standard library only; `dev/tools/build_catalog.py` also needs PyYAML).
* The THOR reports: `~/Documents/nextron_thor_working_docs/logs`, or set `THOR_REPORTS_DIR`. Reports with
  `thunderstorm` in the name are not used; encrypted reports become encrypted scans in the mock API.
* The Elastic THOR Cloud integration for the golden test and the catalog:
  `~/Documents/nextron_thor_old/new integration/nextron_thor`, or set `ELASTIC_THOR_DIR`.
* For the lab: Docker with Compose, about 8 GB of free memory, `git` and `curl`.

Tests that need the reports or the Elastic integration are skipped when they are not available.

## Unit tests and corpus check

```bash
cd thor-cloud/collector
python3 -B -m unittest -q
python3 -B ../dev/tools/corpus_check.py
```

The unit tests cover the normalizer, the serializer, the schema and the template, the configuration and the
command line, and the collector against the mock THOR Cloud API (with a subset of the reports): exactly-once
delivery, resume after a stop or a spool write or fsync error, SIGTERM during emission, download and retry
wait, the rules for open scans, rechecks of finished scans, the resume of a partly ingested scan whose log
grew or changed, the keyset paging (equal llu values in another order, a scan updated between two pages, no
`total`, results that are not sorted), the incomplete listing, the proxy with authentication, TLS, redaction
and configuration errors that must not quote a secret. A delivery sweep stops runs after many different spool
writes and at many line budgets and checks that nothing is lost or repeated. The golden test compares the
normalization with the Elastic pipeline fixtures (9,954 of 9,954 values). A strict XML test checks the
decoder and the rules (`wazuh-analysisd -t` accepts some broken files), a drift test checks that
`wazuh/indexer/wazuh-thor-cloud-template.json` matches the schema, and a monitor test checks that both
monitors use only rule ids of the rules file and that the summary count they compare is typed as a number.

The root helpers `agent-connected` and `drain` are shell scripts for Linux. Their tests
(`tests/test_deploy.py`) are skipped on macOS; run them in the relay of the lab:

```bash
docker exec thorwz-thor-cloud-relay-1 sh -c 'cd /opt/thor-cloud-src/collector && /usr/bin/python3 -B -m unittest -q tests.test_deploy'
```

`corpus_check.py` runs every event of the reports through the collector chain and checks the Wazuh limits:
line size, field count, strings only, one shape per path, no guard move, unique event ids. Exit status 1 on
any failure. It also lists typed values the index would ignore.

## The lab

`dev/docker/lab.sh` runs the official Wazuh single-node Docker deployment (`wazuh-docker`, cloned at the tag
`WAZUH_VERSION`, default v4.14.11) with the overlay `compose.lab.yml`:

| Container | Role | Access |
|---|---|---|
| `thorwz-wazuh.manager-1` | Wazuh manager | API https://127.0.0.1:55000 (`wazuh-wui`, lab password) |
| `thorwz-wazuh.indexer-1` | Wazuh indexer | https://127.0.0.1:9201 (`admin` / `SecretPassword`) |
| `thorwz-wazuh.dashboard-1` | Wazuh dashboard | https://127.0.0.1:8443 (`admin` / `SecretPassword`) |
| `thorwz-thor-cloud-relay-1` | collector host: official Wazuh agent image, agent `thor-cloud-relay` | `./lab.sh collector …` |
| `thorwz-thor-cloud-mock-1` | mock THOR Cloud API serving the THOR reports, one scan per report | http://thor-cloud-mock:8080/api (inside the lab) |

All ports are bound to 127.0.0.1. The relay mounts `deploy/agent/local_internal_options.snippet` and
`dev/docker/relay/ossec.conf` (the agent configuration of README step 5).

```bash
cd thor-cloud/dev/docker
./lab.sh up                   # clone wazuh-docker and create certificates (first time), start the stack
./lab.sh status
./lab.sh install cloud        # rules and decoder: strict XML check, wazuh-analysisd -t, manager restart
./lab.sh template             # index template overlay (README step 2, run on the manager)
./lab.sh relay-setup          # production installer on the relay, lab collector.ini, lab key
```

`relay-setup` writes the lab `collector.ini` (`url = http://thor-cloud-mock:8080/api`, `allow_insecure_http
= true`, a key only the lab accepts) and puts the API key into `/etc/thor-cloud/lab-credentials`, which
`./lab.sh collector` passes as `CREDENTIALS_DIRECTORY` (the relay has no systemd).

On a new lab, `up` and the manager restart of `install cloud` write alerts, so today's alert index exists
before `template`, and the overlay applies only to indices created after it (README step 2). In that index
`data.thor.score` and the summary count are `keyword`: `e2e_verify.py` fails and the completeness monitor
cannot count that day's scans. Start the collector (next sections) when this check shows `"type":"long"` or
`index_not_found_exception`, which on a new lab is the next UTC day:

```bash
curl -sk -u admin:SecretPassword "https://127.0.0.1:9201/wazuh-alerts-4.x-$(date -u +%Y.%m.%d)/_mapping/field/data.thor.score"
```

### Logtest suite

```bash
python3 -B ../tools/logtest.py
```

It sends events through the Wazuh API logtest endpoint and checks decoder, rule and level: one event per
THOR module and level of the reports, unusual levels, hostile content, every collector event, three forged
events (rule 115090), a THOR JSON line that the collector did not frame, a Suricata EVE alert (rule 86601)
and a generic JSON event. All cases must pass.

### Collector on the relay and end-to-end check

```bash
./lab.sh collector check
./lab.sh collector init --since 30d
date -u +%Y-%m-%dT%H:%M:%SZ          # note the start time of the run
./lab.sh collector run               # repeat until the log line "run finished" shows no "stopped=budget"
python3 -B ../tools/e2e_verify.py --since <start time>
```

`./lab.sh collector run` works like the systemd unit: it first runs the agent check and the spool helper, and
prints `run skipped` while the agent is not connected, more than 5,000 events wait in its buffer, or its state
file shows no buffer number or is older than 60 seconds; then wait and repeat. A new spool file is used 5
minutes after it was created (the agent registers it first): after a fresh `relay-setup`, `run` exits with
`spool not ready` until then. One run writes at most 10,000 lines at 400 lines per second (25 seconds), so the
100,051 events of the reports need 11 runs.

`e2e_verify.py` waits until the indexed count is stable, then expects:

* 115001 = 1,080, 115002 = 6,585, 115003 = 5,247, 115004 = 104, 115005 = 87,035 (computed from the reports);
* 115012 = 191 (one per readable report), 115014 = 6 (the encrypted reports);
* 115006 = 115007 = 115011 = 115013 = 115016 = 115090 = 0;
* no duplicate `data.thor_cloud.event.id`;
* no drops: relay logcollector, relay agent buffer (rules 202–204), analysisd;
* no Filebeat indexing error since the start time, and `data.thor.score` mapped as `long`.

**Repeat runs.** The mock derives the scan UUIDs from the report paths and `LAB_MOCK_SALT`. A new salt gives
new scans for the same reports:

```bash
LAB_MOCK_SALT=run2 ./lab.sh compose up -d thor-cloud-mock
docker exec thorwz-thor-cloud-relay-1 rm /var/lib/thor-cloud/state/state.json
./lab.sh collector init --since 30d
```

A reset abandons the scans the previous salt left partly ingested: 26 hours later the completeness monitor
reports them "without scan summary", which is expected in the lab.

### Delivery tests

Each test starts from a fresh salt and state (above), disturbs one run, then repeats `./lab.sh collector run`
until a run ends without a stop, and ends with `e2e_verify.py` for its start time.

* **Manager outage.** Start `./lab.sh collector run` in the background; 10 seconds later, while the collector
  writes and the agent sends, run `docker stop thorwz-wazuh.manager-1`, wait 90 seconds, then `docker start
  thorwz-wazuh.manager-1`. The lines written meanwhile wait in logcollector's queue and arrive once (0 lost in
  the lab, with the stop 30 seconds into a run of 40,000 lines; design notes #27). The few events in flight at
  the stop can be lost (a Wazuh agent limitation, design notes #27), so the counts can be a handful short;
  everything else must match.
* **Agent restart.** The same, with `docker exec thorwz-thor-cloud-relay-1 /var/ossec/bin/wazuh-control restart`
  10 seconds into the run. Thanks to the paced writes, only the few events in the agent's memory are lost
  (121 and 1 of 100,051 with the restart 30 seconds into runs of 40,000 lines, 0 with 10 seconds into a run
  of 10,000 lines; design notes #26). The completeness monitor reports the scans that kept their summary or
  some of their events.
* **Manager outage with an agent restart.** Start a run, stop the manager 10 seconds later, wait until the run
  has ended, restart the agent while the manager is still down, then start the manager and repeat the runs.
  The lines logcollector queued during the outage are lost: 7,221 events in 13 scans in the lab, within
  about one run of 10,000 lines (design notes #30). `e2e_verify.py` fails on the counts; that is the expected result.
* **Drain before a planned restart.** Start a run, and 10 seconds later run `./lab.sh drain` (the relay has no
  systemd: a lab stand-in for `systemctl` ends the run with SIGTERM). It prints `drained` with exit code 0
  within about 20 seconds (17 seconds in the lab), and the run's heartbeat has `stopped: signal`. Then restart
  the agent, or in a second test the manager, and repeat the runs: nothing may be lost (design notes #31).
  With the manager stopped, `drain` exits with code 1 after 10 minutes.
* **SIGTERM.** Start `./lab.sh collector run` in the background and, 2 seconds later, send
  `docker exec thorwz-thor-cloud-relay-1 pkill -TERM -f "thor-cloud-collector run"`. The run ends with a
  heartbeat that has `stopped: signal`; the next runs ingest the rest: no loss and no duplicates.
* **Hard crash (optional).** The same with `pkill -KILL`. The next runs repeat at most 500 events of the
  interrupted scan (the events after the last commit), all with the same event id; `e2e_verify.py` reports
  them as duplicates, and the counts are higher by the same number.
* **Heartbeat monitor.** Install it in the lab indexer (from `dev/docker`; `-k`: lab certificates):

  ```bash
  curl -sk -u admin:SecretPassword -X POST https://127.0.0.1:9201/_plugins/_alerting/monitors \
    -H 'Content-Type: application/json' -d @../../deploy/monitoring/heartbeat-monitor.json
  ```

  Run no collector for 40 minutes: the monitor's trigger fires (`GET _plugins/_alerting/monitors/alerts`,
  state `ACTIVE`; verified 36 minutes after the last heartbeat), and the next collector run clears it.
* **Completeness monitor.** Install `completeness-monitor.json` in the same way. A dry run shows the scans it
  would alert for at this moment, without installing anything (`trigger_results`: one entry per trigger,
  the scan UUIDs in `agg_result_buckets`):

  ```bash
  curl -sk -u admin:SecretPassword -X POST 'https://127.0.0.1:9201/_plugins/_alerting/monitors/_execute?dryrun=true' \
    -H 'Content-Type: application/json' -d @../../deploy/monitoring/completeness-monitor.json
  ```

  After a test that loses events (agent restart), "fewer events" alerts appear for exactly the scans whose
  per-scan check (docs/operations.md, "Incomplete scan") shows fewer THOR events than `summary_emitted`, and for no other
  scan of the test. After `./lab.sh collector reingest-scan <UUID>` and a run, those alerts are `COMPLETED` at
  the monitor's next run (`GET _plugins/_alerting/monitors/alerts?monitorId=<id>`). A test without losses
  gives no alert for its scans.

## Maintainer tasks

* **New THOR fields.** Rebuild the catalog, then regenerate the template and run the tests (from `thor-cloud`):

  ```bash
  python3 -B dev/tools/build_catalog.py
  cd collector && python3 -B -m thor_cloud.schema > ../wazuh/indexer/wazuh-thor-cloud-template.json
  python3 -B -m unittest -q && python3 -B ../dev/tools/corpus_check.py
  ```

* **Rules.** After a change, run the unit tests (strict XML), `./lab.sh install cloud` and the logtest suite.
* **Another Wazuh 4.14 release.** `WAZUH_VERSION=v4.14.<n> ./lab.sh up` (a new clone: remove
  `dev/docker/wazuh-docker` first), then the whole lab sequence.

## Clean-up

```bash
./lab.sh down          # stop, keep the volumes
./lab.sh destroy       # stop and delete the lab volumes
rm -rf wazuh-docker    # the clone (not part of the repository)
```

## What the lab does not cover

* systemd: the relay container has no systemd, so the sandbox, the timer, `ExecCondition`, the credential,
  `systemctl stop` and `drain` with the real `systemctl` are checked on a real Linux host
  (`systemd-analyze security thor-cloud-collector`, one timer run with `status=ok`, a clean `systemctl stop`,
  one `drain`).
* The real THOR Cloud API: the mock implements the contract of the Elastic integration; the open API points
  are listed in the design notes.
* A Wazuh cluster and a multi-node indexer.
