#!/usr/bin/env bash
# THOR Cloud -> Wazuh lab helper (development and testing only).
#
# Uses the OFFICIAL Wazuh single-node Docker deployment (documentation.wazuh.com, "Wazuh Docker deployment")
# pinned to WAZUH_VERSION, plus the THOR Cloud overlay in compose.lab.yml.
#
#   ./lab.sh up            clone wazuh-docker (if missing), generate certificates (if missing), start the stack
#   ./lab.sh status        container status
#   ./lab.sh down          stop the stack (volumes are kept)
#   ./lab.sh destroy       stop the stack and DELETE all lab volumes (asks for confirmation)
#   ./lab.sh install cloud install the THOR Cloud ruleset into the manager, test it, restart the manager
#   ./lab.sh template      install the index template overlay into the lab indexer
#   ./lab.sh relay-setup   install the collector on the relay (production installer, lab configuration)
#   ./lab.sh collector init --since 30d | run | check | status | reingest-scan UUID
#                          run the collector on the relay as user thor-cloud ("run" first runs the
#                          unit's agent check and spool helper, like systemd)
#   ./lab.sh spool-helper  run the root spool helper on the relay
#   ./lab.sh drain         run the root drain helper on the relay (a lab stand-in replaces systemctl)
#   ./lab.sh compose ...   run any docker compose command with the lab files
set -euo pipefail

WAZUH_VERSION="${WAZUH_VERSION:-v4.14.11}"
export WAZUH_AGENT_TAG="${WAZUH_VERSION#v}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export THOR_CLOUD_ROOT="$(cd "${HERE}/../.." && pwd)"
export THOR_REPORTS_DIR="${THOR_REPORTS_DIR:-${HOME}/Documents/nextron_thor_working_docs/logs}"
export LAB_THOR_CLOUD_KEY="${LAB_THOR_CLOUD_KEY:-lab-only-api-key}"
UPSTREAM="${HERE}/wazuh-docker"
SINGLE_NODE="${UPSTREAM}/single-node"
PROJECT="thorwz"

compose() {
  docker compose -p "${PROJECT}" \
    -f "${SINGLE_NODE}/docker-compose.yml" \
    -f "${HERE}/compose.lab.yml" \
    "$@"
}

ensure_upstream() {
  if [[ ! -d "${SINGLE_NODE}" ]]; then
    git clone --depth 1 -b "${WAZUH_VERSION}" https://github.com/wazuh/wazuh-docker.git "${UPSTREAM}"
  fi
  if [[ ! -f "${SINGLE_NODE}/config/wazuh_indexer_ssl_certs/root-ca.pem" ]]; then
    (cd "${SINGLE_NODE}" && docker compose -p "${PROJECT}" -f generate-indexer-certs.yml run --rm generator)
  fi
}

MANAGER="${PROJECT}-wazuh.manager-1"
RELAY="${PROJECT}-thor-cloud-relay-1"
# Lab stand-in for systemd's $CREDENTIALS_DIRECTORY (the relay container has no systemd).
CREDS=/etc/thor-cloud/lab-credentials
LAB_INDEXER_AUTH="${LAB_INDEXER_AUTH:-admin:SecretPassword}"

# Install the collector on the relay with the production installer (no systemd in the container) and
# point it at the mock API. Lab-only settings: plain HTTP to the mock, the key in a lab credentials directory.
relay_setup() {
  docker exec "${RELAY}" sh /opt/thor-cloud-src/deploy/install.sh --no-systemd
  docker exec "${RELAY}" sh -c "
    set -e
    install -d -m 0700 -o thor-cloud -g thor-cloud ${CREDS}
    printf '%s\n' '${LAB_THOR_CLOUD_KEY}' > ${CREDS}/thor_cloud_api_key
    chown thor-cloud:thor-cloud ${CREDS}/thor_cloud_api_key
    chmod 0400 ${CREDS}/thor_cloud_api_key
    printf '%s\n' '[thor_cloud]' 'url = http://thor-cloud-mock:8080/api' 'allow_insecure_http = true' \
      > /etc/thor-cloud/collector.ini
    chown root:thor-cloud /etc/thor-cloud/collector.ini
    chmod 0640 /etc/thor-cloud/collector.ini"
  echo "Relay ready. A new spool file is used 5 minutes after it was created (the agent registers it first):"
  echo "  ./lab.sh collector init --since 30d     and 5 minutes later:     ./lab.sh collector run"
}

# The production command of the README, run on the manager (Filebeat's CA and the indexer address).
install_template() {
  docker exec "${MANAGER}" curl -sS --fail --cacert /etc/ssl/root-ca.pem -u "${LAB_INDEXER_AUTH}" \
    -X PUT "https://wazuh.indexer:9200/_template/wazuh-thor-cloud" -H 'Content-Type: application/json' \
    -d @/opt/thor-cloud/wazuh/indexer/wazuh-thor-cloud-template.json
  echo
}

# Install the THOR Cloud ruleset (thor-cloud/wazuh: "cloud") into the manager, validate it and restart the manager.
install_rulesets() {
  # wazuh-analysisd -t does not reject every structural XML error (observed on 4.14.11), so the
  # THOR Cloud files are checked with a strict XML parser first (wrapped, because Wazuh files have
  # several top-level elements).
  python3 - "${THOR_CLOUD_ROOT}/wazuh" <<'PY'
import pathlib, sys, xml.dom.minidom
for f in sorted(pathlib.Path(sys.argv[1]).rglob("*.xml")):
    xml.dom.minidom.parseString("<root>" + f.read_text(encoding="utf-8") + "</root>")
    print("strict XML OK:", f.name)
PY
  docker exec "${MANAGER}" sh -c 'rm -f /var/ossec/etc/decoders/thor_*.xml /var/ossec/etc/rules/thor_*.xml'
  for p in "$@"; do
    case "${p}" in
      cloud)
        docker exec "${MANAGER}" sh -c 'cp /opt/thor-cloud/wazuh/decoders/thor_cloud_decoders.xml /var/ossec/etc/decoders/ &&
                                         cp /opt/thor-cloud/wazuh/rules/thor_cloud_rules.xml /var/ossec/etc/rules/' ;;
      *) echo "unknown ruleset: ${p}" >&2; exit 2 ;;
    esac
  done
  docker exec "${MANAGER}" sh -c 'chown wazuh:wazuh /var/ossec/etc/decoders/thor_*.xml /var/ossec/etc/rules/thor_*.xml 2>/dev/null;
                                   chmod 660 /var/ossec/etc/decoders/thor_*.xml /var/ossec/etc/rules/thor_*.xml 2>/dev/null;
                                   ls -1 /var/ossec/etc/decoders /var/ossec/etc/rules'
  if ! docker exec "${MANAGER}" /var/ossec/bin/wazuh-analysisd -t; then
    echo "ruleset/config test FAILED: the manager is not restarted" >&2
    exit 1
  fi
  echo "ruleset/config test: OK"
  docker exec "${MANAGER}" /var/ossec/bin/wazuh-control restart >/dev/null && echo "manager restarted"
}

case "${1:-}" in
  up)      ensure_upstream; compose up -d; compose ps ;;
  install) shift; install_rulesets "$@" ;;
  template) install_template ;;
  relay-setup) relay_setup ;;
  collector) shift
    if [[ "${1:-}" == "run" ]]; then          # like the systemd unit: ExecCondition, ExecStartPre, ExecStart
      if ! docker exec "${RELAY}" /usr/local/libexec/thor-cloud/agent-connected; then
        echo "run skipped: the Wazuh agent is not connected, more than 5,000 events wait in its buffer, or its state file shows no buffer number or is older than 60 seconds"
        exit 0
      fi
      docker exec "${RELAY}" /usr/local/libexec/thor-cloud/spool-helper
    fi
    docker exec -u thor-cloud -e CREDENTIALS_DIRECTORY="${CREDS}" "${RELAY}" \
      /usr/local/libexec/thor-cloud/thor-cloud-collector "$@" ;;
  spool-helper) docker exec "${RELAY}" /usr/local/libexec/thor-cloud/spool-helper ;;
  drain)   docker exec -e PATH=/opt/thor-cloud-src/dev/docker/relay/bin:/usr/sbin:/usr/bin:/sbin:/bin "${RELAY}" \
             /usr/local/libexec/thor-cloud/drain ;;
  down)    compose down ;;
  destroy) read -r -p "Delete ALL lab volumes of project ${PROJECT}? [y/N] " a; [[ "${a}" == "y" ]] && compose down -v ;;
  status)  compose ps ;;
  compose) shift; compose "$@" ;;
  *) sed -n '2,19p' "$0"; exit 1 ;;
esac
