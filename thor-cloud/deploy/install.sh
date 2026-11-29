#!/bin/sh
# THOR Cloud -> Wazuh collector: installer for the collector host (Linux, run as root).
#
#   ./install.sh                 install or update the collector, its systemd units and directories
#   ./install.sh --no-systemd    the same without systemd units (containers, the lab)
#
# Idempotent; prints every change. It never overwrites /etc/thor-cloud/collector.ini, never stores the API
# key and never enables the timer: the README describes the next steps.
set -eu

NO_SYSTEMD=0
[ "${1:-}" = "--no-systemd" ] && NO_SYSTEMD=1
[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }

SRC="$(cd "$(dirname "$0")/.." && pwd)"
PREFIX=/usr/local/libexec/thor-cloud
ETC=/etc/thor-cloud
USER_NAME=thor-cloud
say() { printf '  - %s\n' "$*"; }

# The collector runs as "/usr/bin/python3 -ISB" (OS Python, standard library only).
[ -x /usr/bin/python3 ] && /usr/bin/python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' \
  || { echo "/usr/bin/python3 >= 3.9 is required" >&2; exit 1; }

echo "THOR Cloud collector installation from ${SRC}"
if ! getent group "$USER_NAME" >/dev/null 2>&1; then
  groupadd --system "$USER_NAME" && say "group $USER_NAME created"
fi
if ! id "$USER_NAME" >/dev/null 2>&1; then
  useradd --system --gid "$USER_NAME" --no-create-home --home-dir /nonexistent \
          --shell /sbin/nologin "$USER_NAME" && say "user $USER_NAME created"
fi

install -d -m 0755 -o root -g root "$PREFIX" "$PREFIX/thor_cloud"
for f in "$SRC"/collector/thor_cloud/*.py; do
  install -m 0644 -o root -g root "$f" "$PREFIX/thor_cloud/"
done
install -m 0755 -o root -g root "$SRC/collector/thor-cloud-collector" "$PREFIX/"
install -m 0755 -o root -g root "$SRC/deploy/spool-helper" "$PREFIX/"
install -m 0755 -o root -g root "$SRC/deploy/agent-connected" "$PREFIX/"
install -m 0755 -o root -g root "$SRC/deploy/drain" "$PREFIX/"
say "collector and root helpers installed in $PREFIX (root:root, read-only for $USER_NAME)"

install -d -m 0750 -o root -g "$USER_NAME" "$ETC"
if [ ! -e "$ETC/collector.ini" ]; then
  install -m 0640 -o root -g "$USER_NAME" "$SRC/deploy/collector.ini.example" "$ETC/collector.ini"
  say "configuration created: $ETC/collector.ini"
else
  say "configuration kept: $ETC/collector.ini"
fi

install -d -m 0755 -o root -g root /var/lib/thor-cloud
install -d -m 0700 -o "$USER_NAME" -g "$USER_NAME" /var/lib/thor-cloud/state
"$PREFIX/spool-helper"
say "spool prepared: /var/lib/thor-cloud/spool (root-owned, daily files pre-created)"

if [ "$NO_SYSTEMD" -eq 0 ]; then
  install -m 0644 -o root -g root "$SRC/deploy/systemd/thor-cloud-collector.service" /etc/systemd/system/
  install -m 0644 -o root -g root "$SRC/deploy/systemd/thor-cloud-collector.timer" /etc/systemd/system/
  systemctl daemon-reload
  say "systemd units installed (the timer is not enabled)"
fi

echo
echo "Done. First installation: continue with step 5 of the README (configure the Wazuh agent of this host)."
echo "Upgrade: continue with \"Upgrade\" in docs/operations.md (step 5 is not repeated)."
