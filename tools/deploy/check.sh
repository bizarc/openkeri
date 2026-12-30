#!/usr/bin/env bash
# Runs the two deployments of openkeri-serve/deploy as openkeri-serve/README.md gives them: a
# witness under Docker Compose, and a witness under systemd. Each starts, turns healthy, is
# backed up while it runs, lists its store and its escrow, and stops with its store closed.
# It needs Docker with Compose, systemd and sudo, as a CI runner has, and an image:
#
#   tools/image/check.sh openkeri-serve:check && tools/deploy/check.sh openkeri-serve:check
#
# It makes a user and files under /etc and /var/lib, and removes them: run it on a machine
# that is thrown away.
set -euo pipefail
cd "$(dirname "$0")/../.."
image="${1:-openkeri-serve:check}"
serve=/usr/local/bin/openkeri-serve
work="$(mktemp -d)"

fail() {
  echo "$1" >&2
  exit 1
}

# Whether a line of what a command printed starts with the given text. The command ends before
# the search starts: a search that stops at the first match, on a pipe, would close the pipe
# on a command that still has lines to print, and the command would then fail.
prints() {
  local wanted="$1" printed
  shift
  printed="$("$@")" || return 1
  grep -q "^${wanted}" <<< "${printed}"
}

healthy() {
  local status
  status="$(curl --silent --max-time 10 --output /dev/null --write-out '%{http_code}' "$1")" || true
  [[ "${status}" == 204 ]] || fail "$1 answered with '${status}'"
}

# ---- Docker Compose ----

export OPENKERI_IMAGE="${image}"
compose=(docker compose --file openkeri-serve/deploy/compose/compose.yaml)
clean_compose() {
  "${compose[@]}" down --volumes --timeout 20 > /dev/null 2>&1 || true
}
trap 'clean_compose; rm -rf "${work}"' EXIT

"${compose[@]}" run --rm witness key witness.key > "${work}/identifier"
[[ -s "${work}/identifier" ]] || fail "compose: no identifier was printed"
"${compose[@]}" up --detach --wait --wait-timeout 180 \
  || { "${compose[@]}" logs >&2; fail "compose: the witness did not turn healthy"; }
healthy http://127.0.0.1:5642/health
prints openkeri_store_commits curl --silent --fail --max-time 10 http://127.0.0.1:9642/metrics \
  || fail "compose: the counters have no openkeri_store_commits"
"${compose[@]}" exec -T witness "${serve}" backup config.json /data/witness.backup
"${compose[@]}" cp witness:/data/witness.backup "${work}/witness.backup"
[[ -s "${work}/witness.backup" ]] || fail "compose: the backup is empty"
prints commits "${compose[@]}" exec -T witness "${serve}" store config.json \
  || fail "compose: the store was not listed"
prints '0 waiting messages' "${compose[@]}" exec -T witness "${serve}" escrow config.json \
  || fail "compose: the escrow was not listed"
container="$("${compose[@]}" ps --quiet witness)"
"${compose[@]}" stop --timeout 30 > /dev/null
code="$(docker inspect --format '{{.State.ExitCode}}' "${container}")"
[[ "${code}" == 0 ]] || fail "compose: the witness ended with the status ${code} when it was stopped"
clean_compose
echo "compose: healthy, backed up while it ran, listed, stopped cleanly"

# ---- systemd ----

units=(openkeri-witness.service openkeri-witness-backup.service openkeri-witness-backup.timer)
clean_systemd() {
  sudo systemctl disable --now "${units[@]}" > /dev/null 2>&1 || true
  for unit in "${units[@]}"; do sudo rm -f "/etc/systemd/system/${unit}"; done
  sudo systemctl daemon-reload || true
  sudo rm -rf /etc/openkeri /var/lib/openkeri "${serve}"
  sudo userdel openkeri > /dev/null 2>&1 || true
}
trap 'clean_compose; clean_systemd; rm -rf "${work}"' EXIT

# The binary of the image, in place of the one a release has.
from="$(docker create "${image}")"
docker cp "${from}:${serve}" "${work}/openkeri-serve" > /dev/null
docker rm "${from}" > /dev/null
sudo install -m 0755 "${work}/openkeri-serve" "${serve}"

deploy=openkeri-serve/deploy/systemd
sudo useradd --system --home-dir /var/lib/openkeri --shell /usr/sbin/nologin openkeri
sudo install -d -o openkeri -g openkeri -m 0700 /var/lib/openkeri
sudo install -d -m 0755 /etc/openkeri
sudo install -m 0644 "${deploy}/witness.json" /etc/openkeri/witness.json
sudo -u openkeri "${serve}" key /var/lib/openkeri/witness.key > "${work}/identifier"
[[ -s "${work}/identifier" ]] || fail "systemd: no identifier was printed"
for unit in "${units[@]}"; do
  sudo install -m 0644 "${deploy}/${unit}" "/etc/systemd/system/${unit}"
done
sudo systemctl daemon-reload
# What systemd finds wrong with these units. Its findings on the machine's other units are not
# this check's.
found="$(sudo systemd-analyze verify "${units[@]/#//etc/systemd/system/}" 2>&1 || true)"
if grep -q 'openkeri-witness' <<< "${found}"; then
  fail "systemd: ${found}"
fi
sudo systemctl enable --now openkeri-witness.service openkeri-witness-backup.timer

log() {
  sudo journalctl --unit 'openkeri-witness*' --no-pager --lines 50 >&2 || true
}
up=no
for _ in $(seq 30); do
  if sudo -u openkeri "${serve}" health /etc/openkeri/witness.json > /dev/null 2>&1; then
    up=yes
    break
  fi
  sleep 1
done
[[ "${up}" == yes ]] || { log; fail "systemd: the witness did not turn healthy"; }
healthy http://127.0.0.1:5642/health
sudo systemctl start openkeri-witness-backup.service || { log; fail "systemd: the backup failed"; }
sudo test -s /var/lib/openkeri/witness.backup || fail "systemd: the backup is empty"
prints commits sudo -u openkeri "${serve}" store /etc/openkeri/witness.json \
  || fail "systemd: the store was not listed"
prints '0 waiting messages' sudo -u openkeri "${serve}" escrow /etc/openkeri/witness.json \
  || fail "systemd: the escrow was not listed"
sudo systemctl is-active --quiet openkeri-witness-backup.timer || fail "systemd: the timer is not active"
sudo systemctl reload openkeri-witness.service
sleep 1
sudo systemctl is-active --quiet openkeri-witness.service || { log; fail "systemd: the witness ended on a reload"; }
sudo systemctl stop openkeri-witness.service
result="$(systemctl show --property Result --value openkeri-witness.service)"
[[ "${result}" == success ]] || { log; fail "systemd: the witness stopped with the result '${result}'"; }
sudo test ! -e /var/lib/openkeri/witness.redb.control || fail "systemd: the socket was left behind"
echo "systemd: healthy, backed up while it ran, listed, stopped cleanly"
