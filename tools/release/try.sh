#!/usr/bin/env bash
# Tries what a release holds, together: the command line from its archive makes an identifier
# with the witness from the image, the witness's container is thrown away and another is started
# on its volume, and the identifier rotates with it. The counters are read by Prometheus's own
# checker.
#
#   tools/release/try.sh <image> <archive of openkeri-cli>
set -euo pipefail
image="$1" archive="$2"

work="$(mktemp -d)"
name="openkeri-try-$$"
clean() {
  docker rm --force "${name}" > /dev/null 2>&1 || true
  docker volume rm --force "${name}" > /dev/null 2>&1 || true
  rm -rf "${work}"
}
trap clean EXIT
fail() {
  echo "$1" >&2
  docker logs "${name}" >&2 || true
  exit 1
}

tar -xzf "${archive}" -C "${work}" --strip-components 1
cat > "${work}/config.json" <<'JSON'
{
  "store": "witness.redb",
  "key": "witness.key",
  "http": "0.0.0.0:5642",
  "metrics": "0.0.0.0:9642",
  "urls": ["http://127.0.0.1:15642/"]
}
JSON
chmod 755 "${work}"
chmod 644 "${work}/config.json"
data=(--volume "${name}:/data" --volume "${work}/config.json:/data/config.json:ro")

start() {
  docker run --detach --name "${name}" "${data[@]}" \
    --publish 127.0.0.1:15642:5642 --publish 127.0.0.1:19642:9642 \
    --health-interval 1s --health-start-period 1s \
    "${image}" witness config.json > /dev/null
  for _ in $(seq 60); do
    [[ "$(docker inspect --format '{{.State.Health.Status}}' "${name}")" == healthy ]] && return
    sleep 1
  done
  fail "the witness did not turn healthy"
}
openkeri() { "${work}/openkeri" --store "${work}/controller.redb" "$@"; }
# The outcome of a command that makes an event: accepted once the witness's receipt is held.
accepted() {
  local outcome
  outcome="$(openkeri "$@" --json | tee /dev/stderr | jq -r .outcome)"
  [[ "${outcome}" == accepted ]] || fail "'$1 $2' ended as '${outcome}'"
}

docker volume create "${name}" > /dev/null
witness="$(docker run --rm "${data[@]}" "${image}" key witness.key)"
start
openkeri keeper new --no-passcode
openkeri oobi resolve "http://127.0.0.1:15642/oobi/${witness}/controller" --alias wit
accepted id new alice --witness wit

# Another container on the same volume holds what the first one did.
docker stop --time 20 "${name}" > /dev/null
docker rm "${name}" > /dev/null
start
accepted id rotate alice

metrics="$(curl --silent --fail http://127.0.0.1:19642/metrics)"
echo "${metrics}"
grep -qxF 'openkeri_events_accepted_total{service="witness",log="key"} 2' <<< "${metrics}" \
  || fail "the counters do not show both events"
docker run --rm --interactive --entrypoint promtool prom/prometheus:v3.0.0 check metrics <<< "${metrics}"
echo "the released command line and image work together"
