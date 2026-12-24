#!/usr/bin/env bash
# Builds the image and tries it: each of the five services starts in it, turns healthy by the
# image's own health check, answers GET /health from outside, and closes its store when it is
# stopped. It publishes nothing.
#
#   tools/image/check.sh [tag]
set -euo pipefail
cd "$(dirname "$0")/../.."
image="${1:-openkeri-serve:check}"

rust="$(tr -d '[:space:]' < tools/repeatable/rust-version)"
if ! grep -qx "ARG RUST=${rust}" Dockerfile; then
  echo "the Dockerfile does not build with Rust ${rust}, as tools/repeatable/rust-version has it" >&2
  exit 1
fi
# Without the record of the build that some versions of Docker add as an image of its own, for the
# machine "unknown", so that a release is for the machines it names and no other.
docker build --provenance=false --tag "${image}" .

work="$(mktemp -d)"
name="openkeri-image-check-$$"
clean() {
  docker rm --force "${name}" > /dev/null 2>&1 || true
  docker volume rm --force "${name}" > /dev/null 2>&1 || true
  rm -rf "${work}"
}
trap clean EXIT

user="$(docker image inspect --format '{{.Config.User}}' "${image}")"
if [[ "${user}" != 65532 && "${user}" != nonroot && "${user}" != 65532:65532 ]]; then
  echo "the image runs as '${user}'" >&2
  exit 1
fi

# A service that needs no key or no ledger leaves the setting alone.
cat > "${work}/config.json" <<'JSON'
{
  "store": "state.redb",
  "key": "service.key",
  "ledger": "ledger.jsonl",
  "http": "0.0.0.0:5642",
  "metrics": "0.0.0.0:9642"
}
JSON
chmod 755 "${work}"
chmod 644 "${work}/config.json"
data=(--volume "${name}:/data" --volume "${work}/config.json:/data/config.json:ro")

fail() {
  echo "$1" >&2
  docker logs "${name}" >&2 || true
  docker inspect --format '{{json .State}}' "${name}" >&2 || true
  exit 1
}

for service in witness watcher registrar observer ledger; do
  clean_volume="$(docker volume create "${name}")"
  docker run --rm "${data[@]}" "${image}" key service.key > /dev/null
  # With nothing running there, the health check says so.
  if docker run --rm "${data[@]}" "${image}" health config.json > /dev/null 2>&1; then
    fail "the health check passed with no ${service} running"
  fi
  # The image's own health check, asked more often.
  docker run --detach --name "${name}" "${data[@]}" --read-only \
    --publish 127.0.0.1::5642 --publish 127.0.0.1::9642 \
    --health-interval 1s --health-start-period 1s \
    "${image}" "${service}" config.json > /dev/null
  state=starting
  for _ in $(seq 60); do
    state="$(docker inspect --format '{{.State.Health.Status}}' "${name}")"
    [[ "${state}" == healthy ]] && break
    sleep 1
  done
  [[ "${state}" == healthy ]] || fail "the ${service} did not turn healthy: ${state}"
  for port in 5642 9642; do
    address="$(docker port "${name}" "${port}/tcp" | head -n 1)"
    status="$(curl --silent --max-time 10 --output /dev/null --write-out '%{http_code}' "http://${address}/health")" || true
    [[ "${status}" == 204 ]] || fail "the ${service} answered /health on ${port} with '${status}'"
  done
  docker stop --time 20 "${name}" > /dev/null
  code="$(docker inspect --format '{{.State.ExitCode}}' "${name}")"
  [[ "${code}" == 0 ]] || fail "the ${service} ended with the status ${code} when it was stopped"
  docker rm "${name}" > /dev/null
  docker volume rm "${clean_volume}" > /dev/null
  echo "${service}: healthy, answers /health, stops cleanly"
done
echo "${image}: $(docker image inspect --format '{{.Size}}' "${image}" | awk '{printf "%.0f MB", $1 / 1000000}')"
