#!/usr/bin/env bash
# Pushes the images that were tried, one for each kind of machine, as one image with its version
# and `latest` as tags. Then it reads back what the registry holds and runs it.
#
#   tools/release/push-image.sh <image> <version> <directory>
#
# The directory holds image-amd64.tar.gz and image-arm64.tar.gz. It pushes wherever <image>
# says, so the release workflow rehearses it against a registry of its own on a pull request.
set -euo pipefail
image="$1" version="$2" from="$3"

for arch in amd64 arm64; do
  gunzip --stdout "${from}/image-${arch}.tar.gz" | docker load
  docker tag "openkeri-serve:${arch}" "${image}:${version}-${arch}"
  docker push "${image}:${version}-${arch}"
done
docker buildx imagetools create --tag "${image}:${version}" --tag "${image}:latest" \
  "${image}:${version}-amd64" "${image}:${version}-arm64"

for tag in "${version}" latest; do
  machines="$(docker buildx imagetools inspect --raw "${image}:${tag}" \
    | jq -r '[.manifests[].platform | "\(.os)/\(.architecture)"] | sort | join(" ")')"
  if [[ "${machines}" != "linux/amd64 linux/arm64" ]]; then
    echo "${image}:${tag} is for '${machines}'" >&2
    exit 1
  fi
done
docker image rm --force "${image}:${version}-amd64" "${image}:${version}-arm64" > /dev/null
docker pull --quiet "${image}:${version}"
identifier="$(docker run --rm --tmpfs /tmp:mode=1777 "${image}:${version}" key /tmp/try.key)"
[[ "${identifier}" == B* ]] || { echo "the pulled image gave '${identifier}'" >&2; exit 1; }
echo "${image}:${version} is for linux/amd64 and linux/arm64, and runs"
