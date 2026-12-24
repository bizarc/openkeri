#!/usr/bin/env bash
# Verifies the chain make-chain.sh wrote with this crate's command line, whole and then with
# each link revoked.
#
#   interop/vlei/check-chain.sh OPENKERI CHAIN
#
#   OPENKERI  the binary of openkeri-cli
#   CHAIN     the directory make-chain.sh wrote

set -euo pipefail

cli="$1"
chain="$2"
stores="$(mktemp -d)"
trap 'rm -rf "$stores"' EXIT

links="qvi le oor_auth oor ecr_auth ecr"
said() { jq -er --arg name "$1" '.credentials[$name]' "$chain/summary.json"; }

take_chain() { # STORE: the schemas, the root's log, and what the person holds
  export OPENKERI_STORE="$stores/$1.redb"
  for schema in "$chain"/schemas/*.json; do "$cli" schema add "$schema" > /dev/null; done
  "$cli" log import "$chain/root.cesr" > /dev/null
  "$cli" credential import "$chain/oor.cesr" > /dev/null
  "$cli" credential import "$chain/ecr.cesr" > /dev/null
}

expect() { # LINK true|false
  local answer
  answer="$("$cli" credential verify "$(said "$1")" --json || true)"
  jq -e --argjson ok "$2" 'if $ok then .ok and .report.ok
    else (.ok | not) and (.. | strings | select(contains("is revoked"))) end' \
    <<< "$answer" > /dev/null || { echo "$1: ok $2 was expected: $answer" >&2; exit 1; }
  echo "$1: $([ "$2" = true ] && echo verifies || echo refused, for the revocation)"
}

echo "== The chain"
take_chain whole
for link in $links; do expect "$link" true; done

echo "== The chain, held to the issuer of its first credential"
identifier() { jq -er --arg name "$1" '.identifiers[$name]' "$chain/summary.json"; }
for link in $links; do
  "$cli" credential verify "$(said "$link")" --trust "$(identifier geda)" > /dev/null
  if "$cli" credential verify "$(said "$link")" --trust "$(identifier person)" > /dev/null 2>&1; then
    echo "$link: verified under an issuer that is not the chain's" >&2; exit 1
  fi
  echo "$link: verifies under the GEDA alone"
done

# LINK RULE [OPTION...]: the first rule that fails, or "none" for a valid vLEI.
vlei() {
  local link="$1" rule="$2" answer
  shift 2
  answer="$("$cli" vlei verify "$(said "$link")" --root "$(identifier root)" --json "$@" || true)"
  jq -se --arg rule "$rule" '.[0] | (.first_failure.rule // "none") == $rule
    and .ok == ($rule == "none")' <<< "$answer" > /dev/null \
    || { echo "$link: $rule was expected: $answer" >&2; exit 1; }
  echo "$link: $([ "$rule" = none ] && echo a valid vLEI || echo "refused by the rule $rule")"
}

echo "== The chain, held to the rules of the vLEI"
for link in $links; do
  vlei "$link" none --external "$(identifier geda)" --report-key-rules
done
# GLEIF's script makes test identifiers with one witness.
vlei oor gleif-witnesses --external "$(identifier geda)"
vlei oor external-issuer --external "$(identifier qvi)" --report-key-rules

echo "== The legal entity's credential revoked"
take_chain le
"$cli" credential import "$chain/le-revoked.cesr" > /dev/null
expect qvi true
for link in le oor_auth oor ecr_auth ecr; do
  expect "$link" false
  vlei "$link" not-revoked --external "$(identifier geda)" --report-key-rules
done

echo "== The QVI's credential revoked"
take_chain qvi
"$cli" credential import "$chain/qvi-revoked.cesr" > /dev/null
for link in $links; do expect "$link" false; done
