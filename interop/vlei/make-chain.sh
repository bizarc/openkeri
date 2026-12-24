#!/usr/bin/env bash
# Makes a vLEI credential chain with GLEIF's own tooling, then revokes two of its links, one
# after the other, and writes what a verifier is handed at each point.
#
#   interop/vlei/make-chain.sh QVI_SOFTWARE VLEI OUT
#
#   QVI_SOFTWARE  a checkout of https://github.com/GLEIF-IT/qvi-software
#   VLEI          a checkout of https://github.com/WebOfTrust/vLEI (the published schemas)
#   OUT           a directory to make: the streams, summary.json and the logs
#
# `kli` (gleif-keri), `vLEI-server` (vlei) and `jq` are on the path. The functions that make the
# identifiers and the credentials are GLEIF's, from qvi-workflow/kli_only/vlei-workflow.sh, which
# is read whole except for its last line, the call that starts it. README.md in this directory
# says what is made, and what differs from GLEIF's own run.

set -euo pipefail

qvi_software="$(cd "$1" && pwd)"
vlei="$(cd "$2" && pwd)"
mkdir -p "$3"
out="$(cd "$3" && pwd)"

# GLEIF's script writes beside itself, so it runs in a copy. keripy keeps its keystores in
# /usr/local/var/keri where it may write there, and otherwise in the home directory.
work="$out/work"
rm -rf "$work"
mkdir -p "$work/scripts/keri/cf/main" "$out/logs"
cp -R "$qvi_software/qvi-workflow/kli_only/." "$work/"
cp "$qvi_software"/qvi-workflow/keria_kli/config/witnesses/*.json "$work/scripts/keri/cf/main/"
mkdir -p "$work/acdc-info/temp-data"
cd "$work"
if [ "$(tail -n 1 vlei-workflow.sh)" != main_flow ]; then
  echo "GLEIF's vlei-workflow.sh no longer ends by calling main_flow" >&2
  exit 1
fi
sed '$d' vlei-workflow.sh > functions.sh
# GLEIF's rules files hold one digest over three different texts, and it is the digest of none of
# them. keripy issues what it is given. The files are given their own digests here.
for rules in acdc-info/rules/*.json; do kli saidify --file "$rules"; done

servers=()
stop() {
  for pid in "${servers[@]:-}"; do
    [ -z "$pid" ] || kill "$pid" 2>/dev/null || true
  done
}
trap stop EXIT

answers() { # URL
  for _ in $(seq 1 60); do
    if curl -sf -o /dev/null "$1"; then return 0; fi
    sleep 1
  done
  echo "nothing answers at $1" >&2
  tail -n 40 "$out"/logs/*.log >&2
  exit 1
}

# keripy's six demonstration witnesses, and GLEIF's schema server over the published schemas.
kli witness demo > "$out/logs/witnesses.log" 2>&1 &
servers+=($!)
vLEI-server -s "$vlei/schema/acdc" -c "$vlei/samples/acdc" -o "$vlei/samples/oobis" \
  > "$out/logs/schemas.log" 2>&1 &
servers+=($!)
# GLEIF's script waits for every job of the shell in places, and these two do not end.
disown -a
answers http://127.0.0.1:5642/oobi/BBilc4-L3tFUnfM_wJr4S4OJanAv_VmF_dJNN6vkf2Ha/controller
answers http://127.0.0.1:7723/oobi/EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao

# GLEIF's script does not check each command, so it runs without -e and -u, and what each part
# must leave behind is checked here after it.
set +eu +o pipefail
set -- # it reads the arguments as its own
source ./functions.sh

# No command waits for another party longer than this.
limit="$(command -v timeout || command -v gtimeout || true)"
kli() {
  if [ -n "$limit" ]; then
    "$limit" 180 kli "$@"
  else
    command kli "$@"
  fi
}

fail() {
  echo "make-chain: $*" >&2
  exit 1
}

part() { echo; echo "==== $* ($(($(date +%s) - START_TIME)) s)"; }

is_said() { [[ "$1" =~ ^E[A-Za-z0-9_-]{43}$ ]]; }

prefix_of() { # NAME PASSCODE ALIAS
  local pre
  pre="$(kli status --name "$1" --passcode "$2" --alias "$3" | awk '/Identifier:/ {print $2}')"
  is_said "$pre" || fail "$1 holds no identifier $3"
  echo "$pre"
}

issued() { # NAME PASSCODE ALIAS SCHEMA: the one credential of a schema an issuer issued
  local said
  said="$(kli vc list --name "$1" --passcode "$2" --alias "$3" --issued --said --schema "$4" | grep -E '^E[A-Za-z0-9_-]{43}$')"
  is_said "$said" || fail "$3 issued '$said' of $4, and one credential was expected"
  echo "$said"
}

introduce() { # NAME PASSCODE ALIAS PREFIX
  kli oobi resolve --name "$1" --passcode "$2" --oobi-alias "$3" \
    --oobi "$WIT_HOST/oobi/$4/witness/$WAN_PRE" || fail "$1 does not resolve $3"
}

finished() { # MESSAGE PID...: each of these jobs, which work on separate keystores, succeeded
  local message="$1" pid
  shift
  for pid in "$@"; do wait "$pid" || fail "$message"; done
}

introduce_to_all() { # ALIAS PREFIX PARTY...
  local alias="$1" pre="$2" party passcode pids=()
  shift 2
  for party in "$@"; do
    passcode="${party}_PASSCODE"
    introduce "${!party}" "${!passcode}" "$alias" "$pre" &
    pids+=($!)
  done
  finished "$alias is not introduced to all" "${pids[@]}"
}

# The Sally verifier is not run. GLEIF's introductions name it, so the name is given to a witness.
SALLY_OOBI="$WIT_HOST/oobi/$WAN_PRE/controller"

part "The members' identifiers"
create_aids
for party in GAR1 GAR2 QAR1 QAR2 LAR1 LAR2 PERSON; do
  pre="${party}_PRE"
  curl -sf -o /dev/null "$WIT_HOST/oobi/${!pre}/witness/$WAN_PRE" \
    || fail "the witness does not hold ${!party}"
done

# GLEIF's script starts at the GLEIF External Delegated AID (GEDA). The root above it is made here
# with the same functions, its members in the place the GEDA's have in GLEIF's script.
ROOT1=root-gar-1 ROOT2=root-gar-2 ROOT_NAME=gleif-root
ROOT1_PASSCODE="$(kli passcode generate)" ROOT2_PASSCODE="$(kli passcode generate)"
create_temp_icp_cfg
create_keystore_and_aid "$ROOT1" "$(kli salt)" "$ROOT1_PASSCODE" "$CONFIG_DIR" "$INIT_CFG" "$temp_icp_config"
create_keystore_and_aid "$ROOT2" "$(kli salt)" "$ROOT2_PASSCODE" "$CONFIG_DIR" "$INIT_CFG" "$temp_icp_config"
rm "$temp_icp_config"
ROOT1_PRE="$(prefix_of "$ROOT1" "$ROOT1_PASSCODE" "$ROOT1")" || exit 1
ROOT2_PRE="$(prefix_of "$ROOT2" "$ROOT2_PASSCODE" "$ROOT2")" || exit 1

part "Introductions"
resolve_oobis
introduce_to_all "$ROOT1" "$ROOT1_PRE" ROOT2 GAR1 GAR2
introduce_to_all "$ROOT2" "$ROOT2_PRE" ROOT1 GAR1 GAR2
introduce_to_all "$GAR1" "$GAR1_PRE" ROOT1 ROOT2
introduce_to_all "$GAR2" "$GAR2_PRE" ROOT1 ROOT2

part "The GLEIF root, a group of two"
(
  GAR1="$ROOT1" GAR1_PRE="$ROOT1_PRE" GAR1_PASSCODE="$ROOT1_PASSCODE"
  GAR2="$ROOT2" GAR2_PRE="$ROOT2_PRE" GAR2_PASSCODE="$ROOT2_PASSCODE"
  GEDA_NAME="$ROOT_NAME"
  create_geda_multisig
) || fail "the root is not made"
ROOT_PRE="$(prefix_of "$ROOT1" "$ROOT1_PASSCODE" "$ROOT_NAME")" || exit 1
# Whoever holds a delegate's log needs its delegator's.
introduce_to_all "$ROOT_NAME" "$ROOT_PRE" GAR1 GAR2 QAR1 QAR2 LAR1 LAR2 PERSON

part "The GLEIF External Delegated AID, delegated by the root"
(
  QAR1="$GAR1" QAR1_PRE="$GAR1_PRE" QAR1_PASSCODE="$GAR1_PASSCODE"
  QAR2="$GAR2" QAR2_PRE="$GAR2_PRE" QAR2_PASSCODE="$GAR2_PASSCODE"
  QVI_NAME="$GEDA_NAME"
  GAR1="$ROOT1" GAR1_PRE="$ROOT1_PRE" GAR1_PASSCODE="$ROOT1_PASSCODE"
  GAR2="$ROOT2" GAR2_PRE="$ROOT2_PRE" GAR2_PASSCODE="$ROOT2_PASSCODE"
  GEDA_NAME="$ROOT_NAME" GEDA_PRE="$ROOT_PRE"
  create_qvi_multisig
) || fail "the GEDA is not made"
GEDA_PRE="$(prefix_of "$GAR1" "$GAR1_PASSCODE" "$GEDA_NAME")" || exit 1

# From here the order is that of GLEIF's main_flow, without the presentations to Sally.
part "The qualified vLEI issuer (QVI), delegated by the GEDA, and its rotation"
resolve_geda_oobi
introduce_to_all "$GEDA_NAME" "$GEDA_PRE" LAR1 LAR2 PERSON
create_qvi_multisig
QVI_PRE="$(prefix_of "$QAR1" "$QAR1_PASSCODE" "$QVI_NAME")" || exit 1
qvi_rotate
resolve_qvi_oobi

part "The QVI credential"
create_geda_reg
qvi_credential
qvi_said="$(issued "$GAR1" "$GAR1_PASSCODE" "$GEDA_NAME" "$QVI_SCHEMA")" || exit 1

part "The legal entity (LE) credential"
create_le_multisig
LE_MS_PRE="$(prefix_of "$LAR1" "$LAR1_PASSCODE" "$LE_MS_NAME")" || exit 1
qars_resolve_le_oobi
create_qvi_reg
le_credential
le_said="$(issued "$QAR1" "$QAR1_PASSCODE" "$QVI_NAME" "$LE_SCHEMA")" || exit 1

# GLEIF's checks for a grant already made count the grants before it, and expect the ECR's two
# before the OOR's two. (Its main_flow runs them the other way, and then grants no ECR.)
part "The engagement context role (ECR), its authorization first"
create_le_reg
prepare_le_edge
ecr_auth_and_ecr_cred
ecr_auth_said="$(issued "$LAR1" "$LAR1_PASSCODE" "$LE_MS_NAME" "$ECR_AUTH_SCHEMA")" || exit 1
ecr_said="$(issued "$QAR1" "$QAR1_PASSCODE" "$QVI_NAME" "$ECR_SCHEMA")" || exit 1

part "The official organizational role (OOR), its authorization first"
oor_auth_and_oor_cred
oor_auth_said="$(issued "$LAR1" "$LAR1_PASSCODE" "$LE_MS_NAME" "$OOR_AUTH_SCHEMA")" || exit 1
oor_said="$(issued "$QAR1" "$QAR1_PASSCODE" "$QVI_NAME" "$OOR_SCHEMA")" || exit 1

export_credential() { # NAME PASSCODE ALIAS SAID FILE
  kli vc export --name "$1" --passcode "$2" --alias "$3" --said "$4" --full > "$out/$5" \
    && [ -s "$out/$5" ] || fail "$1 does not export $4"
}

part "What the person holds: each role credential with every link above it"
kli export --name "$ROOT1" --passcode "$ROOT1_PASSCODE" --alias "$ROOT_NAME" > "$out/root.cesr" \
  && [ -s "$out/root.cesr" ] || fail "the root's log is not exported"
export_credential "$PERSON" "$PERSON_PASSCODE" "$PERSON" "$oor_said" oor.cesr
export_credential "$PERSON" "$PERSON_PASSCODE" "$PERSON" "$ecr_said" ecr.cesr

part "The QVI revokes the legal entity's credential"
(
  GAR1="$QAR1" GAR1_PASSCODE="$QAR1_PASSCODE" GAR2="$QAR2" GAR2_PASSCODE="$QAR2_PASSCODE"
  GEDA_NAME="$QVI_NAME" GEDA_REGISTRY="$QVI_REGISTRY" QVI_SCHEMA="$LE_SCHEMA"
  PID_LIST=""
  revoke_qvi_credential
)
export_credential "$QAR1" "$QAR1_PASSCODE" "$QVI_NAME" "$le_said" le-revoked.cesr

part "The GEDA revokes the QVI's credential"
PID_LIST=""
revoke_qvi_credential
export_credential "$GAR1" "$GAR1_PASSCODE" "$GEDA_NAME" "$qvi_said" qvi-revoked.cesr

mkdir -p "$out/schemas"
cp "$vlei"/schema/acdc/*.json "$out/schemas/"
jq -n \
  --arg root "$ROOT_PRE" --arg geda "$GEDA_PRE" --arg qvi "$QVI_PRE" --arg le "$LE_MS_PRE" \
  --arg person "$PERSON_PRE" --arg qvi_said "$qvi_said" --arg le_said "$le_said" \
  --arg oor_auth "$oor_auth_said" --arg oor "$oor_said" \
  --arg ecr_auth "$ecr_auth_said" --arg ecr "$ecr_said" \
  '{ identifiers: { root: $root, geda: $geda, qvi: $qvi, le: $le, person: $person },
     credentials: { qvi: $qvi_said, le: $le_said, oor_auth: $oor_auth, oor: $oor,
                    ecr_auth: $ecr_auth, ecr: $ecr } }' > "$out/summary.json"
part "Done"
cat "$out/summary.json"
