#!/usr/bin/env bash
# An exit rotation, and a real KERI wallet that takes the identifier over from it.
#
#   interop/exit/check.sh keripy     keripy's keystore and `kli`
#   interop/exit/check.sh signify    Signify-TS with KERIA (interop/signify/take-over.mjs)
#
# README.md beside this file lists the flow. Settings, from the environment:
#   OPENKERI      this crate's command line (target/debug/openkeri)
#   WITNESS_URL   a running witness of this crate's
#   WITNESS_ID    its identifier
#   WORK          a directory of its own for the run, which must not exist yet
#   PYTHON        for keripy: a Python that has keripy, whose `kli` is on the PATH (python3)
#   KERIA_URL, KERIA_BOOT   for signify: a running KERIA
set -euo pipefail

wallet="${1:?keripy or signify}"
here="$(cd "$(dirname "$0")" && pwd)"
cli="${OPENKERI:-$here/../../target/debug/openkeri}"
at="${WITNESS_URL%/}"
wit="$WITNESS_ID"
work="$WORK"
mkdir "$work"

# The identifier: this crate's witness, and two next keys of which either one rotates alone, a
# passkey's and a recovery code's. An interaction follows, so the exit is not the second event.
secret() { python3 -c 'import base64, os; print(base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip("="))'; }
export OPENKERI_STORE="$work/controller.redb"
"$cli" keeper new --no-passcode --tier test
"$cli" oobi resolve "$at/oobi/$wit/controller" --alias witness
secret > "$work/code"
secret > "$work/passkey"
recovery="$("$cli" recovery key --code-file "$work/code" --json | jq -r .digest)"
passkey="$("$cli" key derive --secret-file "$work/passkey" --json | jq -r .digest)"
pre="$("$cli" id new sam --witness witness --toad 1 --next-digest "$passkey" \
  --next-digest "$recovery" --next-threshold 1 --json | jq -r .pre)"
"$cli" id interact sam --data '{"d":"before the exit"}'

case "$wallet" in
  keripy)
    # A name of its own for each run: keripy keeps its stores in one place on the machine.
    name="openkeri-exit-$$"
    kli init --name "$name" --nopasscode --salt "$(kli salt)"
    kli oobi resolve --name "$name" --oobi-alias witness --oobi "$at/oobi/$wit/controller"
    "${PYTHON:-python3}" "$here/keripy-wallet.py" next "$name" | tail -n 1 > "$work/wallet.json"
    "$cli" recovery rotate sam --code-file "$work/code" --next "$(jq -r .next "$work/wallet.json")" \
      --wait 20 --json > "$work/exit.json"
    jq -e '.outcome == "accepted" and .sn == 2 and .receipts.witnessed' "$work/exit.json"
    kli oobi resolve --name "$name" --oobi-alias before --oobi "$at/oobi/$pre/witness/$wit"
    "${PYTHON:-python3}" "$here/keripy-wallet.py" adopt "$name" \
      "$(jq -r .label "$work/wallet.json")" "$pre" mine
    kli rotate --name "$name" --alias mine
    kli interact --name "$name" --alias mine --data '{"d":"the wallet controls the identifier"}'
    kli status --name "$name" --alias mine | tee "$work/status"
    grep -Eq "^Seq No:[[:space:]]+4$" "$work/status"
    key="$(awk '$1 == "1." { print $2; exit }' "$work/status")"
    ;;
  signify)
    WITNESS_URL="$at" OPENKERI="$cli" ALIAS=sam CODE_FILE="$work/code" OUT="$work/wallet.json" \
      node "$here/../signify/take-over.mjs"
    key="$(jq -r .key "$work/wallet.json")"
    ;;
  *)
    echo "keripy or signify, not $wallet"
    exit 2
    ;;
esac

# A store that knows nothing of the exit takes the log from the witness, and holds the wallet's
# rotation and interaction, with the wallet's key alone and the witness's receipt of each.
export OPENKERI_STORE="$work/verifier.redb"
"$cli" keeper new --no-passcode --tier test
"$cli" oobi resolve "$at/oobi/$pre/witness/$wit" --alias sam
"$cli" id show sam --json | tee "$work/held.json" | jq -e --arg pre "$pre" --arg key "$key" \
  '.pre == $pre and .sn == 4 and .keys == [$key]
   and [.events[].type] == ["icp", "ixn", "rot", "rot", "ixn"]'
for sn in 0 1 2 3 4; do
  curl -sf "$at/receipts?pre=$pre&sn=$sn" | grep -q '"t":"rct"'
done

# The way out is closed behind the wallet: the recovery code no longer rotates the identifier.
if "$cli" recovery rotate sam --code-file "$work/code" --next "$recovery" > "$work/again" 2>&1; then
  echo "the recovery code still rotates the identifier"
  exit 1
fi
cat "$work/again"
grep -q "not one of the next keys" "$work/again"
echo "$wallet controls $pre"
