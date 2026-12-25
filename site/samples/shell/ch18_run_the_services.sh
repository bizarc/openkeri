# The witness's key. `openkeri-serve key witness.key` makes one at random.
# This one is fixed so that the page shows the same identifiers each time.
printf 'AAsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsL\n' > witness.key
chmod 600 witness.key

cat > witness.json <<'EOF'
{
  "store": "witness.redb",
  "key": "witness.key",
  "http": "127.0.0.1:5642",
  "urls": ["http://127.0.0.1:5642/"],
  "metrics": "127.0.0.1:5643"
}
EOF

# Start the witness. It runs until it is stopped.
openkeri-serve witness witness.json > witness.log 2>&1 &
WITNESS_PID=$!

# hidden
for _ in $(seq 100); do openkeri-serve health witness.json > /dev/null 2>&1 && break; sleep 0.1; done

cat witness.log

openkeri-serve health witness.json && echo "healthy"

WITNESS=BGa-fjMsekUzMr2dCn99sFX1xe8aBq2mbZizn7aBDEc6

# A controller, as in chapter 17.
export OPENKERI_STORE=controller.redb
printf '0123456789abcdefghijk\n' > passcode
export OPENKERI_PASSCODE_FILE=passcode
openkeri keeper new --salt 0AAwMTIzNDU2Nzg5YWJjZGVm > /dev/null

# The witness's introduction: where it is, signed by it.
openkeri oobi resolve http://127.0.0.1:5642/oobi/$WITNESS/controller

# An identifier that names the witness. The event goes to it in the same command.
openkeri id new alice --witness $WITNESS --toad 1

ALICE=EKgrpm1NO4um56mRPqRxPT_cordk_-5t2BIlCE858a82

# The witness's counters.
curl -s http://127.0.0.1:5643/metrics | grep -e '^openkeri_logs' -e '^openkeri_events_accepted_total.*key'

# Stop the witness, and start it again from its store.
kill -TERM $WITNESS_PID
wait $WITNESS_PID
tail -n 1 witness.log

openkeri-serve witness witness.json > witness.log 2>&1 &
WITNESS_PID=$!

# hidden
for _ in $(seq 100); do openkeri-serve health witness.json > /dev/null 2>&1 && break; sleep 0.1; done

# It still holds the inception, so it signs the rotation that follows it.
openkeri id rotate alice

# A backup of the witness's store, taken while the witness runs.
openkeri-serve backup witness.json witness.backup

# A watcher that follows the identifier, by the introduction its witness gives.
printf 'AAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM\n' > watcher.key
chmod 600 watcher.key

cat > watcher.json <<EOF
{
  "store": "watcher.redb",
  "key": "watcher.key",
  "http": "127.0.0.1:5652",
  "urls": ["http://127.0.0.1:5652/"],
  "watch": ["http://127.0.0.1:5642/oobi/$ALICE/witness/$WITNESS"],
  "every": 1
}
EOF

openkeri-serve watcher watcher.json > watcher.log 2>&1 &

# hidden
for _ in $(seq 100); do openkeri-serve health watcher.json > /dev/null 2>&1 && break; sleep 0.1; done

cat watcher.log

WATCHER=BAtROtm0kkAVygkC7QeQRNOsXb7CMG8GlIwQ2o62458t

openkeri oobi resolve http://127.0.0.1:5652/oobi/$WATCHER/controller

# hidden
for _ in $(seq 100); do openkeri watcher ask alice --watcher $WATCHER 2> /dev/null | grep -q agree && break; sleep 0.2; done

# The watcher fetched the log on its first round. It holds what the controller holds.
openkeri watcher ask alice --watcher $WATCHER

# It holds no evidence of two versions of an event.
curl -s -o /dev/null -w '%{http_code}\n' "http://127.0.0.1:5652/duplicity?pre=$ALICE"
