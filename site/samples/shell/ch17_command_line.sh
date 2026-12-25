# The store file, and the passcode that seals its keeper.
export OPENKERI_STORE=controller.redb
printf '0123456789abcdefghijk\n' > passcode
export OPENKERI_PASSCODE_FILE=passcode

# A keeper. The salt is fixed here so that the page shows the same keys each time.
openkeri keeper new --salt 0AAwMTIzNDU2Nzg5YWJjZGVm

# An identifier, by an alias.
openkeri id new alice

# Rotate its keys, then anchor a digest in its log.
openkeri id rotate alice

openkeri id interact alice --data '[{"d":"EAtcm1XZeUrmIv8mIiw5xdXOJ_0IFpIRLbKFU71sTXf1"}]'

openkeri id show alice

openkeri keeper show

# Give the log out as a stream.
openkeri log export alice --out alice.cesr

openkeri stream annotate alice.cesr | head -n 12

# A verifier has a store of its own, with no keeper and no passcode.
unset OPENKERI_PASSCODE_FILE
openkeri --store verifier.redb log import alice.cesr

openkeri --store verifier.redb id list

# One character of the stream is changed. The import is refused.
sed 's/"s":"1"/"s":"3"/' alice.cesr > altered.cesr
openkeri --store other.redb log import altered.cesr || echo "exit status $?"

# The same answer as JSON, for a script.
openkeri --store verifier.redb --json id list
