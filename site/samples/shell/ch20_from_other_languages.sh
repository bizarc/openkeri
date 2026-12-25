# OPENKERI names a clone of the repository, with the library for C built in it:
#   cargo build -p openkeri-c

# A C program of one call: the operation and its arguments, then the answer.
cat > call.c <<'EOF'
#include "openkeri.h"
#include <stdio.h>
int main(int argc, char **argv) {
    if (argc != 3) return 2;
    const char *answer = openkeri_call(argv[1], argv[2]);
    puts(answer);
    openkeri_free(answer);
    return 0;
}
EOF

cc call.c -I $OPENKERI/openkeri-c/include -L $OPENKERI/target/debug -lopenkeri_c -Wl,-rpath,$OPENKERI/target/debug -o call

# The first key from a salt. The salt is fixed, so that each language gets the same keys.
./call keep.key '{"salt":"0AAwMTIzNDU2Nzg5YWJjZGVm"}'

# The digest of the key after it.
./call keep.key '{"salt":"0AAwMTIzNDU2Nzg5YWJjZGVm","ridx":1}'

./call key '{"seed":"AGzvnaG3t4OeF8hV92mT39EqQQPLQ6hZfzUa4up6w-C7"}'

# The inception, from the first key and that digest. Its `pre` is the identifier.
./call incept '{"keys":["DGmgKHghVH8Tj2mU_VUlk2eN5GeE5t2k50QGN28QSFAQ"],"next":["EBYMB3cArmSuNnKBSbLhay1w_DE9Svk3o7pJwV6rwyMI"]}' | tr ',' '\n' | grep '"pre"'

# A refusal is an answer too.
./call incept '{"keys":[]}'

# Python. The package is not published yet. This puts its source and the
# library in one directory, as `python -m pip install` of the package does.
cp -r $OPENKERI/packages/python/src/openkeri .
cp $OPENKERI/target/debug/libopenkeri_c.[sd][oy]* openkeri

cat > make.py <<'EOF'
import openkeri
salt = "0AAwMTIzNDU2Nzg5YWJjZGVm"
first = openkeri.call("keep.key", salt=salt)
after = openkeri.call("keep.key", salt=salt, ridx=1)
digest = openkeri.call("key", seed=after["seed"])["digest"]
inception = openkeri.call("incept", keys=[first["key"]], next=[digest])
print("identifier", inception["pre"])
try:
    openkeri.call("incept", keys=[])
except openkeri.OpenkeriError as refused:
    print("refused:", refused)
# A party keeps state: here, a verifier that takes the inception in.
signature = openkeri.call("sign", seed=first["seed"], text=inception["event"], index=0)
signed = openkeri.call("message", event=inception["event"], signatures=[signature["signature"]])
with openkeri.Party() as party:
    party.call("take", stream=signed["message"])
    print("the verifier holds it at sn", party.call("state", pre=inception["pre"])["identifier"]["sn"])
EOF

python3 make.py
