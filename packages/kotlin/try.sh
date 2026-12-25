#!/usr/bin/env bash
# Uses openkeri from a project of its own, as another project does: from the local Maven
# repository, or from Maven Central with `central`.
#
#   packages/kotlin/try.sh [central]
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
version="$(sed -n 's/^ *version = "\(.*\)"$/\1/p' build.gradle.kts)"
from="mavenLocal()"
[[ "${1:-}" != central ]] || from=""
work="$(mktemp -d "${TMPDIR:-/tmp}/openkeri-try.XXXXXX")"
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/src/main/java"
echo 'rootProject.name = "try"' > "$work/settings.gradle.kts"
cat > "$work/build.gradle.kts" <<END
plugins { application }
repositories { $from; mavenCentral() }
dependencies { implementation("io.github.bizarc:openkeri:$version") }
application { mainClass = "Try" }
END
# In Java, which has to work too.
cat > "$work/src/main/java/Try.java" <<'END'
import io.github.bizarc.openkeri.OpenKeri;
import io.github.bizarc.openkeri.Party;

public class Try {
    public static void main(String[] args) {
        System.out.println(OpenKeri.getLibraryVersion() + " " + OpenKeri.call("salt.new").containsKey("salt"));
        try (Party party = new Party()) {
            System.out.println(party.call("export").containsKey("records"));
        }
    }
}
END
gradle -q -p "$work" run | tee "$work/out"
grep -q ' true$' "$work/out" && grep -qx true "$work/out"
