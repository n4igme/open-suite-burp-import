#!/usr/bin/env bash
# Builds the extension jar. Needs an Open Suite jar to compile against, because
# the tool contract (opensuite.core.ToolModule, SuiteContext) lives in it.
#
#   SUITE_JAR=/path/to/opensuite.jar ./build.sh
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
SUITE_JAR="${SUITE_JAR:-$HOME/Project/open-suite/dist/opensuite.jar}"
export JAVA_HOME="${JAVA_HOME:-/opt/homebrew/opt/openjdk@25}"
export PATH="$JAVA_HOME/bin:$PATH"

[ -f "$SUITE_JAR" ] || { echo "no suite jar at $SUITE_JAR (set SUITE_JAR)" >&2; exit 1; }

cd "$here"
rm -rf build dist
mkdir -p build/classes dist

javac -Xlint:all -Werror -d build/classes -cp "$SUITE_JAR" $(find src -name '*.java')
cp -R src/META-INF build/classes/

cat > build/manifest.mf <<'EOF'
Extension-Name: burp-import
Implementation-Title: Burp project import
Implementation-Version: 1.0.0
Implementation-Vendor: n4igme
EOF

jar --create --file dist/burp-import.jar --manifest build/manifest.mf -C build/classes .
echo "built dist/burp-import.jar"
