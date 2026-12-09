#!/usr/bin/env bash
# Builds the jar, then runs the selftest against the suite jar it was built
# against: the reader on a synthetic project, the import into a real
# SuiteContext, and the jar loaded by Open Suite's own ExtensionLoader.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
SUITE_JAR="${SUITE_JAR:-$HOME/Project/open-suite/dist/opensuite.jar}"
export JAVA_HOME="${JAVA_HOME:-/opt/homebrew/opt/openjdk@25}"
export PATH="$JAVA_HOME/bin:$PATH"

cd "$here"
./build.sh

rm -rf build-tests && mkdir -p build-tests
javac -d build-tests -cp "$SUITE_JAR:build/classes" $(find test -name '*.java')

java -Djava.awt.headless=true -cp "$SUITE_JAR:build/classes:build-tests" \
     n4igme.opensuite.burpimport.test.Selftest "$here/dist/burp-import.jar"
