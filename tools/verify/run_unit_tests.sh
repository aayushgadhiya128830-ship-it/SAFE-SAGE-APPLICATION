#!/bin/bash
set -o pipefail      # without this the exit status of `java` is hidden by the grep after it (false green)
# Compiles (via check.py) then runs every unit test of the user app on the JVM.
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"; B="${SS_BUILD:-/tmp/ss_build}"
javac -cp "$B/user/out:/home/claude/tools/android33.jar" -d "$B/user/out" "$ROOT/tools/verify/RunTests.java" 2>&1 | grep -v JAVA_TOOL
java -cp "$B/user/out:$ROOT/Safe_Sage/SS User/app/src/test/resources" RunTests "$B/user/out" 2>&1 | grep -v JAVA_TOOL
