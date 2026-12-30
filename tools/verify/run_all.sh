#!/bin/bash
# One command: every check that can run without Gradle, a device or the Firebase emulator. Exit code 0 only if all pass.
cd "$(dirname "$0")/../.." || exit 1
set -o pipefail; R=0; step() { echo; echo "=== $1 ==="; shift; "$@" 2>&1 | grep -v JAVA_TOOL; [ "${PIPESTATUS[0]}" -eq 0 ] || { echo "!!! FAILED: $*"; R=1; }; }
[ -d tools/verify/stubs ] || bash tools/bootstrap.sh >/dev/null 2>&1
step "compile both apps + unit-test sources (javac, Java 8, real android.jar, SDK stubs)" python3 tools/verify/check.py
step "view ids used in code exist in their layouts" python3 tools/verify/ids.py
step "app unit tests (JVM)" bash tools/verify/run_unit_tests.sh
step "proxy tests" node backend/tests/worker.test.mjs
step "App Check tests" node backend/tests/appcheck.test.mjs
step "Firestore rules: scenario suite on the model" node tools/rules-model/run_model.mjs
step "Firestore rules: mutation test of the scenario suite" node tools/rules-model/mutate.mjs
step "Firestore rules vs fields the code writes (drift)" python3 tools/rules-model/extract_writes.py
step "composite-index check" python3 tools/verify/check_indexes.py
step "security configuration (manifest, backup, network, secrets, logging)" python3 tools/verify/check_manifest.py
echo; [ $R -eq 0 ] && echo "ALL CHECKS PASSED" || echo "SOME CHECKS FAILED"; exit $R
