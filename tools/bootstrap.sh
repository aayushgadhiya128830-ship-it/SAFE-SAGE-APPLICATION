#!/bin/bash
# Rebuilds the verification toolchain (JDK 17, android.jar, compile stubs). Safe to re-run.
set -e
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
which javac >/dev/null 2>&1 || { apt-get install -y -q openjdk-17-jdk-headless >/dev/null 2>&1 || { apt-get update -q >/dev/null 2>&1; apt-get install -y -q openjdk-17-jdk-headless >/dev/null 2>&1; }; }
mkdir -p /home/claude/tools
[ -s /home/claude/tools/android33.jar ] || curl -sL -m 180 -o /home/claude/tools/android33.jar https://raw.githubusercontent.com/Sable/android-platforms/master/android-33/android.jar
python3 "$ROOT/tools/verify/make_stubs.py"
javap -cp /home/claude/tools/android33.jar 'android.R$attr' | grep -oE " [a-zA-Z0-9_]+;" | tr -d ' ;' | sort -u > "$ROOT/tools/verify/android_attrs.txt"
echo "bootstrap done. Run: python3 $ROOT/tools/verify/check.py && python3 $ROOT/tools/verify/ids.py && bash $ROOT/tools/verify/run_unit_tests.sh"
