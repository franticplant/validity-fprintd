#!/usr/bin/env bash
# Everything that reads messages from a less trusted side, fed bad ones.
# shellcheck source=tests/lib.sh
. "$(dirname "$0")/lib.sh"

install_package || fail "package installs"
run() { timeout 50 python3 -sPB /src/tests/helpers/fuzz.py "$1" >/tmp/output 2>&1; }
for group in replies socket tls; do
	check "$group" run $group
	cat /tmp/output
done
finish
