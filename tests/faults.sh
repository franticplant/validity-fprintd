#!/usr/bin/env bash
# What happens when something goes wrong half way.
# shellcheck source=tests/lib.sh
. "$(dirname "$0")/lib.sh"

install_package || fail "package installs"
touch /tmp/old-prints # the simulator starts with a print stored by upstream's driver
start_stack
start_driver
allow "$VERIFY" "$ENROLL"
id_file=/var/lib/validity-fprintd/install-id

check "a print from an earlier install does not count" output 'no fingers' as alice fprintd-list alice
check "earlier prints are reported" grep -q 'another installation' /tmp/driver.log
check "the installation id is random" grep -qvE '1111111111' $id_file

touch /tmp/late-cancel
as alice timeout 3 fprintd-enroll -f right-index-finger >/dev/null 2>&1
rm /tmp/late-cancel
check "a cancelled enrollment leaves no print" output 'no fingers' as alice fprintd-list alice
check "enrolling still works" output enroll-completed as alice timeout 9 fprintd-enroll -f right-index-finger

touch /tmp/broken-sensor
check "a dead sensor session ends the scan" output 'verify-disconnected \(done\)' \
	as alice timeout 9 fprintd-verify
sleep 1
refute "and the driver exits, for systemd to restart" kill -0 "$driver_pid"
rm /tmp/broken-sensor /tmp/old-prints

before=$(<$id_file)
start_driver
check "the installation id survives a restart" [ "$before" = "$(<$id_file)" ]
as alice timeout 9 fprintd-enroll -f left-thumb >/dev/null 2>&1

(sleep 1; kill -9 "$driver_pid") &
started=$SECONDS
check "a driver crash is reported to the client" output verify-disconnected \
	as alice timeout 15 fprintd-verify
check "without waiting for a timeout" [ $((SECONDS - started)) -lt 5 ]

start_driver
as alice timeout 9 fprintd-enroll -f left-thumb >/dev/null 2>&1
touch /tmp/malformed
check "a reply that makes no sense ends the scan" output 'verify-disconnected \(done\)' \
	as alice timeout 9 fprintd-verify
sleep 1
refute "and the session with the sensor" kill -0 "$driver_pid"
rm /tmp/malformed
finish
