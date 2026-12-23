#!/usr/bin/env bash
# Who may do what, through Fedora's own fprintd tools and PAM module.
# shellcheck source=tests/lib.sh
. "$(dirname "$0")/lib.sh"

check "package installs" install_package
start_stack
check "no driver means no device" output 'no devices' manager GetDefaultDevice

# The bypass this project exists to close: whoever registers as the reader
# decides whether a finger matches, sudo included. Nobody can register now.
start_driver
check "the driver is found through its socket" output 'Device/0' manager GetDefaultDevice
check "a user cannot register a fake reader" output 'unknown' register_as mallory
check "nor can root" output 'unknown' register_as root
check "raw sensor commands are gone" output 'unknown' \
	as mallory busctl --system call net.reactivated.Fprint $DEVICE net.reactivated.Fprint.Device RunCmd s 01
check "a user cannot open the driver socket" output 'PermissionError' connect_as mallory
check "the driver is not on D-Bus" [ "$(busctl --system list --no-legend | awk -v p="$driver_pid" '$2 == p' | wc -l)" = 0 ]
runs_as() { [[ $(stat -c %U "/proc/$1") == "$2" ]]; }
check "the driver runs as its own user" runs_as "$driver_pid" validity-driver
check "the front end runs as its own user" runs_as "$front_pid" validity-fprintd

allow "$VERIFY"
check "enrolling needs authorization" output 'denied|not auth' \
	as alice timeout 10 fprintd-enroll -f right-index-finger
allow "$VERIFY" "$ENROLL"
check "enrolling works once authorized" output enroll-completed \
	as alice timeout 20 fprintd-enroll -f right-index-finger
check "the print is listed" output right-index as alice fprintd-list alice
check "a user cannot verify as someone else" output 'denied|not auth' as mallory fprintd-verify alice

check "the right finger matches" verifies alice 10 verify-match
check "an unknown finger does not" verifies alice -1 verify-no-match
check "another user's finger does not" verifies alice 11 verify-no-match
as alice timeout 1 fprintd-verify >/dev/null 2>&1
sleep 0.5
check "verifying works after an interrupted attempt" verifies alice 10 verify-match

# Only the fingerprint module can say yes here.
cat >/etc/pam.d/su <<-'EOF'
	#%PAM-1.0
	auth     sufficient pam_fprintd.so
	auth     required   pam_deny.so
	account  required   pam_permit.so
	session  required   pam_permit.so
EOF
pam_login() { timeout 20 runuser -u mallory -- su alice -c 'id -un' 2>/dev/null | grep -qx alice; }
touch_finger 2 10
check "PAM accepts the right finger" pam_login
rm -f /tmp/touch
(for _ in 1 2 3 4; do sleep 2; echo 11 >/tmp/touch; done) &
wrong=$!
refute "PAM refuses the wrong finger" pam_login
wait $wrong
rm -f /tmp/touch

as alice fprintd-delete alice >/dev/null 2>&1
check "deleting removes the print" output 'no fingers' as alice fprintd-list alice

kill "$driver_pid"
sleep 1
check "a stopped driver means no device" output 'no devices' manager GetDefaultDevice

removed() {
	dnf -y -q --disablerepo='*' remove validity-fprintd >/tmp/output 2>&1
	[[ ! -e /usr/lib/systemd/system/fprintd.service.d ]] && rpm -q fprintd >/dev/null
}
check "removal restores Fedora's fprintd" removed
finish
