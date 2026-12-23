#!/usr/bin/env bash
# contrib/pin-and-finger: password, or PIN and finger, and never one of the two.
# shellcheck source=tests/lib.sh
. "$(dirname "$0")/lib.sh"

install_package || fail "package installs"
start_stack
start_driver
allow "$VERIFY" "$ENROLL"
as alice timeout 20 fprintd-enroll -f right-index-finger >/dev/null 2>&1
echo 'alice:long password' | chpasswd
setup=/src/contrib/pin-and-finger/setup
printf '#%%PAM-1.0\nauth       include      system-auth\naccount    include      system-auth\n' >/etc/pam.d/sudo
cp /etc/pam.d/sudo /etc/pam.d/polkit-1
cp /etc/pam.d/sudo /tmp/sudo.before

refute "a short PIN is refused" bash $setup install alice <<<$'123\n123'
check "and leaves sudo alone" cmp -s /etc/pam.d/sudo /tmp/sudo.before
refute "an unknown option is refused" bash $setup install alice --desktop <<<$'2580\n2580'
check "setup works, keeping finger-only desktop prompts on request" \
	output 'Never touch' bash $setup install alice --desktop-admin-prompts=fingerprint-alone <<<$'2580\n2580'
check "desktop prompts are left alone then" cmp -s /etc/pam.d/polkit-1 /tmp/sudo.before
check "setup works with the default" bash $setup install alice <<<$'2580\n2580'
check "the PIN is not stored readably" [ "$(stat -c %a /etc/security/pin.db)$(grep -c 2580 /etc/security/pin.db)" = 6000 ]
check "sudo uses it" grep -qE '^auth\s+include\s+pin-and-finger$' /etc/pam.d/sudo
check "by default desktop prompts take the password only" grep -qE '^auth\s+include\s+password-only$' /etc/pam.d/polkit-1

# su stands in for sudo, with the same auth line.
printf '#%%PAM-1.0\nauth include %s\naccount required pam_permit.so\nsession required pam_permit.so\n' pin-and-finger >/etc/pam.d/su
login() { # TYPED [FINGER_RECORD]
	rm -f /tmp/touch
	[[ -z ${2:-} ]] || touch_finger 3 "$2"
	timeout 14 runuser -u mallory -- su alice -c 'id -un' <<<"$1" 2>/tmp/output | grep -qx alice
}
check "password alone" login 'long password'
check "PIN and the right finger" login 2580 10
refute "PIN without a finger" login 2580
refute "PIN and an unknown finger" login 2580 -1
refute "wrong PIN and the right finger" login 111111 10
refute "nothing typed and the right finger" login '' 10
kill "$driver_pid"
check "password alone without a reader" login 'long password'
for _ in 1 2 3 4; do login 111111; done
check "wrong PINs are counted" [ "$(faillock --dir /run/pin-faillock --user alice | grep -c ' V$')" -ge 5 ]
start_driver
refute "after five wrong entries the PIN is off" login 2580 10
check "but the password still works" login 'long password'

check "removal works" bash $setup remove
check "and restores sudo" cmp -s /etc/pam.d/sudo /tmp/sudo.before
check "and the desktop prompts" cmp -s /etc/pam.d/polkit-1 /tmp/sudo.before
finish
