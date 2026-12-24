# shellcheck shell=bash disable=SC2034
# Shared by the suites. Each suite runs as root in its own throwaway container
# or microVM, so it may change the system freely.

failures=0
pass() { echo "PASS $1"; }
fail() {
	echo "FAIL $1"
	failures=$((failures + 1))
	tail -n 20 /tmp/fprintd.log /tmp/driver.log /tmp/output 2>/dev/null || true
}
# check DESCRIPTION COMMAND...    passes when the command succeeds
check() { local what=$1; shift; if "$@"; then pass "$what"; else fail "$what"; fi; }
# refute DESCRIPTION COMMAND...   passes when the command fails
refute() { local what=$1; shift; if "$@"; then fail "$what"; else pass "$what"; fi; }
finish() { echo "$failures failed"; [[ $failures == 0 ]]; }

# output PATTERN COMMAND...   runs the command, succeeds if its output matches
output() { local pattern=$1; shift; "$@" >/tmp/output 2>&1; grep -qiE "$pattern" /tmp/output; }
as() { local user=$1; shift; runuser -u "$user" -- "$@"; }

install_package() {
	dnf -y -q --disablerepo='*' install /src/dist/validity-fprintd-[0-9]*.rpm >/tmp/output 2>&1
}

readonly MANAGER=/net/reactivated/Fprint/Manager
readonly DEVICE=/net/reactivated/Fprint/Device/0
readonly SOCKET=/run/validity-fprintd/driver.sock
manager() { busctl --system call net.reactivated.Fprint $MANAGER net.reactivated.Fprint.Manager "$@"; }
register_as() { as "$1" busctl --system call net.reactivated.Fprint $MANAGER \
	net.reactivated.Fprint.Manager RegisterDevice o /io/github/uunicorn/Fprint/Device; }
connect_as() { as "$1" python3 -c 'import socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET); s.connect(sys.argv[1])' "$SOCKET"; }

# What the stand-in polkit answers yes to.
readonly VERIFY=io.github.franticplant.validity-fprintd.verify
readonly ENROLL=io.github.franticplant.validity-fprintd.enroll
allow() { echo "$*" >/tmp/polkit-allow; }

# Puts a finger on the simulated sensor after a delay: touch_finger DELAY USER_RECORD
# The first enrolled user is record 10; -1 is a finger the sensor does not know.
touch_finger() { rm -f /tmp/touch; (sleep "$1"; echo "$2" >/tmp/touch) & }
verify_result() { # USER RECORD
	touch_finger 1 "$2"
	timeout 10 runuser -u "$1" -- fprintd-verify >/tmp/output 2>&1
	grep -o 'verify-[a-z-]* (done)' /tmp/output | tail -1
}
verifies() { [[ $(verify_result "$1" "$2") == "$3 (done)" ]]; }

# Prefix that applies the rule behind systemd's MemoryDenyWriteExecute=. An array,
# not a function, so that $! is the program itself and can be killed.
readonly wx=(python3 /src/tests/helpers/deny_wx.py)

start_driver() {
	"${wx[@]}" python3 /src/tests/helpers/activate.py >/tmp/driver.log 2>&1 &
	driver_pid=$!
	sleep 2
}

# A bus with the real front end, Fedora's real clients and a stand-in polkit.
start_stack() {
	useradd alice
	useradd mallory
	mkdir -p /run/dbus
	install -d -m700 -o validity-driver /var/lib/validity-fprintd
	chmod 0777 /tmp # the driver's user must be able to remove /tmp/touch
	dbus-uuidgen --ensure
	# There is no systemd here, so the bus itself starts the daemon.
	sed -i 's/^SystemdService.*//; s#^Exec=.*#Exec=/bin/false#' \
		/usr/share/dbus-1/system-services/net.reactivated.Fprint.service
	rm -f /usr/share/dbus-1/system-services/org.freedesktop.PolicyKit1.service
	cat >/etc/dbus-1/system.d/zz-test-polkit.conf <<-'EOF'
		<busconfig>
		  <policy user="root"><allow own="org.freedesktop.PolicyKit1"/></policy>
		  <policy context="default"><allow send_destination="org.freedesktop.PolicyKit1"/></policy>
		</busconfig>
	EOF
	dbus-daemon --system --fork
	python3 /src/tests/helpers/fake_polkit.py &
	sleep 1
	"${wx[@]}" setpriv --reuid validity-fprintd --regid validity-fprintd --clear-groups \
		/usr/libexec/validity-fprintd >/tmp/fprintd.log 2>&1 &
	front_pid=$!
	# A request before it is on the bus would reach /bin/false instead.
	for _ in {1..100}; do
		busctl --system call org.freedesktop.DBus / org.freedesktop.DBus NameHasOwner s \
			net.reactivated.Fprint 2>/dev/null | grep -q true && return
		sleep 0.1
	done
	echo "the front end did not start" >&2
}
