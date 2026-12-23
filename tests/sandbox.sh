#!/usr/bin/env bash
# Boots systemd in a PID namespace and starts the shipped units with every
# restriction on. Only the sensor is simulated. Run by scripts/test in a
# microVM or a privileged container; see there.
# shellcheck source=tests/lib.sh
. "$(dirname "$0")/lib.sh"

if [[ ${1:-} != inside ]]; then
	# A login prompt would take over the console that this suite prints to.
	ln -sf /dev/null /etc/systemd/system/console-getty.service
	mountpoint -q /sys/fs/cgroup || mount -t cgroup2 none /sys/fs/cgroup
	env -i container=podman PATH=/usr/sbin:/usr/bin \
		unshare --pid --fork --mount --mount-proc /usr/lib/systemd/systemd --log-target=null \
		>/tmp/systemd.log 2>&1 &
	unshare_pid=$!
	for _ in $(seq 80); do
		sleep 0.25
		init=$(cat "/proc/$unshare_pid/task/$unshare_pid/children" 2>/dev/null)
		init=${init%% *}
		# systemd has its own /run, so look through its eyes.
		[[ -n $init && -S /proc/$init/root/run/dbus/system_bus_socket ]] && break
	done
	[[ -n ${init:-} ]] || { cat /tmp/systemd.log; exit 1; }
	status=0
	nsenter -t "$init" -p -m timeout 90 bash "$0" inside || status=$?
	# The machine only stops once nothing is left running in it.
	kill -9 "$init"
	exit $status
fi

for _ in $(seq 40); do
	[[ $(systemctl is-system-running 2>/dev/null) =~ running|degraded ]] && break
	sleep 0.5
done
check "package installs" install_package
# /src is not executable in the sandbox (NoExecPaths), so run a copy from /usr.
cp /src/tests/helpers/simulated_driver.py /usr/libexec/
mkdir -p /etc/systemd/system/validity-driver.service.d
cat >/etc/systemd/system/validity-driver.service.d/99-simulated.conf <<-'EOF'
	[Service]
	LoadCredential=
	LoadCredential=product_serial:/etc/os-release
	ExecStart=
	ExecStart=/usr/bin/python3 -P /usr/libexec/simulated_driver.py
EOF
systemctl daemon-reload
systemctl start validity-driver.socket
refute "the driver is off until needed" systemctl is-active -q validity-driver.service
check "a request starts both daemons" output "Device/0" manager GetDefaultDevice

own_namespace() { [[ $(readlink "/proc/$1/ns/$2") != "$(readlink "/proc/1/ns/$2")" ]]; }
status_is() { grep -qE "^$2:\s+$3\$" "/proc/$1/status"; }
only_loopback() { [[ $(awk -F: 'NR > 2 {print $1}' "/proc/$1/net/dev" | tr -d ' ') == lo ]]; }
for unit in validity-driver fprintd; do
	check "$unit starts in the sandbox" systemctl is-active -q $unit
	pid=$(systemctl show -p MainPID --value $unit)
	for ns in net mnt ipc; do check "$unit has its own $ns namespace" own_namespace "$pid" $ns; done
	check "$unit sees no network interface" only_loopback "$pid"
	check "$unit has no capabilities" status_is "$pid" 'Cap(Bnd|Eff|Prm)' 0000000000000000
	check "$unit has a system call filter" status_is "$pid" Seccomp 2
	check "$unit cannot gain privileges" status_is "$pid" NoNewPrivs 1
done
check "enrolling works through the sandboxed units" output enroll-completed \
	timeout 9 fprintd-enroll -f right-index-finger root
check "state directory is private" [ "$(stat -c %a /var/lib/validity-fprintd)" = 700 ]
check "state files are private" [ "$(stat -c %a /var/lib/validity-fprintd/install-id)" = 600 ]

rm -rf /etc/systemd/system/validity-driver.service.d
systemctl daemon-reload
exposure() { systemd-analyze security --no-pager "$1" 2>/dev/null | awk '/Overall exposure/ {print $(NF-2)}'; }
for unit in validity-driver.service fprintd.service; do
	score=$(exposure $unit)
	check "$unit exposure $score is at most 0.6" awk "BEGIN {exit !(\"$score\" != \"\" && $score <= 0.6)}"
done
((failures == 0)) || journalctl -b --no-pager -u validity-driver -u fprintd | tail -40
finish
