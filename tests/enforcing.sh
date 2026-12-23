#!/usr/bin/env bash
# Runs the shipped units in a virtual machine that enforces the SELinux policy.
# Only the sensor is simulated. A virtual USB tablet stands in for the device
# node, to test that the driver may open its own device and no other.
# shellcheck source=tests/lib.sh
. "$(dirname "$0")/lib.sh"

check "SELinux is enforcing" [ "$(getenforce)" = Enforcing ]
check "package installs" install_package
labelled() { [[ $(stat -c %C "$1") == *":$2:s0" ]]; }
check "driver program is labelled" labelled /usr/libexec/validity-driver validity_driver_exec_t
check "front end program is labelled" labelled /usr/libexec/validity-fprintd validity_fprintd_exec_t

# The real rule, with the tablet's IDs in place of the sensor's.
sed 's/138a/0627/; s/0097/0001/' /usr/lib/udev/rules.d/70-validity-sensor.rules >/etc/udev/rules.d/71-tablet.rules
udevadm control --reload
udevadm trigger --settle --subsystem-match=usb
device=$(readlink -f /dev/validity-sensor)
check "udev labels the sensor" labelled "$device" validity_sensor_t
check "udev gives the sensor to the driver" [ "$(stat -c '%U %a' "$device")" = "validity-driver 600" ]

# The program file must keep its label: it is the domain's only entry point.
cp /usr/libexec/validity-driver /usr/libexec/validity-driver.shipped
cat /src/tests/helpers/simulated_driver.py >/usr/libexec/validity-driver
sed -i '1i #!/usr/bin/python3 -P' /usr/libexec/validity-driver
sed -i "s#'/usr/libexec/validity-driver'#'/usr/libexec/validity-driver.shipped'#" /usr/libexec/validity-driver
mkdir -p /etc/systemd/system/validity-driver.service.d
printf '[Service]\nLoadCredential=\nLoadCredential=product_serial:/sys/class/dmi/id/product_serial\n' \
	>/etc/systemd/system/validity-driver.service.d/99-test.conf

# State left by the previous layout, still owned by root.
mkdir -m700 /var/lib/validity-fprintd
echo 1-2-3 >/var/lib/validity-fprintd/install-id
restorecon -RF /var/lib/validity-fprintd
systemctl daemon-reload
systemctl start validity-driver.socket

check "a request starts both daemons" output 'Device/0' manager GetDefaultDevice
domain() { grep -qz ":$2:s0" "/proc/$(systemctl show -p MainPID --value "$1")/attr/current"; }
check "the driver runs in its domain" domain validity-driver validity_driver_t
check "the front end runs in its domain" domain fprintd validity_fprintd_t
check "enrolling works" output enroll-completed timeout 15 fprintd-enroll -f right-index-finger root
check "the print is listed" output right-index fprintd-list root
check "existing state is kept" [ "$(cat /var/lib/validity-fprintd/install-id)" = 1-2-3 ]
check "and handed to the driver" [ "$(stat -c %U /var/lib/validity-fprintd/install-id)" = validity-driver ]
useradd alice
check "a user reaches the front end; polkit refuses without a session" \
	output 'denied|not auth' as alice timeout 10 fprintd-verify

# Try things from inside each domain, through the units themselves.
systemctl stop validity-driver.socket validity-driver.service fprintd.service
cat >/usr/libexec/probe.py <<'EOF'
import ctypes, os, socket, sys
def attempt(name, action):
    try:
        action()
        print('PROBE', name, 'allowed', flush=True)
    except Exception as e:
        print('PROBE', name, 'refused', type(e).__name__, e, flush=True)
def usb():
    sys.path.insert(0, '/usr/lib/python3/site-packages')
    import usb.core
    from usb.backend import libusb1
    backend = libusb1.get_backend(find_library=lambda _: 'libusb-1.0.so.0')
    device = usb.core.find(backend=backend, idVendor=0x0627)
    assert device is not None
    open(os.path.realpath('/dev/validity-sensor'), 'r+b', buffering=0).close()
    print('product', device.product)
    try:
        device.set_configuration()
    except usb.core.USBError as e:
        assert e.errno == 16, e  # busy: the kernel has a driver for the tablet
def dbus():
    s = socket.socket(socket.AF_UNIX)
    s.connect('/run/dbus/system_bus_socket')
attempt('usb', usb)
def detach():
    import usb.core
    from usb.backend import libusb1
    backend = libusb1.get_backend(find_library=lambda _: 'libusb-1.0.so.0')
    usb.core.find(backend=backend, idVendor=0x0627).detach_kernel_driver(0)
attempt('detach', detach)
attempt('dbus', dbus)
attempt('shell', lambda: os.posix_spawn('/usr/bin/true', ['true'], {}))
attempt('shadow', lambda: open('/etc/shadow').read())
attempt('state', lambda: open('/var/lib/validity-fprintd/install-id').read())
attempt('other-usb', lambda: [open(os.path.join(d, f), 'rb').close() for d, _, fs in os.walk('/dev/bus/usb')
                              for f in fs if os.path.join(d, f) != os.path.realpath('/dev/validity-sensor')])
EOF
probe() { # UNIT PROGRAM
	cp "$2" /root/saved
	{ echo '#!/usr/bin/python3 -P'; cat /usr/libexec/probe.py; } >"$2"
	timeout 20 systemctl start "$1" >/dev/null 2>&1
	sleep 2
	journalctl -b --no-pager -o cat -u "$1" | grep ^PROBE | sort -u >"/tmp/probe-$1"
	systemctl stop "$1" 2>/dev/null
	cat /root/saved >"$2"
}
result() { grep -q "^PROBE $2 $3" "/tmp/probe-$1"; }
probe validity-driver /usr/libexec/validity-driver
probe fprintd /usr/libexec/validity-fprintd
check "the driver may open its sensor" result validity-driver usb allowed
check "the driver may read its state" result validity-driver state allowed
check "the front end may use D-Bus" result fprintd dbus allowed
for what in dbus shell shadow other-usb detach; do
	check "the driver may not: $what" result validity-driver $what refused
done
for what in usb shell shadow state; do
	check "the front end may not: $what" result fprintd $what refused
done
cat /tmp/probe-*

echo "== denials for our types"
ausearch -m avc,user_avc,selinux_err -ts boot 2>/dev/null | grep -E 'validity' |
	sed -E 's/.*denied +(\{[^}]*\}).*comm="?([^" ]*)"?.*scontext=[^:]*:[^:]*:([^:]*).*tcontext=[^:]*:[^:]*:([^: ]*).*tclass=([a-z_0-9]*).*/\3 \4:\5 \1 (\2)/' |
	sort | uniq -c | sort -rn | head -40
((failures == 0)) || journalctl -b --no-pager -u validity-driver.socket -u validity-driver -u fprintd | grep -v PROBE | tail -40
finish
