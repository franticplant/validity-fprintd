#!/usr/bin/env bash
# The filters each daemon puts on itself: what must still work, and what must not.
# shellcheck source=tests/lib.sh
. "$(dirname "$0")/lib.sh"

ulimit -c 0 # the kills below are expected
try() { # STAGE CODE
	python3 -B - "$1" "$2" >/tmp/output 2>&1 <<-'EOF'
		import ctypes, errno, fcntl, mmap, os, socket, sys, threading
		sys.path.insert(0, '/src/src')
		import validity_lockdown
		libc = ctypes.CDLL(None, use_errno=True)
		null = os.open('/dev/null', os.O_RDONLY)
		for stage in sys.argv[1].split('+'):
		    getattr(validity_lockdown, stage)()
		exec(sys.argv[2])
	EOF
}
killed() { { (try "$@"; exit $?); } 2>/dev/null; [[ $? == 159 ]]; } # 128 + SIGSYS
refused() { try "$1" "
try:
    $2
except OSError as e:
    sys.exit(0 if e.errno == errno.EPERM else 1)
sys.exit(1)"; }

for stage in front_end driver_loaded driver_loaded+driver_ready; do
	check "$stage: threads work" try $stage 't = threading.Thread(target=int); t.start(); t.join()'
	check "$stage: reading files works" try $stage 'open("/etc/os-release").read()'
	check "$stage: starting a program kills" killed $stage 'os.execv("/usr/bin/true", ["true"])'
	check "$stage: a new process kills" killed $stage 'os.fork()'
	check "$stage: typing into a terminal is refused" refused $stage 'fcntl.ioctl(null, 0x5412, b"x")'
done
for stage in front_end driver_loaded+driver_ready; do
	check "$stage: creating a file is refused" refused $stage 'os.open("/tmp/new", os.O_CREAT | os.O_WRONLY)'
	check "$stage: opening for writing is refused" refused $stage 'os.open("/dev/null", os.O_RDWR)'
	check "$stage: deleting kills" killed $stage 'os.unlink("/tmp/x")'
done
check "front_end: no ioctl at all" refused front_end 'fcntl.ioctl(null, 0x5451)'
check "driver_loaded: executable memory is refused" refused driver_loaded \
	'mmap.mmap(-1, 4096, prot=mmap.PROT_READ | mmap.PROT_EXEC)'
check "driver_loaded: USB requests pass the filter" try driver_loaded '
try:
    fcntl.ioctl(null, 0x5514) # RESET
except OSError as e:
    sys.exit(0 if e.errno == errno.ENOTTY else 1)'
check "driver_loaded: detaching a kernel driver is refused" refused driver_loaded 'fcntl.ioctl(null, 0xC0105512, b"x" * 16)'
check "driver_ready: a new socket kills" killed driver_ready 'socket.socket(socket.AF_UNIX)'
check "driver_ready: the filter reaches running threads" killed driver_loaded '
go = threading.Event()
t = threading.Thread(target=lambda: (go.wait(), socket.socket(socket.AF_UNIX))); t.start()
validity_lockdown.driver_ready(); go.set(); t.join()'
finish
