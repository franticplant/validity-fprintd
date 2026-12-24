# Hardening reference

Every restriction on the two daemons: what it is for, where it is set, and what shows that it works.
The [threat model](0001-threat-model.md) says who is being defended against, and the
[architecture](../design/0001-architecture.md) why there are two processes.

**Proof** names the suite in `tests/` that tries it. *Set* means it is configured, and systemd or the
kernel is trusted to do it; nothing here attacks it. The `enforcing` suite needs a virtual machine and
is not in CI yet. All others are.

- [At a glance](#at-a-glance)
- [1. Two processes](#1-two-processes) · [2. Users and files](#2-users-and-files) ·
  [3. SELinux](#3-selinux) · [4. systemd](#4-systemd) · [5. System calls](#5-system-calls) ·
  [6. Messages](#6-messages) · [7. Build and supply chain](#7-build-and-supply-chain)
- [What a hijacked daemon can still do](#what-a-hijacked-daemon-can-still-do)
- [Check it yourself](#check-it-yourself)

## At a glance

A hijacked daemon tries to... and each of these stops it independently:

| Attempt | SELinux | systemd | Own filter |
|---|---|---|---|
| Start a program | No domain may execute one | | Kills the process |
| Reach the internet | No rule for internet sockets | Empty network namespace; socket family not allowed | Driver, once ready: any new socket kills |
| Open another USB device | Only the sensor's type | Device allow-list | |
| Reprogram the USB port, detach drivers | Nine request numbers | | The same nine |
| Read password hashes | No rule | | |
| Read home directories | No rule | Not mounted | |
| Change files | Driver: its state only. Front end: nothing | Read-only system | No opening for writing (driver: once ready) |
| Run injected code | No rule for executable memory | Write-xor-execute; only `/usr` executable | Driver: no executable mappings at all |
| Gain privileges | No capability rules | None to begin with, no new ones | |

## 1. Two processes

| | Front end | Driver |
|---|---|---|
| Listens to | Every local user, over D-Bus | The front end, over one socket |
| Handles | Who may ask, and for whom | The sensor, its keys, matching |
| Cannot | Touch the sensor | Talk to users or D-Bus |

systemd creates the socket `/run/validity-fprintd/driver.sock` in a directory owned by root, mode 0600
for the front end's user. The driver inherits it and never needs the right to create one. Both exit
after five minutes without a client, so most of the time there is nothing to attack.

**Proof:** `access` (users cannot open the socket, nothing can register as a reader, the driver is not
on D-Bus).

## 2. Users and files

| Restriction | Why | Proof |
|---|---|---|
| `validity-fprintd` and `validity-driver`, neither root | Other services trust uid 0 even when it has no capabilities | `access` |
| Sensor node owned by the driver's user, mode 0600 | No other user can open it | `enforcing` |
| State directory 0700, files 0600 | Calibration data and the installation id are the driver's alone | `sandbox` |
| Serial number passed as a systemd credential | It is part of the pairing key and readable by root only. The driver gets that one value, not the right to read it | `enforcing` |
| No core dumps (`LimitCORE=0`) | A dump would hold session keys | *Set* |

## 3. SELinux

[`packaging/selinux/validity_fprintd.cil`](../../packaging/selinux/validity_fprintd.cil), about 130
lines meant to be read.

- **A domain for each daemon**, and separate types for the sensor, the state and the socket.
- **Not in Fedora's `domain` attribute.** Almost every service is, and inherits a few hundred rules
  written for services in general. Everything these two need is written out instead: 39 allow rules
  for the driver and 32 for the front end, against 557 for `fprintd_t`.
- **No permission to execute a program**: they may load libraries, not start anything.
- **`ioctl` on the sensor is limited by number** (`allowx`), to the nine USB requests in section 5.
- **Who may talk to the front end**: programs that log people in, and the people. Other confined
  services may not.
- **Fails closed.** Each unit names its domain with `SELinuxContext=`. If the module is missing the
  service does not start, instead of running unconfined.
- `dontaudit` lines silence a few lookups that libraries try and do not need. They grant nothing.

**Proof:** `policy` (loads into Fedora's policy, labels the right files). `enforcing` runs a probe
inside each domain. Driver: no D-Bus, programs, `/etc/shadow`, other USB devices or detaching kernel
drivers. Front end: no USB, programs, `/etc/shadow` or driver state.

## 4. systemd

[`hardening.conf`](../../packaging/systemd/hardening.conf) applies to both. What each may reach is in
its own unit.

| Setting | Prevents | Proof |
|---|---|---|
| `CapabilityBoundingSet=`, `AmbientCapabilities=`, `NoNewPrivileges=` | Any root power, now or through a setuid program | `sandbox` |
| `PrivateNetwork=`, `IPAddressDeny=any` | Network access | `sandbox` (only loopback) |
| `RestrictAddressFamilies=` | Other sockets: the driver may only create netlink, for libusb; the front end only Unix | *Set* |
| `DevicePolicy=closed`, `DeviceAllow=` | Other devices. The driver gets the sensor. The front end also has `PrivateDevices=` | `enforcing` |
| `ProtectSystem=strict`, `PrivateTmp=`, `PrivateMounts=` | Writing to the system, sharing `/tmp` | *Set* |
| `ProtectHome=` | Seeing home directories | *Set* |
| `ProtectProc=invisible`, `ProcSubset=pid` | Seeing other processes and kernel details in `/proc` | *Set* |
| `PrivateIPC=`, `KeyringMode=private` | Shared memory and keys of other services | `sandbox` (IPC) |
| `PrivateUsers=` | Meaningful user ids outside its own | *Set* |
| `ProtectKernelTunables=`, `ProtectKernelModules=`, `ProtectKernelLogs=`, `ProtectControlGroups=`, `ProtectClock=`, `ProtectHostname=` | Changing the kernel, cgroups, clock or host name; reading the kernel log | *Set* |
| `RestrictNamespaces=`, `RestrictRealtime=`, `RestrictSUIDSGID=`, `LockPersonality=` | Kernel features often used in exploits | *Set* |
| `MemoryDenyWriteExecute=`, `NoExecPaths=/`, `ExecPaths=/usr` | Running code that did not come from a package | Suites run with the memory rule on |
| `TasksMax=32`, `MemoryMax=256M` | Exhausting the machine | *Set* |

`systemd-analyze security` gives the driver 0.4 and the front end 0.2, where Fedora's `fprintd.service`
gets 5.2 and 0 is best. The `sandbox` suite fails if either rises above 0.6. It is a checklist score,
not a proof.

Some of these overlap on purpose. systemd carries on without a network namespace when it cannot create
one, so the socket families are what guarantees no internet sockets.

`DeviceAllow=` follows a udev symlink that systemd resolves once, at start. The sensor gets a new
device number when it reboots, so the driver exits and is started again instead of reopening it.

## 5. System calls

Fedora's `fprintd` may make 315 of the 386 system calls. Here there are two filters.

**systemd's, by name.** 123 for the driver and 113 for the front end: 102 and 92 listed in the units, and 21
basic ones systemd always adds. The lists come from watching the daemons run, plus
close relatives that another glibc or Python version may pick. Everything else fails with `EPERM`. It
has to allow what starting up takes, `execve` included.

**Their own, by argument** ([`validity_lockdown.py`](../../src/validity_lockdown.py)). Each daemon adds
it once running, for all its threads. The kernel never lets a filter be removed, so taking over the
process later does not undo it.

| From when | Killed | Refused |
|---|---|---|
| Front end, once on D-Bus | Starting programs or processes; deleting, renaming, truncating files | Opening files for writing; every `ioctl` |
| Driver, before the sensor's first byte | Starting programs or processes | Executable memory; every `ioctl` except the nine below |
| Driver, once ready | New sockets and connections; deleting, renaming, truncating files | Opening files for writing |

*Killed* is for what the daemons never do: it ends the process and leaves an audit record. *Refused* is
for what a library might merely try. Threads still work. `clone3` keeps its flags in memory where a
filter cannot look, so it is reported as missing and glibc falls back to `clone`, which can be checked.

The nine USB requests: set configuration, submit, discard and reap a transfer, claim and release an
interface, reset, clear halt, get capabilities.

**Proof:** `lockdown` tries starting a program and a process, opening, creating and deleting files,
`ioctl`, executable memory and new sockets, each in the stage that forbids it, also from a thread that
was already running. `enforcing` runs with both filters.

## 6. Messages

Each side reads a whole message into named fields and checks it before acting.

| Between | Rules | On a bad one |
|---|---|---|
| Front end and driver | Six requests; exact fields and types; known finger names; 4 KiB at most; every result carries the number of its scan | The connection closes |
| Sensor and driver | Exact lengths, nothing missing, left over or repeated, for matches, stored prints, scans and enrolling | The session ends and the driver restarts |
| Encrypted session with the sensor | The handshake must finish; signatures compared in constant time; messages only in the order they belong | The same |

A match counts only if the sensor names the user *and* a finger that user enrolled.

**Proof:** `parsers` cuts every message at every length, sends random and altered ones, and plays a
sensor that cheats in the handshake. `faults` covers crashes, cancelling and malformed replies.

## 7. Build and supply chain

- The driver library is upstream's, compared byte for byte in CI. Changes exist only as
  [patches](../../patches/).
- Two builds give identical packages; CI checks that on every change.
- Builds and tests run without a network, in an image pinned by digest. GitHub Actions are pinned by
  commit.
- `main` takes signed commits only, and only when CI passes. Release tags cannot be moved.

## What a hijacked daemon can still do

- **Say "match".** Either daemon can, and nothing downstream can tell. A second factor covers this;
  [`contrib/pin-and-finger`](../../contrib/pin-and-finger/setup) adds one to `sudo`.
- **The driver** can use the sensor fully: read stored print data from it, delete prints, add some.
- **The front end** can enroll and delete prints, look up user names, and send D-Bus messages to
  polkit, programs that log people in, and users' own programs. SELinux allows no other service.
- **Both** can read what any program can in `/usr`, `/etc` and `/var/lib`, where the file is readable
  by everyone and has a general SELinux type. Password hashes and home directories do not.
- **Attack the kernel** through the system calls that are left. That is why there are few.

Not covered at all: someone who is already root, and the sensor's own closed firmware.

Weak spots in the restrictions themselves:

- Replies read while starting up and pairing still go through upstream's parsing.
- The front end's own filter does not check for executable memory. systemd and SELinux do.
- Pairing on real hardware was last run before the newest filters existed.
- The people who wrote the code wrote the tests. Nobody independent has reviewed either.

## Check it yourself

On a machine with the package installed. `fprintd-list "$USER"` wakes both daemons.

```sh
# Score, and what each setting contributes
systemd-analyze security validity-driver.service
systemd-analyze security fprintd.service

# User, domain, capabilities (all zero) and number of filters of the running driver
ps -o user,label,pid,cmd -C validity-driver
grep -E 'Cap|NoNewPrivs|Seccomp' "/proc/$(systemctl show -p MainPID --value validity-driver)/status"

# Every SELinux rule (sesearch is in setools-console)
sesearch -A -s validity_driver_t
sesearch -A -s fprintd_t | grep -c ^allow      # Fedora's, for comparison

# Anything refused since boot
sudo ausearch -m avc,seccomp -ts boot | grep validity
```

Then run the suites: `scripts/build && scripts/test`.
