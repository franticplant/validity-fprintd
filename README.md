# validity-fprintd

Fingerprint login on Fedora for the Validity `138a:0097` sensor, the one in ThinkPads of the T470 and
P51 generation that Fedora's own `fprintd` does not support. It packages the reverse-engineered
[python-validity](https://github.com/uunicorn/python-validity) driver behind a rewritten D-Bus front
end, and runs the two in **separate, tightly confined sandboxes**: own users, own SELinux domains, two
layers of system call filters, no network and no capabilities. [What each may do](#sandbox).

The usual companion to that driver, open-fprintd, lets **any local process register itself as the
fingerprint reader**. The reader decides whether a finger matched, so with fingerprint `sudo` enabled
that is a path from an ordinary user process to root. Closing it is why this project exists.

> [!WARNING]
> **Early, and tested on one laptop.** See [Status](#status) for what has and has not run on real
> hardware. The code was written with an AI assistant (Claude) and has had no independent security
> review. It takes part in deciding who may log in: read it before you rely on it.

```mermaid
flowchart LR
  subgraph Clients["Fedora's packages, unchanged"]
    PAM["pam_fprintd<br/>sudo · login · screen lock"]
    CLI["fprintd-enroll / -verify"]
  end

  subgraph Front["fprintd.service · user validity-fprintd · no device access"]
    F["validity-fprintd<br/>who may ask, and for whom"]
  end

  subgraph Driver["validity-driver.service · user validity-driver · one USB device, no D-Bus"]
    D["validity-driver<br/>six requests"]
    L["python-validity<br/>vendored + patches/"]
  end

  Polkit["polkit"]
  Sensor[("Validity 138a:0097<br/>stores and matches prints")]

  PAM -->|net.reactivated.Fprint| F
  CLI -->|net.reactivated.Fprint| F
  F -->|may this client enroll?| Polkit
  F -->|private socket| D
  D --> L -->|encrypted USB session| Sensor
```

Prints are stored and compared on the sensor. What the two daemons must get right is *whose* match it was and *who* is allowed to ask.

## Sandbox

The driver talks to a USB device with closed firmware; the front end answers every local user. Each is
confined as if the other, or the device, were hostile.

| | Front end | Driver |
|---|---|---|
| Runs as | `validity-fprintd` | `validity-driver` |
| Devices | None, except reading the clock | The fingerprint sensor only |
| Talks to | D-Bus, polkit, the driver's socket | The front end's socket, nothing else |
| Files it can write | None | Its own state directory, until it is ready; then none |
| `ioctl` | None | Nine USB requests |
| Network, capabilities, new programs | None | None |

The layers, each enforced separately, so that a gap in one is not a way out:

- **SELinux**: one domain per daemon, outside Fedora's broad base permissions. Without the policy the
  services refuse to start.
- **systemd**: own network, mount and IPC namespaces, a read-only system, no home directories, no
  executable memory outside `/usr`, and about 100 allowed system calls each.
- **A second seccomp filter** that each daemon puts on itself once running. It checks arguments, which
  a list of names cannot. Trying to start a program or a process kills the daemon.
- **Strict messages**: the private socket carries six requests; anything else ends the connection.
- **On demand**: both exit after five idle minutes.

`systemd-analyze security` rates the driver 0.4 and the front end 0.2 out of 10 (lower is better).
The sandbox limits what a hijacked daemon can reach. It cannot stop one from claiming that a finger
matched: that takes a second factor, such as [PIN and finger](contrib/pin-and-finger/setup).

## What is different from upstream

| | python-validity + open-fprintd | Here |
|---|---|---|
| Registering as the reader | Any local process | Not possible: the driver is reached over a private socket |
| Enrolling a finger | No authorization | polkit, same rules as Fedora's `fprintd` |
| Raw sensor commands over D-Bus | Any local process | Removed |
| Replies from the sensor | Read piece by piece, some cut-short ones accepted | Parsed whole and strictly for matches, prints, scans and the encrypted session |
| User identity stored on the sensor | A constant plus the uid | Random per installation, so prints left by an earlier owner or system do not count |
| Machine identity unreadable | Pairs with a constant, guessable key | Refuses to start |
| Logging | Decrypted sensor traffic | Events only |
| SELinux | Unconfined | One narrow domain per daemon, or the service does not start |
| Runs as | root | Two separate system users |
| Sandbox | None | [Several layers](#sandbox) |

It also fixes a handshake that failed about once in 128 attempts, a lost-cancel race, and commands
from two threads getting each other's replies. Each change to the driver library is a commented patch
in [`patches/`](patches/).

## Install

There is no release yet. Build it on the machine that will use it:

```sh
scripts/build --with-firmware
sudo dnf install dist/validity-fprintd-*.rpm
```

`--with-firmware` downloads Lenovo's Windows driver package, checks it against a pinned hash and
extracts the sensor firmware into a second package. Lenovo's licence does not allow redistributing
it, so that package is for your machine only.

Starting the driver **pairs the sensor with this computer and formats its storage** if it is not
paired yet, and uploads the firmware:

```sh
sudo systemctl enable --now validity-driver.socket validity-sleep.service
fprintd-list "$USER"                 # the first request starts the driver
journalctl -u validity-driver -f     # wait for "ready"; it restarts twice when pairing
fprintd-enroll -f right-index-finger
fprintd-verify
```

- **"This device was probably paired with another computer"**: reset the fingerprint data in the
  BIOS (Security → Fingerprint), which erases every stored print, and start the driver again.
- **A warning about prints from another installation**: they cannot log in here, but may keep your
  finger from matching. The same BIOS reset clears them.
- **`sudo`**: if `authselect current` lists `with-fingerprint`, an enrolled finger works for `sudo`
  as well as for the lock screen. A finger alone is then enough for root.
- **Password, or PIN and finger, for `sudo`**: optional, see
  [`contrib/pin-and-finger/setup`](contrib/pin-and-finger/setup). Has a test suite, and works on one laptop.

To go back, `sudo dnf remove validity-fprintd`. Fedora's `fprintd` package stays installed throughout
and takes over again. The pairing on the sensor remains.

## Status

| | State |
|---|---|
| Access rules, enroll, verify, PAM, crash and cancel handling | Tested with Fedora's real `fprintd` clients and a simulated sensor |
| systemd sandbox | Tested in a microVM with the shipped units |
| SELinux enforcing, sensor-only device access | Tested in a virtual machine; a virtual USB device stands in for the sensor |
| Malformed messages | Random and altered messages to every strict parser, and a simulated encrypted session |
| Pairing, firmware upload, enrolling | Worked on one ThinkPad P51 with an earlier version |
| Verifying | Works on that laptop with the current design and SELinux enforcing |
| Suspend and resume | Worked once on that laptop, a short sleep with the reader in use just before |

Only `138a:0097` is supported. The vendored library knows related sensors, but the units and the udev
rule deliberately do not.

## Repository map

| Path | What |
|---|---|
| `src/validity-fprintd` | Front end: the `net.reactivated.Fprint` service, claims, authorization |
| `src/validity-driver` | Driver service: worker thread, cancelling, user identities |
| `src/validity_link.py` | The messages between the two, and their validation |
| `src/validity_lockdown.py` | The system call filters the daemons put on themselves |
| `vendor/python-validity` | The upstream library, byte for byte at the commit in `UPSTREAM` |
| `patches/` | Every change made to it |
| `packaging/` | RPM spec, systemd units and sandbox, SELinux, udev and D-Bus policy |
| `contrib/pin-and-finger` | Optional: password, or PIN and finger, for `sudo` |
| `scripts/` | Build, test, lint, firmware download, vendor check |
| `tests/` | Suites and the simulated sensor |

## Build and test

Everything runs in a throwaway, network-less Podman container; nothing is installed on the host.

```sh
scripts/build                 # RPM in dist/; --reproducible builds twice and compares
scripts/test                  # all suites, in parallel
scripts/lint                  # ruff and ShellCheck
scripts/check-vendor          # the vendored library is exactly upstream
```

The `sandbox` suite boots systemd in a microVM and needs Podman's `krun` runtime (`crun-krun`).

Report vulnerabilities [privately](SECURITY.md).

More: [architecture](docs/design/0001-architecture.md),
[threat model](docs/security/0001-threat-model.md).

## License

GPL-2.0-or-later for the project, including `src/validity-fprintd`, which derives from
[open-fprintd](https://github.com/uunicorn/open-fprintd). `src/validity-driver` and the vendored
library are MIT. Texts are in [`LICENSES/`](LICENSES/). Lenovo's firmware is not part of this
repository. Not affiliated with Lenovo, Synaptics or the fprint project.
