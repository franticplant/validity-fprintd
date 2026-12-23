# Architecture

Status: implemented; in use on one ThinkPad P51.

## Why two processes

The driver parses data from a USB device and uploads firmware. The front end answers every local user
and talks to polkit. Keeping them apart means a bug in the first does not reach the second's D-Bus
connection, and a bug in the second does not reach the sensor's raw commands or its session keys.

open-fprintd has the same split but joins the halves over the system bus, where the driver has to
*register* and anyone may do so. Here they share a private socket and there is nothing to register:

- systemd creates `/run/validity-fprintd/driver.sock` in a directory owned by root. Only the front
  end's user may open it, and only the front end's SELinux domain may connect.
- The driver inherits the listening socket, so it needs neither D-Bus nor the right to create Unix
  sockets.
- `src/validity_link.py` defines six requests and their answers. Both sides reject anything else.

## The front end replaces fprintd without replacing the package

`pam_fprintd` depends on Fedora's `fprintd` package. Instead of conflicting with it, this package adds
a drop-in to `fprintd.service` that changes `ExecStart=`. D-Bus activation, the polkit actions, the
clients and the PAM module stay Fedora's, keep getting Fedora's updates, and work again unmodified
when the drop-in goes away.

## Authorization

| Call | Requirement |
|---|---|
| `Claim` | polkit `verify` or `enroll`; naming another user requires root |
| `VerifyStart`, `ListEnrolledFingers` | polkit `verify` |
| `EnrollStart`, `Delete*` | polkit `enroll`, which asks for the password |
| Anything on a claimed device | The same bus connection that claimed it |

polkit answers a service that is not root only about actions that name it as owner. The package
therefore ships its own `verify` and `enroll` actions with the same defaults as Fedora's. Local rules
written for `net.reactivated.fprint.device.*` do not apply to them.

polkit answers asynchronously, so the claim is checked again after the answer arrives. If polkit
cannot be reached the answer is no.

Each scan has a number, and every result carries it. The front end forwards a result only if it
belongs to the scan that is running, and the driver drops results of a cancelled one, so a late "match" from
one attempt cannot be read as the answer to the next.

## Parsing

Each side of a boundary reads a whole message into named fields before acting on it.

| Message | Read by | Defined in |
|---|---|---|
| Client to front end | dbus-python, then checks per call | `src/validity-fprintd` |
| Front end to driver, and back | Both | `src/validity_link.py` |
| Sensor to driver | Driver | `validitysensor/replies.py`, added by patch 0008 |

A malformed reply from the sensor ends the session and restarts the driver; it is not retried like a
bad scan. A match counts only if the sensor names both the user and a finger that user enrolled.
Replies read while starting up and pairing still use upstream's parsing.

## User identities

The sensor stores prints under Windows-style SIDs. Upstream uses one constant prefix plus the uid, so
on every machine the first user has the same identity. The pairing key depends only on the computer's
model and serial number. Together that means prints enrolled by an earlier owner, or before a
reinstall, belong to whoever has uid 1000 today.

Here the prefix is random, created on first start in `/var/lib/validity-fprintd/install-id`. Prints
under any other prefix are counted and reported at start, and never match a user. They are not
deleted: that is the operator's decision, made in the BIOS.

## Sandbox

`packaging/systemd/hardening.conf` applies to both services. Choices that are not obvious:

- **`SELinuxContext=`** names the domain explicitly instead of relying on the file label. If the
  module is missing the service fails to start rather than running unconfined.
- **Two new SELinux domains** instead of Fedora's `fprintd_t`, which allows running programs and much
  else these services do not use. The sensor's device node, the state directory and the socket have
  their own types. Only domains that log people in, and ordinary users, may message the front end.
- **`PrivateNetwork=` and the socket families** overlap on purpose. systemd continues without the
  namespace when it cannot create one, so the family filter is what guarantees no internet sockets.
- **`DeviceAllow=/dev/validity-sensor`** is a udev symlink. systemd resolves it when the service
  starts, and the sensor gets a new device number whenever it reboots, so the driver exits and is
  restarted instead of reopening the device.
- **Two system call filters.** systemd's must allow what starting up takes. `src/validity_lockdown.py`
  then takes that away and looks at arguments, which a list of names cannot. The front end applies its
  filter once it is on D-Bus. The driver applies one before it first talks to the sensor and another
  when it is ready. Things the daemons never do kill the process; things a library may merely try fail
  with an error. `clone3` hides its flags from filters, so it is answered with "not implemented" and
  glibc uses `clone`.
- **SELinux types outside the `domain` attribute**, which would bring in Fedora's broad base
  permissions. What the daemons need is written out instead.
- **libusb is loaded by soname** because pyusb's default lookup runs `ldconfig` and a compiler.

- **The serial number** is part of the pairing key and readable by root only. systemd passes that one
  value to the driver as a credential.
- **Own users** because other services trust uid 0 even when it has no capabilities. The udev rule
  gives the sensor to the driver's user, mode 0600.

## Lifecycle

D-Bus starts the front end; its first use of the socket starts the driver. After five minutes without
a client the front end exits, the driver sees the connection close and exits too.

The sensor reboots after pairing and after a firmware upload. The driver then exits with status 75,
which systemd answers with a restart. Six starts in three minutes is the limit, so a sensor that
cannot be opened does not loop. Ten failed captures in one operation also restart it.

`validity-sleep.service` stops the driver and its socket before suspend and opens the socket after
resume. A client waits four seconds for the driver; after that login falls back to the password.
