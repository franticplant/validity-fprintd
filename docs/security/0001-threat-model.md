# Threat model

Written with an AI assistant (Claude) alongside the code, 2026-12-24. It describes what the design
intends and what the tests show. It is not an independent review.

- **Tested**: covered by a suite in `tests/`.
- **By design**: follows from the code or configuration, without a test that attacks it.
- **Unverified**: needs the hardware.

## What is protected

A "match" from this service logs a user in, unlocks a screen, or runs a command as root. The property
to keep: **a user is reported as matched only when a finger that user enrolled, with authorization, on
this installation, was on the sensor during that request.**

## Model 1: a process running as an ordinary user

The main adversary: a malicious dependency or a compromised application, without root.

| Attempt | Outcome | Evidence |
|---|---|---|
| Pose as the reader and answer "match" | There is no register call, for root either | Tested |
| Open the driver's socket | Refused by file permissions; SELinux allows the front end only | Permissions tested, SELinux by design |
| Send raw commands to the sensor | No such method | Tested |
| Enroll its own finger for the user | Needs the user's password through polkit | Tested |
| Verify as another user | Refused | Tested |
| Race a late result into another request | Dropped by scan number | By design |
| Hold the device so nobody can use it | **Possible**; login falls back to the password | Same as stock `fprintd` |
| Start `sudo` and wait for the user to touch the sensor for something else | **Possible** | Inherent to fingerprint `sudo` |

The last row deserves weight. A fingerprint prompt does not say what is being authorized. Using the
finger for the screen lock only, and the password for `sudo`, avoids it.

After enrolling once, polkit keeps the authorization for a few minutes (`auth_self_keep`). That is
Fedora's policy and is unchanged.

## Model 2: an earlier owner of the machine

Prints stay on the sensor across reinstalls and sales. The pairing key does not change with them.
Prints from any other installation never match a user (tested), but occupy storage and can shadow a
new enrollment of the same finger. Clearing them needs a BIOS reset.

## Model 3: a hostile device or a compromised driver

The driver parses data from the sensor in Python and holds the session keys. Malformed replies about
matches, prints, scans and the encrypted session are refused (tested with random and altered
messages); a well-formed lie is not detectable. If it is taken over it
can answer "match", and nothing downstream can tell. It can also ask the sensor for stored print data.
The sandbox limits what else follows. Tested with SELinux enforcing: no D-Bus, no other USB device, no
starting programs, no reading password hashes. The driver's own filter also refuses new processes, new
sockets, writing files and USB requests outside its list (tested). By design: no network, no
capabilities.

A front end that is taken over can also answer "match", and can enroll or delete prints. It cannot
reach the sensor, the driver's state or start programs (tested).

Requiring a second factor next to the finger is what covers a false "match"; `contrib/pin-and-finger`
does that for `sudo`. Records in the encrypted session carry no sequence number, a property of the
sensor's protocol, so someone wired between sensor and mainboard could replay one within a session.

The library checks a signature made with the manufacturer's key when it first pairs, so a substitute
device should not pair as a genuine sensor. That is upstream's code; it was read, not attacked.

## Model 4: someone with the laptop in hand

Not defended against. Fingerprints can be lifted and copied, and this sensor's resistance to that is
unknown here. The pairing key derives from the model and serial number and constants in Lenovo's
driver, so whoever knows the serial number can compute it. Full-disk encryption with a passphrase is
what protects a stolen machine; a fingerprint does not unlock it.

## Supply chain

- The vendored library is compared with the upstream commit in CI (`scripts/check-vendor`). Changes
  exist only as patches.
- It contains opaque command blobs taken from the Windows driver. They are sent to the sensor, not
  executed on the host, and nobody here can say what all of them do.
- The firmware comes from Lenovo over HTTPS and must match two pinned hashes. The installer is
  unpacked without a network and never run.
- Runtime dependencies are Fedora packages.

## Known gaps

- Suspend and resume have been tried once, and hardware runs come from a single laptop.
- The enforcing suite needs a virtual machine that CI does not build yet.
- The authors of the code also wrote the tests.
- Replies read at start-up and while pairing are parsed by upstream's code, not the strict parsers.
