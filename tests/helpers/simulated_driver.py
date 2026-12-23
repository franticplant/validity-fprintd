"""Run the installed validity-driver with only the sensor simulated.

Everything above the hardware is the shipped code: the socket, worker threads,
cancelling, user identities. Files in /tmp steer the sensor:

  touch          a finger is placed; holds the matching user record, or -1
  old-prints     at start: a print stored under upstream's constant user ID
  late-cancel    enrolling is cancelled just after the print was stored
  broken-sensor  every capture fails
  malformed      the sensor's reply to a scan makes no sense
"""

import builtins
import io
import os
import pwd
import sys
import time
import types

real_open = builtins.open


def fake_dmi_open(path, *args, **kwargs):
    # Not readable in a container. Under systemd the real credential is read.
    if str(path).startswith('/sys/class/dmi/id/') or str(path) == '/nonexistent/product_serial':
        return io.StringIO('SIMULATED')
    return real_open(path, *args, **kwargs)


builtins.open = fake_dmi_open
os.environ.setdefault('CREDENTIALS_DIRECTORY', '/nonexistent')
sys.argv = ['validity-driver']
driver = types.ModuleType('driver')
with open('/usr/libexec/validity-driver') as source:
    exec(compile(source.read(), 'validity-driver', 'exec'), driver.__dict__)

from validitysensor.replies import MalformedReply
from validitysensor.usb import CancelledException, usb  # on sys.path once the driver ran


class User:
    def __init__(self, dbid, identity):
        self.dbid = dbid
        self.identity = identity
        self.fingers = []


class Database:
    def __init__(self):
        self.users = {}

    def get_user_storage(self, name):
        return types.SimpleNamespace(users=[{'dbid': u.dbid} for u in self.users.values()])

    def get_user(self, dbid):
        return next(u for u in self.users.values() if u.dbid == dbid)

    def lookup_user(self, identity):
        return self.users.get(repr(identity))

    def add(self, identity, finger):
        user = self.users.setdefault(repr(identity), User(10 + len(self.users), identity))
        user.fingers.append({'dbid': 1000 + 100 * user.dbid + finger, 'subtype': finger})

    def del_record(self, dbid):
        self.users = {k: u for k, u in self.users.items() if u.dbid != dbid}
        for user in self.users.values():
            user.fingers = [f for f in user.fingers if f['dbid'] != dbid]


class Sensor:
    last_touch = None  # the driver may not delete files, so remember the last one

    def cancel(self):
        usb.cancel = True

    def new_touch(self):
        return os.stat('/tmp/touch').st_mtime_ns != self.last_touch

    def enroll(self, identity, finger, progress):
        for _ in range(7):
            time.sleep(0.05)
            progress(b'', None)
        driver.db.add(identity, finger)
        if os.path.exists('/tmp/late-cancel'):
            raise CancelledException()

    def identify(self, retry):
        while True:
            if usb.cancel:
                raise CancelledException()
            if os.path.exists('/tmp/malformed'):
                raise MalformedReply('simulated')
            if os.path.exists('/tmp/broken-sensor'):
                retry(Exception('capture failed'))
            elif os.path.exists('/tmp/touch') and self.new_touch():
                with open('/tmp/touch') as f:
                    record = f.read().strip()
                if record:
                    self.last_touch = os.stat('/tmp/touch').st_mtime_ns
                    if int(record) < 0:
                        raise Exception('Finger not recognized')
                    return int(record), 2, b''
            time.sleep(0.05)


driver.db = Database()
driver.sensor = Sensor()
driver.init.open = lambda: None
if os.path.exists('/tmp/old-prints'):
    uid = pwd.getpwnam('alice').pw_uid
    old = f'S-1-5-21-111111111-1111111111-1111111111-{uid}'
    driver.db.add(driver.sid_from_string(old), 2)
sys.exit(driver.main())
