"""Stands in for validity-driver.socket and the User= of its service.

Creates the private socket, then becomes the simulated driver as the driver's
own user, with the listening socket as file descriptor 3.
"""

import os
import pwd
import socket
import sys

PATH = '/run/validity-fprintd/driver.sock'

os.makedirs(os.path.dirname(PATH), exist_ok=True)
if os.path.exists(PATH):
    os.unlink(PATH)
listener = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
listener.bind(PATH)
os.chown(PATH, pwd.getpwnam('validity-fprintd').pw_uid, 0)
os.chmod(PATH, 0o600)
listener.listen()
if listener.fileno() != 3:
    os.dup2(listener.fileno(), 3)
os.set_inheritable(3, True)

driver = pwd.getpwnam('validity-driver')
os.setgroups([])
os.setgid(driver.pw_gid)
os.setuid(driver.pw_uid)
os.environ.update(LISTEN_PID=str(os.getpid()), LISTEN_FDS='1')
os.execv(sys.executable, [sys.executable, '-P', '/src/tests/helpers/simulated_driver.py'])
