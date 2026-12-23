# SPDX-License-Identifier: MIT
"""A second system call filter that each daemon puts on itself once it is running.

systemd's filter must still allow what starting up takes: executing the program,
loading libraries, opening the device. These filters take that away again, and
look at arguments, which systemd's list of names cannot. A filter can be added
to but never removed, so taking over the process later does not undo it.

Things these programs never do kill the process, which the audit log records.
Things a library might merely try fail with an error.
"""

import ctypes
import errno
import os

ALLOW = 0x7FFF0000
KILL = 0x80000000
MASKED_EQUAL = 7
TSYNC = 4  # attribute: apply to every thread

CLONE_THREAD = 0x10000
PROT_EXEC = 4
# The USB requests libusb makes for this driver, by number. Others, such as
# detaching kernel drivers, changing ports or suspending, stay out of reach.
USB_IOCTL = ord('U') << 8
USB_REQUESTS = {
    5: 'SETCONFIGURATION',
    10: 'SUBMITURB',
    11: 'DISCARDURB',
    13: 'REAPURBNDELAY',
    15: 'CLAIMINTERFACE',
    16: 'RELEASEINTERFACE',
    20: 'RESET',
    21: 'CLEAR_HALT',
    26: 'GET_CAPABILITIES',
}


class Compare(ctypes.Structure):
    _fields_ = [
        ('arg', ctypes.c_uint),
        ('op', ctypes.c_int),
        ('a', ctypes.c_uint64),
        ('b', ctypes.c_uint64),
    ]


def fail(number):
    return 0x00050000 | number


def has(arg, bits, value=None):
    """Argument `arg`, masked with `bits`, equals `value` (default: all bits set)."""
    return Compare(arg, MASKED_EQUAL, bits, bits if value is None else value)


class Filter:
    def __init__(self):
        self.lib = ctypes.CDLL('libseccomp.so.2', use_errno=True)
        self.lib.seccomp_init.restype = ctypes.c_void_p
        self.lib.seccomp_init.argtypes = [ctypes.c_uint32]
        self.lib.seccomp_attr_set.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_uint32]
        self.lib.seccomp_rule_add_array.argtypes = [
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.c_int,
            ctypes.c_uint,
            ctypes.POINTER(Compare),
        ]
        self.lib.seccomp_load.argtypes = [ctypes.c_void_p]
        self.context = self.lib.seccomp_init(ALLOW)
        if not self.context:
            raise OSError('seccomp_init failed')
        self.check(self.lib.seccomp_attr_set(self.context, TSYNC, 1))

    @staticmethod
    def check(result):
        if result != 0:
            raise OSError(-result, 'seccomp: ' + os.strerror(-result))

    def add(self, action, names, *conditions):
        array = (Compare * len(conditions))(*conditions)
        for name in names.split():
            number = self.lib.seccomp_syscall_resolve_name(name.encode())
            if number < 0:
                raise OSError('unknown system call ' + name)
            self.check(
                self.lib.seccomp_rule_add_array(
                    self.context, action, number, len(conditions), array
                )
            )

    def load(self):
        self.check(self.lib.seccomp_load(self.context))


def no_new_programs(f):
    f.add(KILL, 'execve execveat fork vfork')
    f.add(KILL, 'clone', has(0, CLONE_THREAD, 0))
    # clone3 hides its flags in memory, where a filter cannot look. Without it
    # glibc uses clone.
    f.add(fail(errno.ENOSYS), 'clone3')


def no_file_changes(f):
    for mode in (os.O_WRONLY, os.O_RDWR):
        f.add(fail(errno.EPERM), 'openat', has(2, os.O_ACCMODE, mode))
        f.add(fail(errno.EPERM), 'open', has(1, os.O_ACCMODE, mode))
    f.add(fail(errno.EPERM), 'openat', has(2, os.O_CREAT))
    f.add(fail(errno.EPERM), 'open', has(1, os.O_CREAT))
    f.add(KILL, 'mkdir rename renameat renameat2 unlink unlinkat ftruncate')


def front_end():
    """Once connected to D-Bus."""
    f = Filter()
    no_new_programs(f)
    no_file_changes(f)
    f.add(fail(errno.EPERM), 'ioctl')
    f.load()


def driver_loaded():
    """Once all code is loaded, before the first byte from the sensor."""
    f = Filter()
    no_new_programs(f)
    f.add(fail(errno.EPERM), 'mmap', has(2, PROT_EXEC))
    f.add(fail(errno.EPERM), 'mprotect', has(2, PROT_EXEC))
    # "Type byte is not U", one bit at a time: seccomp has no masked not-equal.
    for bit in range(8):
        mask = 1 << (8 + bit)
        f.add(fail(errno.EPERM), 'ioctl', has(1, mask, ~USB_IOCTL & mask))
    for number in set(range(256)) - set(USB_REQUESTS):
        f.add(fail(errno.EPERM), 'ioctl', has(1, 0xFFFF, USB_IOCTL | number))
    f.load()


def driver_ready():
    """Once the sensor is open and the front end connected."""
    f = Filter()
    no_file_changes(f)
    f.add(KILL, 'socket bind accept accept4 seccomp')
    f.load()
