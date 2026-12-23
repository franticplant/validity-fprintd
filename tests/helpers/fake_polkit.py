"""A stand-in polkit that allows the actions listed in /tmp/polkit-allow."""

import dbus
import dbus.mainloop.glib
import dbus.service
from gi.repository import GLib


class Authority(dbus.service.Object):
    @dbus.service.method(
        'org.freedesktop.PolicyKit1.Authority',
        in_signature='(sa{sv})sa{ss}us',
        out_signature='(bba{ss})',
    )
    def CheckAuthorization(self, _subject, action, _details, _flags, _cancellation_id):
        try:
            with open('/tmp/polkit-allow') as f:
                allowed = f.read().split()
        except FileNotFoundError:
            allowed = []
        return (action in allowed, False, dbus.Dictionary({}, signature='ss'))


dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
bus = dbus.SystemBus()
name = dbus.service.BusName('org.freedesktop.PolicyKit1', bus)
authority = Authority(bus, '/org/freedesktop/PolicyKit1/Authority')
GLib.MainLoop().run()
