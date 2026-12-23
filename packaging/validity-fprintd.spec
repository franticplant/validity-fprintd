# Built by scripts/build: %%{_sourcedir} is the repository itself.
#
# The firmware package is off by default because Lenovo's file may not be
# redistributed. Build it locally with `scripts/build --with-firmware`.
%bcond_with firmware
%global upstream_version 0.15
%global firmware_file 6_07f_lenovo_mis_qm.xpfwext

Name:           validity-fprintd
Version:        0.1.0
Release:        8%{?dist}
Summary:        Confined fingerprint login for the Validity 138a:0097 sensor
License:        GPL-2.0-or-later AND MIT
URL:            https://github.com/franticplant/validity-fprintd
BuildArch:      noarch
BuildRequires:  python3-devel systemd-rpm-macros patch
Requires:       fprintd fprintd-pam polkit libusb1 libseccomp policycoreutils systemd-udev
Requires:       python3-pyusb python3-cryptography python3-dbus python3-gobject-base
Recommends:     validity-fprintd-firmware
Provides:       bundled(python-validity) = %{upstream_version}
Conflicts:      open-fprintd python3-validity

%description
Replaces the fprintd daemon with one that drives the Validity 138a:0097
fingerprint sensor found in ThinkPads of the T470 and P51 generation. Fedora's
fprintd clients and PAM module are used unchanged; removing this package
brings the original daemon back.

%if %{with firmware}
%package firmware
Summary:        Lenovo firmware for the Validity 138a:0097 sensor
License:        LicenseRef-Lenovo-Firmware

%description firmware
Sensor firmware extracted from Lenovo's Windows driver package. For use on the
machine it was built on; do not redistribute.
%endif

%prep
%setup -q -c -T
cp -r %{_sourcedir}/vendor/python-validity/validitysensor .
for p in %{_sourcedir}/patches/*.patch; do patch -p1 --fuzz=0 < "$p"; done
# Compiled files record the source's time; fix it so that builds are reproducible.
find validitysensor -name '*.py' -exec touch -d "@${SOURCE_DATE_EPOCH:-0}" {} +

%install
src=%{_sourcedir}
install -d %{buildroot}%{_prefix}/lib/%{name}/validitysensor
install -pm644 validitysensor/*.py %{buildroot}%{_prefix}/lib/%{name}/validitysensor/
install -pm644 $src/src/validity_link.py $src/src/validity_lockdown.py %{buildroot}%{_prefix}/lib/%{name}/
install -Dpm755 -t %{buildroot}%{_libexecdir} $src/src/validity-driver $src/src/validity-fprintd
install -Dpm644 -t %{buildroot}%{_unitdir} $src/packaging/systemd/validity-driver.{socket,service} $src/packaging/systemd/validity-sleep.service
install -Dpm644 $src/packaging/systemd/fprintd-override.conf %{buildroot}%{_unitdir}/fprintd.service.d/50-validity.conf
for unit in fprintd validity-driver; do
  install -Dpm644 $src/packaging/systemd/hardening.conf %{buildroot}%{_unitdir}/$unit.service.d/60-validity-hardening.conf
done
install -Dpm644 -t %{buildroot}%{_udevrulesdir} $src/packaging/udev/70-validity-sensor.rules
install -Dpm644 -t %{buildroot}%{_datadir}/dbus-1/system.d $src/packaging/dbus/validity-fprintd.conf
install -Dpm644 -t %{buildroot}%{_datadir}/polkit-1/actions $src/packaging/polkit/io.github.franticplant.validity-fprintd.policy
install -Dpm644 $src/packaging/sysusers.conf %{buildroot}%{_sysusersdir}/%{name}.conf
install -Dpm644 -t %{buildroot}%{_datadir}/%{name} $src/packaging/selinux/validity_fprintd.cil
install -Dpm644 -t %{buildroot}%{_licensedir}/%{name} $src/LICENSES/*.txt
%if %{with firmware}
install -Dpm644 -t %{buildroot}%{_datadir}/%{name} $src/firmware/%{firmware_file}
%endif
%py_byte_compile %{python3} %{buildroot}%{_prefix}/lib/%{name}

%post
%systemd_post validity-driver.socket validity-sleep.service

%preun
%systemd_preun validity-driver.socket validity-driver.service validity-sleep.service

%postun
if [ $1 -eq 0 ]; then
  semodule -r validity_fprintd >/dev/null 2>&1 || :
  systemctl daemon-reload >/dev/null 2>&1 || :
  systemctl stop fprintd.service >/dev/null 2>&1 || :
fi

%posttrans
if selinuxenabled 2>/dev/null; then
  semodule -i %{_datadir}/%{name}/validity_fprintd.cil ||
    echo "%{name}: could not load the SELinux module; the services will refuse to start" >&2
  restorecon -RF %{_libexecdir}/validity-driver %{_libexecdir}/validity-fprintd %{_sharedstatedir}/%{name} 2>/dev/null || :
fi
udevadm control --reload >/dev/null 2>&1 || :
udevadm trigger --settle --subsystem-match=usb --attr-match=idVendor=138a >/dev/null 2>&1 || :
# A running stock fprintd keeps the bus name. Stop it; the next request starts ours.
systemctl daemon-reload >/dev/null 2>&1 || :
systemctl reload dbus.service >/dev/null 2>&1 || :
systemctl stop fprintd.service validity-driver.service >/dev/null 2>&1 || :
if systemctl is-enabled -q validity-driver.socket 2>/dev/null; then
  systemctl reset-failed validity-driver.socket validity-driver.service >/dev/null 2>&1 || :
  systemctl restart validity-driver.socket || :
fi

%files
%license %{_licensedir}/%{name}
%{_prefix}/lib/%{name}
%{_libexecdir}/validity-driver
%{_libexecdir}/validity-fprintd
%{_unitdir}/validity-driver.socket
%{_unitdir}/validity-driver.service
%{_unitdir}/validity-driver.service.d
%{_unitdir}/validity-sleep.service
%dir %{_unitdir}/fprintd.service.d
%{_unitdir}/fprintd.service.d/50-validity.conf
%{_unitdir}/fprintd.service.d/60-validity-hardening.conf
%{_udevrulesdir}/70-validity-sensor.rules
%{_datadir}/dbus-1/system.d/validity-fprintd.conf
%{_datadir}/polkit-1/actions/io.github.franticplant.validity-fprintd.policy
%{_sysusersdir}/%{name}.conf
%dir %{_datadir}/%{name}
%{_datadir}/%{name}/validity_fprintd.cil

%if %{with firmware}
%files firmware
%dir %{_datadir}/%{name}
%{_datadir}/%{name}/%{firmware_file}
%endif
