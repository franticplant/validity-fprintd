#!/usr/bin/env bash
# The SELinux module loads into Fedora's policy and labels what it should.
# Labels only: this container's kernel does not enforce the policy.
# shellcheck source=tests/lib.sh
. "$(dirname "$0")/lib.sh"

check "module installs" output '' semodule -n -i /src/packaging/selinux/validity_fprintd.cil
labelled() { [[ $(matchpathcon -n "$1") == "system_u:object_r:$2:s0" ]]; }
check "driver has its own entry point" labelled /usr/libexec/validity-driver validity_driver_exec_t
check "front end has its own entry point" labelled /usr/libexec/validity-fprintd validity_fprintd_exec_t
check "state is private to the driver" labelled /var/lib/validity-fprintd/install-id validity_state_t
check "the socket has its own type" labelled /run/validity-fprintd/driver.sock validity_runtime_t
finish
