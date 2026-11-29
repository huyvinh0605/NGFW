#!/usr/bin/env bash
set -euo pipefail

die() { printf '%s\n' "$*" >&2; exit 1; }

[[ $# == 1 ]] || die 'Usage: bash scripts/stage-m5-delivery-linux.sh /path/to/ngfw-ha-health'
[[ $EUID == 0 ]] || die 'The systemd profile must be staged as root.'
[[ $(uname -m) == x86_64 ]] || die 'M5 delivery requires amd64.'
. /etc/os-release
[[ ${ID:-} == ubuntu && ${VERSION_ID:-} == 24.04 ]] || die 'M5 delivery requires Ubuntu 24.04.'
[[ -f $1 && ! -L $1 ]] || die 'A regular ngfw-ha-health binary is required.'
helper=$(realpath -- "$1")
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
profile=$root/deploy/m5/delivery

installed_version() {
    local result
    result=$(dpkg-query -W -f='${Status} ${Version}' -- "$1") || die "Missing package $1."
    [[ $result == 'install ok installed '* ]] || die "Package $1 is not installed."
    printf '%s' "${result#install ok installed }"
}

haproxy_version=$(installed_version haproxy)
keepalived_version=$(installed_version keepalived)
[[ $haproxy_version == 2.8.30-* && $keepalived_version == 1:2.2.8-1build2 ]] ||
    die 'The installed HAProxy or Keepalived revision is outside the pinned profile.'

for unit in haproxy.service keepalived.service ngfw-haproxy.service ngfw-keepalived.service; do
    state=$(systemctl show --value --property=ActiveState "$unit")
    [[ $state == inactive || $state == failed ]] || die "Refusing to replace a running service: $unit."
    boot=$(systemctl show --value --property=UnitFileState "$unit")
    [[ $boot == disabled || $boot == masked || $boot == static || -z $boot ]] ||
        die "Refusing to stage over independently enabled service: $unit."
done

sources=("$profile/ngfw-haproxy.service" "$profile/ngfw-keepalived.service" "$profile/ngfw-keepalived-preflight@.service" "$profile/ngfw-m5-delivery.sysusers" "$profile/ngfw-m5-delivery.tmpfiles" "$helper")
targets=(/etc/systemd/system/ngfw-haproxy.service /etc/systemd/system/ngfw-keepalived.service /etc/systemd/system/ngfw-keepalived-preflight@.service /etc/sysusers.d/ngfw-m5-delivery.conf /etc/tmpfiles.d/ngfw-m5-delivery.conf /usr/libexec/ngfw/ngfw-ha-health)
for i in "${!targets[@]}"; do
    name=${targets[i]}
    [[ ! -L $name ]] || die "Refusing symlink destination: $name."
    if [[ -e $name ]]; then
        [[ -f $name ]] && cmp -s -- "${sources[i]}" "$name" || die "Refusing to overwrite a different file: $name."
    fi
done

install -d -m 0755 /etc/sysusers.d /etc/tmpfiles.d /usr/libexec/ngfw
for i in "${!targets[@]}"; do
    mode=0644
    [[ ${targets[i]} != /usr/libexec/ngfw/ngfw-ha-health ]] || mode=0755
    install -o root -g root -m "$mode" -- "${sources[i]}" "${targets[i]}"
done
systemd-sysusers /etc/sysusers.d/ngfw-m5-delivery.conf
systemd-tmpfiles --create /etc/tmpfiles.d/ngfw-m5-delivery.conf
# The base install protects /etc/ngfw with mode 0750. Grant traversal to
# the dedicated UID only. It still needs the per-component directory/file
# permissions and gains no access to the engine/API group or credentials.
if ! runuser -u ngfw-haproxy -- test -x /etc/ngfw; then
    [[ -d /etc/ngfw && ! -L /etc/ngfw && $(stat -c '%u' /etc/ngfw) == 0 ]] ||
        die 'Unsafe /etc/ngfw directory.'
    command -v setfacl >/dev/null || die 'Install the Ubuntu acl package for scoped /etc/ngfw traversal.'
    setfacl -n -m u:ngfw-haproxy:--x /etc/ngfw
fi
runuser -u ngfw-haproxy -- test -x /etc/ngfw/network-services/active/haproxy ||
    die 'HAProxy cannot traverse its component directory.'
systemd-analyze verify "${targets[@]:0:3}"
systemctl daemon-reload
printf '%s\n' "Staged HAProxy $haproxy_version and Keepalived $keepalived_version, pending installed capability proof."
