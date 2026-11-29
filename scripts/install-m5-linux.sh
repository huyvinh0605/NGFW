#!/usr/bin/env bash
# Stages the pinned, disabled M5 profiles. Running remains owned by the engine.
set -euo pipefail
umask 077

die() { printf '%s\n' "$*" >&2; exit 1; }
[[ $EUID == 0 ]] || die 'Run the M5 packager as root.'
[[ $# == 2 && ( $1 == --stage || $1 == --dry-run ) || $# == 1 && $1 == --uninstall ]] ||
    die 'Usage: install-m5-linux.sh --stage HEALTH_HELPER | --dry-run HEALTH_HELPER | --uninstall'
. /etc/os-release
[[ ${ID:-} == ubuntu && ${VERSION_ID:-} == 24.04 && $(uname -m) == x86_64 ]] ||
    die 'M5 requires Ubuntu 24.04 amd64.'
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
pkg=/var/lib/ngfw/m5-package
[[ -d /var/lib/ngfw && ! -L /var/lib/ngfw && $(stat -c '%u' /var/lib/ngfw) == 0 ]] ||
    die 'Install the base NGFW package first.'
[[ ! -L $pkg ]] || die 'Unsafe M5 package journal.'
if [[ $1 != --dry-run ]]; then
    install -d -o root -g root -m 0700 "$pkg"
    exec 9>"$pkg/lock"
    flock -n 9 || die 'Another M5 package operation is running.'
fi

inactive() {
    local state
    state=$(systemctl show --value --property=ActiveState "$1")
    [[ $state == inactive || $state == failed ]] || die "Service must be stopped: $1."
}

for unit in frr haproxy keepalived ngfw-haproxy ngfw-keepalived; do
    inactive "$unit.service"
done

active=/etc/ngfw/network-services/active/routing
[[ ! -L /etc/ngfw && -d /etc/ngfw && $(stat -c '%u' /etc/ngfw) == 0 ]] ||
    die 'Unsafe /etc/ngfw.'
[[ ! -L /etc/frr && -d /etc/frr ]] || die 'Unsafe FRR directory.'
unitdir=/etc/systemd/system
dest=(/etc/frr/daemons /etc/frr/frr.conf "$unitdir/frr.service.d/ngfw.conf"
    "$active/vtysh.conf" "$unitdir/ngfw-haproxy.service" "$unitdir/ngfw-keepalived.service"
    "$unitdir/ngfw-keepalived-preflight@.service" /etc/sysusers.d/ngfw-m5-delivery.conf
    /etc/tmpfiles.d/ngfw-m5-delivery.conf /usr/libexec/ngfw/ngfw-ha-health
    /etc/tmpfiles.d/ngfw-m5-routing.conf)

fingerprint() {
    if [[ -L $1 ]]; then
        printf 'link:%s' "$(readlink -- "$1")"
    elif [[ -f $1 ]]; then
        printf 'file:%s:%s' "$(stat -c '%u:%g:%a' -- "$1")" "$(sha256sum <"$1" | cut -d ' ' -f1)"
    elif [[ ! -e $1 ]]; then
        printf 'absent'
    else
        die "Unexpected file type: $1."
    fi
}

if [[ $1 == --uninstall ]]; then
    inactive ngfw-engine.service
    [[ -d $pkg/backup && -f $pkg/before && -f $pkg/expected && -f $pkg/frr-directory ]] ||
        die 'M5 package journal is unavailable.'
    for path in "$unitdir/ngfw-engine.service.d/routing.conf" "$unitdir/ngfw-engine.service.d/zz-m5-delivery.conf" \
        /var/lib/ngfw/network-services/activation.json /var/lib/ngfw/network-services/wan-lease.json; do
        [[ ! -e $path && ! -L $path ]] || die "Resolve the installed profile or activation first: $path."
    done
    python3 - <<'PY'
import json
from pathlib import Path
path = Path('/var/lib/ngfw/running.json')
if path.exists():
    image = json.loads(path.read_bytes())
    for name in ('config', 'previous'):
        if (image.get(name) or {}).get('network_services') is not None:
            raise SystemExit('Commit a legacy-compatible Running and Previous before uninstall.')
PY
    mapfile -t before <"$pkg/before"
    mapfile -t expected <"$pkg/expected"
    [[ ${#before[@]} == "${#dest[@]}" && ${#expected[@]} == "${#dest[@]}" ]] ||
        die 'M5 package journal has an unexpected shape.'
    for i in "${!dest[@]}"; do
        actual=$(fingerprint "${dest[i]}")
        [[ $actual == "${expected[i]}" || $actual == "${before[i]}" ]] ||
            die "Package file changed outside the installer: ${dest[i]}."
        [[ $(fingerprint "$pkg/backup/$i") == "${before[i]}" ]] || die 'M5 backup failed its integrity check.'
    done
    read -r frr_uid frr_gid <"$pkg/frr-directory"
    [[ $frr_uid =~ ^[0-9]+$ && $frr_gid =~ ^[0-9]+$ ]] || die 'Invalid FRR directory journal.'
    owner=$(stat -c '%u:%g' -- /etc/frr)
    current_frr_gid=$(getent group frr | cut -d: -f3)
    [[ $owner == "$frr_uid:$frr_gid" || $owner == "0:$current_frr_gid" ]] ||
        die 'FRR directory owner changed outside the installer.'
    for i in "${!dest[@]}"; do
        if [[ $(fingerprint "${dest[i]}") != "${before[i]}" ]]; then
            if [[ ${before[i]} == absent ]]; then
                rm -f -- "${dest[i]}"
            else
                stage=$(mktemp -- "$(dirname "${dest[i]}")/.m5-restore.XXXXXX")
                cp -a -- "$pkg/backup/$i" "$stage"
                mv -fT -- "$stage" "${dest[i]}"
            fi
        fi
    done
    chown -- "$frr_uid:$frr_gid" /etc/frr
    if [[ -f $pkg/traversal-owners ]]; then
        while read -r account; do
            [[ $account == frr || $account == ngfw-haproxy ]] || die 'Invalid traversal journal.'
            entry=$(getfacl -cp /etc/ngfw | awk -v a="$account" -F: '$1=="user" && $2==a {print $3}')
            if [[ $entry == --x ]]; then
                setfacl -n -x "u:$account" /etc/ngfw
            fi
        done <"$pkg/traversal-owners"
    fi
    systemctl daemon-reload
    printf '%s\n' 'Restored owned files. Package journal and generated data are available for review.'
    exit 0
fi

[[ ! -e $pkg/before ]] || die 'A prior M5 package operation already has a journal.'
helper=$2
[[ -f $helper && ! -L $helper ]] || die 'Supply a regular Linux ngfw-ha-health binary.'
frrver=$(dpkg-query -W -f='${Version}' frr)
toolsver=$(dpkg-query -W -f='${Version}' frr-pythontools)
[[ $frrver == 8.4.4-* && $toolsver == "$frrver" ]] || die 'FRR packages do not match the pinned family.'
haproxyver=$(dpkg-query -W -f='${Version}' haproxy)
keepalivedver=$(dpkg-query -W -f='${Version}' keepalived)
[[ $haproxyver == 2.8.30-* && $keepalivedver == 1:2.2.8-1build2 ]] ||
    die 'Delivery packages do not match the pinned profile.'
for unit in frr haproxy keepalived; do
    boot=$(systemctl show --value --property=UnitFileState "$unit.service")
    [[ $boot == disabled || $boot == masked || $boot == static ]] ||
        die "Disable autonomous package startup first: $unit.service."
done
[[ $(systemctl show --value --property=UnitFileState frr.service) == disabled ]] ||
    die 'FRR must be installed and disabled so the engine can start its fixed unit.'
[[ ! -L $active && ! -e $active/frr.conf ]] || die 'A generated FRR configuration already exists.'

for i in "${!dest[@]}"; do
    path=${dest[i]}
    [[ ! -L $path ]] || die "Foreign symlink: $path."
    if (( i < 2 )); then
        want=$(dpkg-query -W -f='${Conffiles}' frr | awk -v p="$path" '$1==p {print $2}')
        [[ -f $path && -n $want && $(md5sum <"$path" | cut -d ' ' -f1) == "$want" ]] ||
            die "FRR conffile differs from the vendor package: $path."
    else
        [[ ! -e $path ]] || die "Existing unmanaged file: $path."
    fi
done

delivery=$root/deploy/m5/delivery
routing=$root/deploy/m5/routing
frr_gid=$(getent group frr | cut -d: -f3)
[[ $frr_gid =~ ^[1-9][0-9]*$ ]] || die 'Invalid local FRR group.'
acl_required=false
if [[ $(stat -c '%a' /etc/ngfw) != *[1357] ]]; then
    command -v getfacl >/dev/null && command -v setfacl >/dev/null ||
        die 'Install the Ubuntu acl package for scoped /etc/ngfw traversal.'
    acl_required=true
fi
if [[ $1 == --dry-run ]]; then
    printf '%s\n' 'Package validation passed. Staged paths:' "${dest[@]}" "$active/frr.conf"
    exit 0
fi

stat -c '%u %g' -- /etc/frr >"$pkg/frr-directory"
if $acl_required; then
    for account in frr ngfw-haproxy; do
        if ! getfacl -cp /etc/ngfw | awk -F: -v a="$account" '$1=="user" && $2==a {present=1} END {exit !present}'; then
            printf '%s\n' "$account" >>"$pkg/traversal-owners"
        fi
    done
fi
mkdir -- "$pkg/backup"
for i in "${!dest[@]}"; do
    path=${dest[i]}
    if [[ -f $path ]]; then cp -a -- "$path" "$pkg/backup/$i"; fi
    fingerprint "$path"
    printf '\n'
done >"$pkg/before"

# Record the exact output before touching the managed files.
for i in "${!dest[@]}"; do
    path=${dest[i]}
    gid=0
    mode=644
    case "$i" in
        0) source_file="$routing/frr-daemons"; gid=$frr_gid; mode=640 ;;
        1) printf 'link:%s\n' "$active/frr.conf"; continue ;;
        2) source_file="$routing/frr.conf" ;;
        3) source_file="$routing/vtysh.conf"; gid=$frr_gid; mode=640 ;;
        4|5|6) source_file="$delivery/$(basename -- "$path")" ;;
        7) source_file="$delivery/ngfw-m5-delivery.sysusers" ;;
        8) source_file="$delivery/ngfw-m5-delivery.tmpfiles" ;;
        9) source_file="$helper"; mode=755 ;;
        10) source_file="$routing/ngfw-m5-routing.tmpfiles" ;;
    esac
    printf 'file:0:%s:%s:%s\n' "$gid" "$mode" "$(sha256sum <"$source_file" | cut -d ' ' -f1)"
done >"$pkg/expected"
sync -f "$pkg"
install -d -m 0755 "$unitdir/frr.service.d" /etc/tmpfiles.d
install -d -o root -g frr -m 0750 "$active"
chown -- root:frr /etc/frr
install -o root -g frr -m 0640 "$routing/frr-daemons" "${dest[0]}"
install -o root -g frr -m 0640 /dev/null "$active/frr.conf"
ln -sfn -- "$active/frr.conf" "${dest[1]}"
install -m 0644 "$routing/frr.conf" "${dest[2]}"
install -o root -g frr -m 0640 "$routing/vtysh.conf" "${dest[3]}"
install -m 0644 "$routing/ngfw-m5-routing.tmpfiles" "${dest[10]}"
if $acl_required && ! runuser -u frr -- test -x /etc/ngfw; then
    setfacl -n -m u:frr:--x /etc/ngfw
fi
bash "$root/scripts/stage-m5-delivery-linux.sh" "$helper"
systemd-tmpfiles --create "${dest[10]}"
runuser -u frr -- test -r "$active/frr.conf" ||
    die 'FRR cannot read the staged configuration.'
printf '%s\n' 'M5 units staged. Follow the installed profile verification before opting in.'
