#!/usr/bin/env bash
set -euo pipefail
umask 077

if [[ $# != 2 || $1 != --output || -z $2 ]]; then
    printf 'Usage: %s --output NEW_DIRECTORY\n' "$0" >&2
    exit 2
fi
mkdir -- "$2"
out=$(realpath -- "$2")

check=0
assert() {
    local label=$1
    shift
    if "$@"; then
        printf 'PASS %s\n' "$label" | tee -a "$out/checks.log"
    else
        printf 'FAIL %s\n' "$label" | tee -a "$out/checks.log"
        check=1
    fi
}

os_ok() {
    local ID VERSION_ID
    . /etc/os-release
    [[ $ID == ubuntu && $VERSION_ID == 24.04 && $(uname -m) == x86_64 ]]
}

package_inventory() {
    timeout 5s dpkg-query -W -f='${Package}\t${Version}\t${db:Status-Status}\n' \
        frr frr-pythontools haproxy keepalived iproute2 nftables >"$out/packages.tsv" &&
        awk -F '\t' '
            $3 != "installed" { bad=1 }
            $1 == "frr" && $2 !~ /^8\.4\.4-/ { bad=1 }
            $1 == "frr-pythontools" && $2 !~ /^8\.4\.4-/ { bad=1 }
            $1 == "haproxy" && $2 !~ /^2\.8\.30-/ { bad=1 }
            $1 == "keepalived" && $2 != "1:2.2.8-1build2" { bad=1 }
            END { exit(bad || NR != 6) }
        ' "$out/packages.tsv"
}

capabilities() {
    local unit=$1 expected=$2 pid
    pid=$(timeout 4s systemctl show --property=MainPID --value "$unit") &&
        [[ $pid =~ ^[1-9][0-9]*$ ]] &&
        awk '/^(Uid|Gid|CapEff|CapBnd|NoNewPrivs):/' "/proc/$pid/status" >"$out/$unit.process" &&
        awk -v want="$expected" '
            $1 == "CapEff:" { eff=$2 }
            $1 == "CapBnd:" { bound=$2 }
            $1 == "NoNewPrivs:" { nnp=$2 }
            END { exit(eff != want || bound != want || nnp != 1) }
        ' "$out/$unit.process"
}

inactive_daemon() {
    local unit=$1 state boot
    state=$(timeout 4s systemctl show --property=ActiveState --value "$unit") &&
        boot=$(timeout 4s systemctl show --property=UnitFileState --value "$unit") &&
        printf '%s\t%s\t%s\n' "$unit" "$state" "$boot" >>"$out/daemons.tsv" &&
        [[ $state == inactive && ( $boot == disabled || $boot == static || $boot == masked ) ]]
}

unit_profile() {
    local -a units=(
        /etc/systemd/system/ngfw-haproxy.service
        /etc/systemd/system/ngfw-keepalived.service
        /etc/systemd/system/ngfw-keepalived-preflight@.service
    )
    timeout 10s systemd-analyze verify "${units[@]}" >"$out/unit-check.log" 2>&1 &&
        sha256sum -- "${units[@]}" /etc/systemd/system/frr.service.d/ngfw.conf \
            /usr/sbin/haproxy /usr/sbin/keepalived /usr/libexec/ngfw/ngfw-ha-health \
            /usr/bin/vtysh /usr/lib/frr/frr-reload.py >"$out/installed.sha256"
}

date -u +%FT%TZ >"$out/observed-at"
uname -srm >"$out/kernel"
assert 'Ubuntu 24.04 x86_64' os_ok
assert 'installed package versions' package_inventory
assert 'fixed service units and hashes' unit_profile
assert 'engine capability bound' capabilities ngfw-engine.service 0000000000001000
assert 'API capability bound' capabilities ngfw-api.service 0000000000000000
for unit in frr.service ngfw-haproxy.service ngfw-keepalived.service; do
    assert "$unit inactive and disabled" inactive_daemon "$unit"
done
exit "$check"
