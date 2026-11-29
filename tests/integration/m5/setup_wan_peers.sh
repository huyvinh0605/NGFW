#!/usr/bin/env bash
set -eu
test -f /.dockerenv
test ! -e /run/m5-dual-uplink.ready
systemctl is-active --quiet ngfw-engine
for unit in ngfw-haproxy ngfw-keepalived; do
    if systemctl is-active --quiet "$unit"; then
        echo 'Disable delivery through the lab API before reusing the client namespace.' >&2
        exit 1
    fi
done
install -d -o root -g frr -m 0750 /etc/ngfw/network-services/active/routing /run/ngfw-m5/frr-reload
install -d -o frr -g frr -m 0750 /var/lib/frr /var/log/frr
install -d /etc/systemd/system/frr.service.d
chown root:frr /etc/frr
chmod 0750 /etc/frr
install -o root -g frr -m 0640 /source/deploy/m5/routing/frr-daemons /etc/frr/daemons
install -m 0644 /source/deploy/m5/routing/frr.conf /etc/systemd/system/frr.service.d/ngfw.conf
install -o root -g frr -m 0640 /source/deploy/m5/routing/vtysh.conf /etc/ngfw/network-services/active/routing/
install -o root -g frr -m 0640 /dev/null /etc/ngfw/network-services/active/routing/frr.conf
if [ -e /etc/frr/frr.conf ]; then mv /etc/frr/frr.conf /etc/frr/frr.conf.before-m5; fi
ln -s /etc/ngfw/network-services/active/routing/frr.conf /etc/frr/frr.conf
cat > /etc/systemd/system/ngfw-engine.service.d/frr-lab.conf <<'EOF'
[Service]
SupplementaryGroups=frr frrvty
ReadWritePaths=/etc/ngfw/network-services/active/routing
EOF
systemctl unmask frr.service
systemctl disable frr.service
systemctl daemon-reload
umask 077
python3 - <<'PY'
import hashlib,json,pathlib,subprocess
paths=['/usr/bin/vtysh','/usr/lib/frr/frr-reload.py','/usr/lib/frr/zebra','/usr/lib/frr/bgpd','/usr/lib/frr/ospfd','/usr/lib/frr/bfdd','/etc/frr/daemons','/etc/systemd/system/frr.service.d/ngfw.conf','/etc/ngfw/network-services/active/routing/vtysh.conf']
m=dict(schema=1,id='ubuntu-24.04-frr-8.4.4',version=subprocess.check_output(['dpkg-query','-W','-f=${Version}','frr'],text=True),native_verified=True,files={p:hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest() for p in paths})
pathlib.Path('/etc/ngfw/network-services/profiles/frr.json').write_text(json.dumps(m))
PY
ip netns add peer2
ip link add eth3 type veth peer name peer2-link netns peer2
ip -n peer2 link set lo up
ip -n peer2 link set peer2-link up
ip -n peer2 addr add 198.18.0.1/24 dev peer2-link
ip -n origin route replace default via 10.10.0.1
for ns in client peer2; do
    case "$ns" in
        client) router=192.0.2.3; ngfw=192.0.2.2 ;;
        peer2) router=198.18.0.1; ngfw=198.18.0.2 ;;
    esac
    ip -n "$ns" addr add 203.0.113.20/24 dev lo
    ip -n "$ns" route replace 10.10.0.0/24 via "$ngfw"
    dir="/run/frr-$ns"
    install -d -o frr -g frr -m 0750 "$dir"
    cat >"$dir/bgpd.conf" <<EOF
router bgp 65001
 bgp router-id $router
 no bgp ebgp-requires-policy
 no bgp network import-check
 neighbor $ngfw remote-as 65000
 neighbor $ngfw bfd
 address-family ipv4 unicast
  network 203.0.113.0/24
 exit-address-family
EOF
    chown frr:frr "$dir/bgpd.conf"
    install -o frr -g frr -m 0640 /dev/null "$dir/empty.conf"
    for daemon in zebra bfdd bgpd; do
        cfg="$dir/empty.conf"
        if [ "$daemon" = bgpd ]; then cfg="$dir/bgpd.conf"; fi
        systemd-run --quiet --unit="m5-${ns}-${daemon}" --property="NetworkNamespacePath=/run/netns/$ns" "/usr/lib/frr/$daemon" --vty_socket "$dir" -z "$dir/zserv.api" -i "$dir/$daemon.pid" -f "$cfg" -A 127.0.0.1
        for i in 1 2 3 4 5 6 7 8; do test -S "$dir/$daemon.vty" && break; sleep .2; done
        test -S "$dir/$daemon.vty"
    done
    mkdir -p "/run/web-$ns"
    printf "%s\n" "$ns" >"/run/web-$ns/index.html"
    systemd-run --quiet --unit="m5-web-$ns" --property="NetworkNamespacePath=/run/netns/$ns" /usr/bin/python3 -m http.server 18081 --bind 203.0.113.20 --directory "/run/web-$ns"
done
systemctl restart ngfw-engine
touch /run/m5-dual-uplink.ready
