#!/usr/bin/env bash
set -eu
test -f /.dockerenv
: "${NGFW_M5_LAB_TOKEN:?Use an isolated lab token}"
systemctl mask frr.service haproxy.service keepalived.service
mkdir -p /etc/ngfw/network-services/profiles /etc/ngfw/network-services/secrets /etc/systemd/system/ngfw-engine.service.d
mkdir -p /etc/sysusers.d /usr/local/lib/ngfw /var/lib/ngfw/management /var/log/ngfw
printf '%s\n' 'u ngfw - "Isolated M5 API" /nonexistent /usr/sbin/nologin' \
    'g ngfw-proxy -' >/etc/sysusers.d/ngfw-lab.conf
systemd-sysusers /etc/sysusers.d/ngfw-lab.conf
chown root:ngfw /var/lib/ngfw
chmod 0750 /var/lib/ngfw
chown ngfw:ngfw /var/lib/ngfw/management /var/log/ngfw
chmod 0750 /var/lib/ngfw/management /var/log/ngfw
install -m 0755 /bins/ngfw-engine /bins/ngfw-api /usr/local/lib/ngfw/
install -m 0644 /source/deploy/ngfw-engine.service /source/deploy/ngfw-api.service /etc/systemd/system/
install -m 0644 /source/deploy/m5/delivery/engine-delivery.conf /etc/systemd/system/ngfw-engine.service.d/zz-m5-delivery.conf
bash /source/scripts/stage-m5-delivery-linux.sh /bins/ngfw-ha-health
umask 077
cat >/etc/ngfw/ngfw.env <<'ENV'
NGFW_STATE_DIR=/var/lib/ngfw
NGFW_CONFIG=/etc/ngfw/m5-lab-baseline.json
NGFW_M5_ROUTING=1
NGFW_API_ADDR=127.0.0.1:18000
ENV
case "$NGFW_M5_LAB_TOKEN" in
    *[!a-zA-Z0-9_-]*) echo 'Use an alphanumeric lab token' >&2; exit 2 ;;
esac
printf 'NGFW_API_TOKEN=%s\n' "$NGFW_M5_LAB_TOKEN" >>/etc/ngfw/ngfw.env
chgrp ngfw /etc/ngfw/ngfw.env
chmod 0640 /etc/ngfw/ngfw.env
python3 - <<'PY'
import pathlib as P, hashlib as H, json as J, subprocess as S
src=P.Path('/source/internal/config/testdata/m5-editor.json')
cfg=J.loads(src.read_text())
cfg['interfaces']=[x for x in cfg['interfaces'] if x['id'] != 'wan1']
n=cfg.pop('network_services')
p=P.Path('/etc/ngfw/m5-lab-baseline.json')
p.write_text(J.dumps(cfg))
p.chmod(0o644)
n['enabled']=True
for key in ['wan','routing']: n.pop(key)
lb=n['load_balancer']
lb['enabled']=True
be=lb['backends'][0]
be['tls']={'enabled':False}
be['health']={'kind':'HTTP','uri':'/','interval_ms':500,'rise':1,'fall':1}
lb['services']=[dict(id='plain',listen_address='192.0.2.2',port=18080,mode='HTTP',tls_mode='NONE',backend_id='web',access=dict(source_zones=['wan'],source_cidrs=['192.0.2.0/24'],inspection_mode='DELIVERY_ONLY'))]
ha=n['ha']
ha.update(enabled=True,groups=[dict(id='vip1',interface_id='wan0',vrid=51,addresses=['192.0.2.254/24'],local_address='192.0.2.2',peers=['192.0.2.3'],priority=100,advert_seconds=1,preempt=False,track_subsystems=['HAPROXY'])],sync_groups=[])
cfg['network_services']=n
P.Path('/etc/ngfw/m5-lab-target.json').write_text(J.dumps(cfg))
for pkg, pid, paths in (
    ('haproxy','ubuntu-24.04-haproxy-2.8',['/usr/sbin/haproxy','/etc/systemd/system/ngfw-haproxy.service']),
    ('keepalived','ubuntu-24.04-keepalived-2.2.8',['/usr/sbin/keepalived','/etc/systemd/system/ngfw-keepalived.service','/etc/systemd/system/ngfw-keepalived-preflight@.service','/usr/libexec/ngfw/ngfw-ha-health']),
):
    version=S.check_output(['dpkg-query','-W','-f=${Version}',pkg],text=True)
    manifest=dict(schema=1,id=pid,version=version,native_verified=True,files={f:H.sha256(P.Path(f).read_bytes()).hexdigest() for f in paths})
    P.Path(f'/etc/ngfw/network-services/profiles/{pkg}.json').write_text(J.dumps(manifest))
PY
ip netns add client
ip netns add origin
ip link add eth0 type veth peer name peer0 netns client
ip link add eth1 type veth peer name peer1 netns origin
ip link add eth2 type dummy
ip -n client link set lo up
ip -n client link set peer0 up
ip -n client address add 192.0.2.3/24 dev peer0
ip -n origin link set lo up
ip -n origin link set peer1 up
ip -n origin address add 10.10.0.10/24 dev peer1
mkdir -p /tmp/origin
printf 'sentinel-m5-origin\n' >/tmp/origin/index.html
systemd-run --quiet --unit=m5-origin /usr/sbin/ip netns exec origin /usr/bin/python3 -m http.server 18081 --bind 10.10.0.10 --directory /tmp/origin
systemctl daemon-reload
systemctl start ngfw-engine.service ngfw-api.service
