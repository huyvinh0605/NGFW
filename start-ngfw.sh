#!/usr/bin/env bash
set -Eeuo pipefail

ui_url=http://127.0.0.1:5192
state=/var/lib/ngfw
etc=/etc/ngfw
bin=/usr/local/lib/ngfw
ui=/opt/enel/frontend
entry=$bin/start-ngfw.sh
services=(ngfw-suricata-ids.service ngfw-suricata-ips.service ngfw-suricata-retention.timer ngfw-engine.service ngfw-api.service enel-ui.service)

# Optional: alert-only flow classifier. The firewall must start without it.
flow_ml=/opt/enel/flow-ml
flow_ml_unit=ngfw-flow-ml.service

die() { printf '%s\n' "ENEL: $*" >&2; exit 1; }

usage() {
  cat <<'EOF'
ENEL Firewall on Ubuntu Server 24.04 (amd64)

  sudo ./start-ngfw.sh                             Install on the ENEL VM topology or start
  sudo ./start-ngfw.sh --config /path/to/lab.json   Install with a different topology
  ./start-ngfw.sh --help

Optional during first install:
  --web-bundle DIR   Use an existing ENEL bundle containing manifest.json.
                     Otherwise build against the pinned Squid, ModSecurity and CRS.
EOF
}


sensor() (
mode="${1:-}"
case "$mode" in
  ids|ips) ;;
  *) echo "usage: $0 ids|ips" >&2; exit 2 ;;
esac

suricata_binary="${NGFW_SURICATA_BINARY:-/usr/bin/suricata}"
config_root="${NGFW_INSPECTION_CONFIG_ROOT:-/etc/ngfw/inspection}"
runtime_root="${NGFW_INSPECTION_ROOT:-/var/lib/ngfw/inspection}"
config_path="$config_root/$mode.yaml"
runtime_path="$runtime_root/$mode"

if [[ ! -x "$suricata_binary" ]]; then
  echo "Suricata binary is unavailable: $suricata_binary" >&2
  exit 1
fi
if [[ ! -r "$config_path" ]]; then
  echo "Suricata configuration is unavailable: $config_path" >&2
  exit 1
fi

umask 0027
mkdir -p -- "$runtime_path"
chmod 0750 "$runtime_path"
rm -f -- "$runtime_path/control.sock"

# Keep records from different Suricata processes in separate source epochs.
# Rotate the old file before publishing the new epoch; ngfw-engine drains an
# already-open old descriptor and then starts the new file at offset zero.
if [[ -s "$runtime_path/eve.json" ]]; then
  rotation_stamp=$(date -u +%Y%m%dT%H%M%S)
  mv -- "$runtime_path/eve.json" "$runtime_path/eve.json.startup-$rotation_stamp-$$"
else
  rm -f -- "$runtime_path/eve.json"
fi
epoch=$(cat /proc/sys/kernel/random/uuid)
epoch_tmp=$(mktemp "$runtime_path/.sensor.epoch.XXXXXX")
printf '%s\n' "$epoch" > "$epoch_tmp"
chmod 0640 "$epoch_tmp"
mv -f -- "$epoch_tmp" "$runtime_path/sensor.epoch"

common_args=(
  -c "$config_path"
  -l "$runtime_path"
  --runmode workers
)

# Type=simple tracks this foreground process directly. An explicit Suricata
# pidfile survives initialization failures and would block every subsequent
# systemd retry even though the previous process has exited.

if [[ "$mode" == "ids" ]]; then
  # NFLOG copies can precede checksum completion by NIC offload. Suricata's
  # NFLOG backend does not carry the skb checksum flags into its packet, so
  # checksum validation here can discard real payload visible to the kernel.
  # This override applies only to passive copies; NFQUEUE keeps its checks.
  exec "$suricata_binary" "${common_args[@]}" --nflog=100 -k none
fi
exec "$suricata_binary" "${common_args[@]}" -q 100
)

rotate_sensor_logs() (
root=${NGFW_INSPECTION_ROOT:-/var/lib/ngfw/inspection}
rotate_bytes=${NGFW_EVE_ROTATE_BYTES:-33554432}
retention_bytes=${NGFW_INSPECTION_RETENTION_BYTES:-268435456}
retention_days=${NGFW_INSPECTION_RETENTION_DAYS:-1}
rotation_grace_seconds=${NGFW_EVE_ROTATION_GRACE_SECONDS:-120}
lock=/run/ngfw/inspection-retention.lock

case "$root" in
  /var/lib/ngfw/inspection|/var/lib/ngfw/inspection/) ;;
  *) printf 'refusing unmanaged inspection root: %s\n' "$root" >&2; exit 2 ;;
esac
[[ "$rotate_bytes" =~ ^[0-9]+$ && "$retention_bytes" =~ ^[0-9]+$ && "$retention_days" =~ ^[0-9]+$ && "$rotation_grace_seconds" =~ ^[0-9]+$ ]] || {
  echo 'retention limits must be non-negative integers' >&2
  exit 2
}

mkdir -p /run/ngfw
if ! mkdir "$lock" 2>/dev/null; then
  exit 0
fi
trap 'rmdir "$lock" 2>/dev/null || true' EXIT

rotate_sensor() {
  local mode=$1 directory="$root/$1" current="$root/$1/eve.json" unit="ngfw-suricata-$1.service"
  [[ -d "$directory" ]] || return 0
  local size=0
  if [[ -f "$current" ]]; then
    size=$(stat -c '%s' -- "$current")
  fi
  (( size >= rotate_bytes )) || return 0
  local stamp rotated
  stamp=$(date -u +%Y%m%dT%H%M%S)
  rotated="$directory/eve.json.$stamp-$$"
  mv -- "$current" "$rotated"
  # Type=simple owns the foreground process. Its MainPID is authoritative;
  # a leftover pidfile can refer to an exited or reused process.
  if systemctl is-active --quiet "$unit"; then
    systemctl kill --kill-whom=main --signal=HUP "$unit"
  fi
  printf 'rotated %s EVE to %s\n' "$mode" "$rotated"
}

rotate_sensor ids
rotate_sensor ips

prune_sensor() {
  local directory="$root/$1" total now candidate bytes modified
  [[ -d "$directory" ]] || return 0
  # Only files created by the launcher/rotator are eligible. Current EVE,
  # sockets, PID and epoch files are never selected.
  find "$directory" -maxdepth 1 -type f \( -name 'eve.json.*' -o -name 'fast.log.*' \) -mtime "+$retention_days" -delete
  total=$(du -sb -- "$directory" 2>/dev/null | awk '{print $1}')
  total=${total:-0}
  (( total > retention_bytes )) || return 0
  now=$(date +%s)
  while IFS= read -r candidate; do
    [[ -n "$candidate" && -f "$candidate" ]] || continue
    modified=$(stat -c '%Y' -- "$candidate")
    # The EVE reader may still hold the renamed file descriptor. Preserve a
    # bounded drain grace even when the byte target is temporarily exceeded.
    (( now - modified >= rotation_grace_seconds )) || continue
    bytes=$(stat -c '%s' -- "$candidate")
    rm -f -- "$candidate"
    (( total = total > bytes ? total - bytes : 0 ))
    (( total <= retention_bytes )) && break
  done < <(find "$directory" -maxdepth 1 -type f \( -name 'eve.json.*' -o -name 'fast.log.*' \) -printf '%T@ %p\n' | sort -n | cut -d' ' -f2-)
}

prune_sensor ids
prune_sensor ips
)

inspection_access() (
# Grant the dedicated M3 sensor search-only access through privileged parents.

root=''
if [[ ${1:-} == --root && $# == 2 ]]; then
  root=$(readlink -f -- "$2")
elif (($#)); then
  echo 'usage: start-ngfw.sh inspection-access [--root staged-filesystem]' >&2
  exit 2
fi
[[ $EUID -eq 0 ]] || { echo 'run as root' >&2; exit 1; }
for command in setfacl runuser id; do
  command -v "$command" >/dev/null || { echo "missing command: $command" >&2; exit 1; }
done
id ngfw-inspect >/dev/null
[[ $(id -u ngfw-inspect) != 0 ]] || { echo 'sensor account must not be root' >&2; exit 1; }

for parent in "$root/etc/ngfw" "$root/var/lib/ngfw"; do
  [[ -d $parent && ! -L $parent ]] || { echo "invalid appliance directory: $parent" >&2; exit 1; }
done
# No management group membership, world access, recursive ACLs or default ACLs.
# Preserve other named entries (including the M4 proxy's traversal grant).
setfacl -m u:ngfw-inspect:--x "$root/etc/ngfw" "$root/var/lib/ngfw"

sensor_test() { runuser -u ngfw-inspect -- test "$@"; }
for parent in "$root/etc/ngfw" "$root/var/lib/ngfw"; do
  if ! sensor_test -x "$parent" || sensor_test -r "$parent" || sensor_test -w "$parent"; then
    echo "sensor needs search-only access to $parent" >&2
    exit 1
  fi
done
for mode in ids ips; do
  config="$root/etc/ngfw/inspection/$mode.yaml"
  runtime="$root/var/lib/ngfw/inspection/$mode"
  if ! sensor_test -r "$config" || sensor_test -w "$config"; then
    echo "sensor needs read-only access to $config" >&2
    exit 1
  fi
  if ! sensor_test -x "$runtime" || ! sensor_test -w "$runtime"; then
    echo "sensor cannot write runtime directory $runtime" >&2
    exit 1
  fi
done
for relative in etc/ngfw/ngfw.env etc/ngfw/proxy.env var/lib/ngfw/running.json var/lib/ngfw/dataplane-applied.json; do
  path="$root/$relative"
  if [[ -e $path ]] && { sensor_test -r "$path" || sensor_test -w "$path"; }; then
    echo "sensor can access privileged file $path; correct its ownership/mode" >&2
    exit 1
  fi
done
for relative in var/lib/ngfw/management var/lib/ngfw/ca var/lib/ngfw/request-workers; do
  path="$root/$relative"
  if [[ -d $path ]] && sensor_test -x "$path"; then
    echo "sensor can enter private directory $path; correct its ownership/mode" >&2
    exit 1
  fi
done
echo 'M3 sensor access verified: config read-only, runtime writable, privileged state inaccessible'
)

network_ownership() (
# Give the engine exclusive ownership of its dataplane links. MGMT keeps its
# existing Netplan/networkd profile. No daemon is restarted by this helper.
config=''
root=/etc/systemd
apply=0
while (($#)); do
  case "$1" in
    --config) config=${2:?--config needs a path}; shift 2 ;;
    --root) root=${2:?--root needs a path}; shift 2 ;;
    --apply) apply=1; shift ;;
    *) echo 'Usage: start-ngfw.sh network-ownership --config FILE [--root /etc/systemd] [--apply]' >&2; exit 2 ;;
  esac
done
[[ -n "$config" && -r "$config" ]] || { echo 'a readable --config file is required' >&2; exit 2; }

# Validate all names/modes before creating directories or replacing any file.
jq -e '(.config // .) | .interfaces | type == "array" and
  all(.[]; (.system_name | type == "string" and test("^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}$")) and
    (.mode == "L3" or .mode == "VLAN_PARENT" or .mode == "VLAN_SUBINTERFACE" or .mode == "MANAGEMENT")) and
  ((map(.system_name) | unique | length) == length)' "$config" >/dev/null || {
  echo 'invalid/duplicate interface name or mode; no ownership files changed' >&2; exit 1;
}
names=$(jq -r '(.config // .).interfaces | map(select(.mode != "MANAGEMENT") | .system_name) | sort | join(" ")' "$config")
marker='# Managed by NGFW network ownership'
network_file="$root/network/05-ngfw-dataplane.network"
routing_file="$root/networkd.conf.d/90-ngfw-routing.conf"
for target in "$network_file" "$routing_file"; do
  if [[ -e "$target" ]] && ! grep -Fxq "$marker" "$target"; then
    printf 'refusing to overwrite non-NGFW file: %s\n' "$target" >&2
    exit 1
  fi
done

render_network() {
  printf '%s\n[Match]\nName=%s\n\n[Link]\nUnmanaged=yes\nRequiredForOnline=no\n' "$marker" "$names"
}
render_routing() {
  printf '%s\n[Network]\nManageForeignRoutes=no\nManageForeignRoutingPolicyRules=no\n' "$marker"
}
if [[ $apply -eq 0 ]]; then
  [[ -z "$names" ]] || render_network
  render_routing
  echo 'Preview only. Use --apply to install the displayed policy.'
  exit 0
fi

install -d -m 0755 "$root/network" "$root/networkd.conf.d"
temporary=$(mktemp -d)
trap 'rm -rf -- "$temporary"' EXIT
if [[ -n "$names" ]]; then
  render_network >"$temporary/dataplane.network"
  install -m 0644 "$temporary/dataplane.network" "$network_file"
else
  rm -f -- "$network_file"
fi
render_routing >"$temporary/routing.conf"
install -m 0644 "$temporary/routing.conf" "$routing_file"
printf 'Installed engine network ownership for: %s\nMGMT profiles retained. Reload networkd link configuration; routing policy is read on networkd restart.\n' "${names:-none}"
)

create_account() {
  local account=$1
  getent group "$account" >/dev/null || groupadd --system "$account"
  id "$account" >/dev/null 2>&1 || useradd --system --gid "$account" \
    --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin "$account"
  [[ $(id -u "$account") != 0 ]] || die "Invalid service account $account."
}

check_topology() {
  local config=$1 iface address
  jq -e '.interfaces | type == "array" and length > 0 and
    any(.[]; .mode == "MANAGEMENT" and .admin_state != false) and
    all(.[]; (.system_name | type == "string" and test("^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$")))' \
    "$config" >/dev/null || die "Use a lab configuration with a management interface."
  while IFS=$'\t' read -r iface address; do
    [[ -n "$iface" && -n "$address" ]] || die "Set a management IPv4 address in the configuration."
    ip -j -4 address show dev "$iface" | jq -e --arg address "$address" \
      'any(.[].addr_info[]?; (.local + "/" + (.prefixlen|tostring)) == $address)' >/dev/null \
      || die "Configure $address on management NIC $iface before running the installer."
  done < <(jq -r '.interfaces[] | select(.mode == "MANAGEMENT" and .admin_state != false) | [.system_name, .ipv4_addresses[0]] | @tsv' "$config")
  while IFS= read -r iface; do
    ip link show dev "$iface" >/dev/null || die "Linux NIC $iface is missing. Edit the lab configuration."
  done < <(jq -r '.interfaces[] | select(.mode != "VLAN_SUBINTERFACE") | .system_name' "$config")
}

install_inspection() {
  local config=$1 build=$2 home_net external_net mode hash epoch
  install -d -m 0750 -o root -g ngfw-inspect "$etc/inspection" "$etc/inspection/rules" "$state/inspection"
  home_net=$(jq -er '[.interfaces[] | select(.admin_state != false and .zone_id != "wan") |
    .ipv4_addresses[]? | select(contains(":") | not)] | unique |
    if length == 0 then "any" else "[" + join(",") + "]" end' "$config")
  # local-rate.rules match $EXTERNAL_NET -> $HOME_NET. With EXTERNAL_NET=any they also fire on
  # internal hosts. Negating HOME_NET is only valid once HOME_NET is concrete ("!any" is invalid).
  external_net='!$HOME_NET'
  [[ $home_net != any ]] || external_net=any
  for mode in ids ips; do
    install -d -m 0750 -o ngfw-inspect -g ngfw-inspect "$state/inspection/$mode"
    sed -e "s|HOME_NET: \"any\"|HOME_NET: \"$home_net\"|" \
      -e "s|EXTERNAL_NET: \"any\"|EXTERNAL_NET: \"$external_net\"|" \
      "deploy/inspection/$mode.yaml" > "$build/$mode.yaml"
    install -m 0640 -o root -g ngfw-inspect "$build/$mode.yaml" "$etc/inspection/$mode.yaml"
    install -m 0640 -o root -g ngfw-inspect "deploy/inspection/$mode-demo.rules" "$etc/inspection/rules/"
  done
  install -m 0640 -o root -g ngfw-inspect deploy/inspection/app-discovery.rules \
    deploy/inspection/local-rate.rules "$etc/inspection/rules/"
  cp deploy/inspection/manifest.json "$build/sensors.json"
  for mode in ids ips; do
    hash=$(sha256sum "$etc/inspection/$mode.yaml" "$etc/inspection/rules/app-discovery.rules" \
      "$etc/inspection/rules/$mode-demo.rules" "$etc/inspection/rules/local-rate.rules" | sha256sum | cut -d' ' -f1)
    epoch=$(cat /proc/sys/kernel/random/uuid)
    jq --arg mode "$mode" --arg hash "$hash" --arg epoch "$epoch" \
      '(.sensors[] | select(.id == $mode)) |= (.config_hash = $hash | .epoch = $epoch)' \
      "$build/sensors.json" > "$build/sensors.tmp"
    mv "$build/sensors.tmp" "$build/sensors.json"
  done
  install -m 0640 -o root -g ngfw-inspect "$build/sensors.json" "$etc/inspection/manifest.json"
  inspection_access
  for mode in ids ips; do
    runuser -u ngfw-inspect -- suricata -T -c "$etc/inspection/$mode.yaml" -l "$state/inspection/$mode"
  done
}

# The classifier only adds alerts, so a failure here is a warning, not a failed install.
install_flow_ml() {
  local model=ml/models/flow-behaviour-v1.joblib
  [[ -f "$model" ]] || { echo 'flow ML model is missing' >&2; return 1; }
  rm -rf -- "$flow_ml"
  install -d -m 0755 "$flow_ml" "$flow_ml/flow" "$flow_ml/models" || return 1
  install -m 0644 ml/flow/{worker,score_eve,features}.py ml/flow/requirements-worker.txt "$flow_ml/flow/" || return 1
  install -m 0644 "$model" "$flow_ml/models/" || return 1
  python3 -m venv "$flow_ml/venv" || return 1
  "$flow_ml/venv/bin/pip" install --no-cache-dir --disable-pip-version-check --only-binary=:all: \
    -r "$flow_ml/flow/requirements-worker.txt" || return 1
  install -d -m 0750 -o ngfw-inspect -g ngfw-inspect "$state/inspection/ml" || return 1
  install -m 0644 deploy/ngfw-flow-ml.service /etc/systemd/system/ || return 1
}

build_bundle() {
  local build=$1
  local squid_build=$build/squid-build
  printf '%s\n' 'Building pinned Squid and ModSecurity for Web Inspection.'
  python3 integrations/squid/prepare-build.py --workspace "$squid_build"
  bash "$squid_build/build.sh"

  python3 - "$build" <<'PY'
import hashlib
import json
import sys
import tarfile
import urllib.request
from pathlib import Path

root = Path(sys.argv[1])
pins = json.loads(Path("integrations/squid/upstream-lock.json").read_text())["components"]
for pin in pins:
    component = pin["component"]
    if component not in {"modsecurity", "crs"}:
        continue
    archive = root / (component + ".tar.gz")
    request = urllib.request.Request(pin["url"], headers={"User-Agent": "ENEL-build"})
    with urllib.request.urlopen(request, timeout=60) as download:
        data = download.read((64 << 20) + 1)
    if len(data) > 64 << 20 or hashlib.sha256(data).hexdigest() != pin["sha256"]:
        raise SystemExit("Invalid download for " + component)
    archive.write_bytes(data)
    if component == "modsecurity":
        target = root / "modsecurity-src"
        target.mkdir()
        with tarfile.open(archive) as source:
            source.extractall(target, filter="data")
PY
  (
    local modsource
    modsource=$(find "$build/modsecurity-src" -mindepth 1 -maxdepth 1 -type d -print -quit)
    [[ -f "$modsource/configure" ]] || die "ModSecurity source archive is incomplete."
    cd "$modsource"
    CFLAGS='-O2 -g0' CXXFLAGS='-O2 -g0' ./configure --prefix="$build/modsecurity" --with-yajl
    make -j2
    make install
  )
  PKG_CONFIG_PATH="$build/modsecurity/lib/pkgconfig" CGO_ENABLED=1 \
    go build -tags modsecurity -trimpath -o "$build/ngfw-web-worker" ./cmd/ngfw-web-worker
  mkdir -p "$build/bundles"
  python3 integrations/squid/package-bundle.py \
    --squid-build "$squid_build/squid-7.8" --worker "$build/ngfw-web-worker" \
    --library "$build/modsecurity/lib/libmodsecurity.so.3" --crs "$build/crs.tar.gz" \
    --output "$build/bundles"
}

install_bundle() {
  local source=$1 bundle_id
  bundle_id=$(jq -er '.id | select(test("^[a-z0-9_-][a-z0-9_.-]{0,63}$"))' "$source/manifest.json")
  [[ $(basename "$source") == "$bundle_id" ]] || die "The bundle directory must have the manifest ID as its name."
  install -d -m 0755 /opt/enel/web/bundles
  python3 - "$source" "/opt/enel/web/bundles/$bundle_id" <<'PY'
import hashlib
import json
import shutil
import sys
import tempfile
from pathlib import Path, PurePosixPath

source, target = map(Path, sys.argv[1:])
manifest = (source / "manifest.json").read_bytes()
entries = json.loads(manifest)["files"]
if len(entries) > 1024 or sum(int(entry["bytes"]) for entry in entries) > 256 << 20:
    raise SystemExit("Bundle exceeds size or entry limit")
seen = set()
for entry in entries:
    path = PurePosixPath(entry["path"])
    if path.is_absolute() or ".." in path.parts or path in seen or not path.parts or path == PurePosixPath("manifest.json"):
        raise SystemExit("Invalid bundle path")
    original = source / path
    if not original.is_file() or original.stat().st_size > 128 << 20:
        raise SystemExit("Invalid bundle artifact " + str(path))
    if original.stat().st_size != int(entry["bytes"]):
        raise SystemExit("Wrong artifact size for " + str(path))
    with original.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != entry["sha256"]:
            raise SystemExit("Wrong artifact digest for " + str(path))
    seen.add(path)
if not {PurePosixPath(name) for name in ("bin/squid", "bin/ngfw-web-worker", "lib/libmodsecurity.so.3")} <= seen:
    raise SystemExit("Missing binary or library in Web Inspection bundle")
with tempfile.TemporaryDirectory(prefix=".bundle-", dir=target.parent) as temporary:
    staging = Path(temporary) / target.name
    staging.mkdir(mode=0o755)
    for entry in entries:
        path = entry["path"]
        output = staging / path
        output.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source / path, output)
        output.chmod(0o555 if entry["kind"] == "BINARY" else 0o444)
    metadata = staging / "manifest.json"
    metadata.write_bytes(manifest)
    metadata.chmod(0o444)
    staging.rename(target)
PY
  printf '%s\n' "$bundle_id" > "$etc/web-bundle-id"
  sha256sum "/opt/enel/web/bundles/$bundle_id/manifest.json" | cut -d' ' -f1 > "$etc/web-bundle-digest"
}


prepare_web() {
  local cgroup=/sys/fs/cgroup/enelweb.slice bundle_id digest ca_fingerprint namespace daemon_digest temp
  read -r bundle_id < "$etc/web-bundle-id"
  read -r digest < "$etc/web-bundle-digest"
  [[ $(sha256sum "/opt/enel/web/bundles/$bundle_id/manifest.json" | cut -d' ' -f1) == "$digest" ]] \
    || die "Web Inspection manifest digest changed."
  [[ -e "$cgroup/cgroup.subtree_control" ]] || die "The Web Inspection cgroup slice is unavailable."
  printf '%s\n' '+cpu +memory +pids' > "$cgroup/cgroup.subtree_control"
  install -d -m 0755 /run/enel-inspection /run/enel-inspection/stages /run/enel-inspection/sockets
  namespace=$(stat -Lc %i /proc/self/ns/net)
  daemon_digest=$(sha256sum "$bin/ngfw-web-inspection" | cut -d' ' -f1)
  ca_fingerprint=$(openssl x509 -in "$etc/web-tls/ca.crt" -outform DER | sha256sum | cut -d' ' -f1)
  temp=$(mktemp "$etc/.web.XXXXXX")
  jq -n --arg id "$bundle_id" --arg digest "$digest" --arg daemon "$bin/ngfw-web-inspection" \
    --arg daemon_digest "$daemon_digest" --arg cgroup "$cgroup" --arg fingerprint "$ca_fingerprint" \
    --argjson uid "$(id -u enel-web)" --argjson gid "$(id -g enel-web)" --argjson ns "$namespace" '
    def limits($m; $p; $cpu): {MemoryBytes: ($m * 1048576), PIDs: $p, CPUQuotaMicros: $cpu, CPUPeriodMicros: 100000};
    {version: 2, bundle_root: "/opt/enel/web/bundles", bundle: {ID: $id, ManifestSHA256: $digest},
     stage_root: "/run/enel-inspection/stages", socket_root: "/run/enel-inspection/sockets",
     cgroup_parent: $cgroup, daemon_path: $daemon, daemon_sha256: $daemon_digest,
     daemon: limits(192; 64; 100000), squid: limits(384; 96; 200000), native: limits(256; 32; 150000),
     capacity: {Workers: 16, MemoryBytes: 3221225472, PIDs: 1024},
     squid_start: {UID: $uid, GID: $gid, NamespaceInode: $ns},
     internal_listener: "127.0.0.1:3140",
     tls: {certificate: "/etc/ngfw/web-tls/ca.crt", key: "/etc/ngfw/web-tls/ca.key", fingerprint: $fingerprint}}
    ' > "$temp"
  chmod 0600 "$temp"
  mv "$temp" "$etc/web-deployment.json"
}

run_ui() {
  export NEXT_TELEMETRY_DISABLED=1
  export ENEL_NGFW_DASHBOARD_CREDENTIAL="${NGFW_API_TOKEN:?Missing API credential}"
  export NGFW_API_URL="http://${NGFW_API_ADDR:?Missing API address}"
  unset NGFW_API_TOKEN NGFW_ADMIN_USER NGFW_ADMIN_PASSWORD
  cd "$ui"
  exec /usr/bin/node node_modules/next/dist/bin/next start -H 127.0.0.1 -p 5192
}

install_units() {
  local mode
  install -m 0644 deploy/ngfw-engine.service deploy/ngfw-api.service \
    deploy/ngfw-suricata-{ids,ips,retention}.service deploy/ngfw-suricata-retention.timer \
    /etc/systemd/system/
  for mode in ids ips; do
    sed -i "s|^ExecStart=.*|ExecStart=$entry sensor $mode|" "/etc/systemd/system/ngfw-suricata-$mode.service"
  done
  sed -i "s|^ExecStart=.*|ExecStart=$entry rotate-logs|" /etc/systemd/system/ngfw-suricata-retention.service
  install -d -m 0755 /etc/systemd/system/ngfw-engine.service.d
  install -m 0644 deploy/ngfw-engine-inspection.conf /etc/systemd/system/ngfw-engine.service.d/inspection.conf
  cat > /etc/systemd/system/enelweb.slice <<'EOF'
[Unit]
Description=ENEL Web Inspection resource limits

[Slice]
CPUAccounting=yes
MemoryAccounting=yes
TasksAccounting=yes
EOF
  cat > /etc/systemd/system/ngfw-engine.service.d/enel-web.conf <<'EOF'
[Unit]
Requires=enelweb.slice
After=enelweb.slice

[Service]
ExecStartPre=+/usr/local/lib/ngfw/start-ngfw.sh prepare-web
UMask=0007
CapabilityBoundingSet=CAP_NET_ADMIN CAP_CHOWN CAP_DAC_OVERRIDE CAP_SETUID CAP_SETGID CAP_KILL
ReadWritePaths=/run/enel-inspection /sys/fs/cgroup/enelweb.slice /var/log/enel-modsecurity
EOF
  # systemd sets up the service mount namespace before ExecStartPre.
  cat > /etc/tmpfiles.d/enel-inspection.conf <<'EOF'
d /run/enel-inspection 0755 root root -
d /run/enel-inspection/stages 0755 root root -
d /run/enel-inspection/sockets 0755 root root -
EOF
  systemd-tmpfiles --create /etc/tmpfiles.d/enel-inspection.conf
  cat > /etc/systemd/system/enel-ui.service <<'EOF'
[Unit]
Description=ENEL Firewall management console
After=ngfw-api.service
Requires=ngfw-api.service

[Service]
Type=simple
User=enel-ui
Group=enel-ui
EnvironmentFile=/etc/ngfw/ngfw.env
ExecStart=/usr/local/lib/ngfw/start-ngfw.sh ui
Restart=on-failure
RestartSec=2
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
UMask=0077
ReadWritePaths=/opt/enel/frontend/.next/cache

[Install]
WantedBy=multi-user.target
EOF
}

start_services() {
  local attempts=0 service
  systemctl start "${services[@]}"
  until curl -fsS --max-time 2 http://127.0.0.1:8080/api/v1/health >/dev/null 2>&1 \
    && curl -fsS --max-time 2 "$ui_url/api/sentinel/dashboard" >/dev/null 2>&1; do
    ((attempts+=1))
    ((attempts < 30)) || die "Dashboard or API is unavailable. Inspect journalctl -u ngfw-engine -u ngfw-api -u enel-ui."
    sleep 1
  done
  for service in "${services[@]}"; do
    systemctl is-active --quiet "$service" || die "$service is inactive. Inspect journalctl -u $service."
  done
  if [[ -f "/etc/systemd/system/$flow_ml_unit" ]]; then
    systemctl start "$flow_ml_unit" \
      || echo "Warning: $flow_ml_unit did not start; the firewall runs without ML alerts." >&2
  fi
  printf '\nENEL Firewall  %s\n' "$ui_url"
}

install_appliance() (
  local config=$1 supplied_bundle=$2 build token
  local install_complete=no
  [[ -f "$config" ]] || die "Configuration file cannot be read."
  [[ ! -e "$etc/ngfw.env" && ! -e "$state/running.json" ]] \
    || die "An NGFW installation already exists. Start its services or use a fresh VM for this installer."
  . /etc/os-release
  [[ "$ID" == ubuntu && "$VERSION_ID" == 24.04 && $(uname -m) == x86_64 ]] \
    || die "First install requires Ubuntu 24.04 amd64 with systemd."
  [[ -d /run/systemd/system && -f /sys/fs/cgroup/cgroup.controllers ]] || die "systemd and cgroup v2 are required."
  [[ -f go.mod && -f frontend/package-lock.json ]] || die "Run from the full GitHub checkout."

  export DEBIAN_FRONTEND=noninteractive
  apt-get update
  apt-get install -y --no-install-recommends acl ca-certificates build-essential golang-go \
    curl conntrack ethtool iproute2 jq kmod nftables openssl nodejs npm python3 python3-venv \
    rsync suricata pkg-config binutils libssl-dev libcap-dev libnetfilter-conntrack-dev \
    libpcre2-dev libxml2-dev libyajl-dev libcurl4-openssl-dev liblmdb-dev libmaxminddb-dev \
    libexpat1-dev zlib1g-dev
  check_topology "$config"
  build=$(mktemp -d /var/tmp/enel-build.XXXXXX)
  trap 'if [[ "$install_complete" == yes ]]; then rm -rf -- "$build"; else printf "Build workspace kept at %s\n" "$build" >&2; fi' EXIT

  export GOTOOLCHAIN=local GOCACHE="$build/go-cache" GOMODCACHE="$build/go-mod"
  go mod download
  for component in ngfw-engine ngfw-api ngfw-web-inspection; do
    CGO_ENABLED=0 go build -trimpath -o "$build/$component" "./cmd/$component"
  done
  if [[ -z "$supplied_bundle" ]]; then
    build_bundle "$build"
    supplied_bundle="$build/bundles/web-crs-4-25-2"
  fi
  # Compile the console in an unprivileged build account and install the output.
  create_account enel-ui
  install -d -m 0755 "$build/ui"
  rsync -a --exclude=node_modules --exclude=.next --exclude=.next-dev --exclude='.env*' frontend/ "$build/ui/"
  chmod 0711 "$build"
  chown -R enel-ui:enel-ui "$build/ui"
  (
    cd "$build/ui"
    runuser -u enel-ui -- env HOME="$build/ui" NEXT_TELEMETRY_DISABLED=1 npm ci --legacy-peer-deps --no-audit --no-fund
    runuser -u enel-ui -- env HOME="$build/ui" NEXT_TELEMETRY_DISABLED=1 node node_modules/next/dist/bin/next build --no-lint
  )

  create_account ngfw
  create_account ngfw-inspect
  create_account enel-web
  install -d -m 0755 "$bin" /opt/enel "$ui"
  install -d -m 0750 -o root -g ngfw "$etc" "$state"
  install -d -m 0770 -o ngfw -g ngfw "$state/management" /var/log/ngfw
  install -d -m 0700 "$etc/web-tls" /var/log/enel-modsecurity
  install -m 0755 "$build"/ngfw-{engine,api,web-inspection} "$bin/"
  install -m 0755 "$repo/start-ngfw.sh" "$entry"
  rsync -a --chown=root:root --exclude=/.npm "$build/ui/" "$ui/"
  install -d -o enel-ui -g enel-ui -m 0750 "$ui/.next/cache"
  chown -R enel-ui:enel-ui "$ui/.next/cache"

  install -m 0640 -o root -g ngfw "$config" "$etc/lab.json"
  install_inspection "$config" "$build"
  install_bundle "$supplied_bundle"
  if [[ ! -s "$etc/web-tls/ca.crt" || ! -s "$etc/web-tls/ca.key" ]]; then
    (umask 077; openssl req -x509 -newkey rsa:3072 -sha256 -nodes -days 825 \
      -subj '/CN=ENEL Lab Inspection CA' -addext 'basicConstraints=critical,CA:TRUE' \
      -addext 'keyUsage=critical,keyCertSign,cRLSign' -keyout "$etc/web-tls/ca.key" -out "$etc/web-tls/ca.crt")
  fi

  token=$(openssl rand -hex 32)
  (
    umask 077
    cat > "$etc/ngfw.env" <<EOF
NGFW_STATE_DIR=$state
NGFW_API_STATE_DIR=$state/management
NGFW_CONFIG=$etc/lab.json
NGFW_ENGINE_SOCKET=/run/ngfw/engine.sock
NGFW_API_ADDR=127.0.0.1:8080
NGFW_API_TOKEN=$token
NGFW_INSPECTION_MANIFEST=$etc/inspection/manifest.json
NGFW_INSPECTION_ROOT=$state/inspection
NGFW_WEB_DEPLOYMENT_MANIFEST=$etc/web-deployment.json
NGFW_WEB_GATE_SOCKET=/run/ngfw/web-gate.sock
NGFW_WEB_AUDIT=1
EOF
  )
  install_units
  if ! install_flow_ml; then
    rm -f -- "/etc/systemd/system/$flow_ml_unit"
    echo 'Warning: flow ML worker was not installed; the firewall runs without ML alerts.' >&2
  fi
  install -m 0644 deploy/ngfw-conntrack-modules.conf /etc/modules-load.d/ngfw-conntrack.conf
  modprobe nf_conntrack
  for sysctl_file in deploy/9[012]-ngfw-*.conf; do
    install -m 0644 "$sysctl_file" /etc/sysctl.d/
    sysctl -p "/etc/sysctl.d/$(basename "$sysctl_file")" >/dev/null
  done
  network_ownership --config "$config" --apply
  if systemctl is-active --quiet systemd-networkd; then
    networkctl reload
  fi
  systemctl daemon-reload
  start_services
  systemctl enable "${services[@]}"
  if [[ -f "/etc/systemd/system/$flow_ml_unit" ]]; then systemctl enable "$flow_ml_unit"; fi
  install_complete=yes
)

case "${1:-}" in
  --help|-h) usage; exit ;;
  sensor) shift; sensor "$@"; exit ;;
  rotate-logs) shift; rotate_sensor_logs "$@"; exit ;;
  prepare-web) prepare_web; exit ;;
  ui) run_ui ;;
esac

[[ $EUID == 0 ]] || exec sudo -- "$(realpath "$0")" "$@"
exec 9>/run/enel-start.lock
flock -n 9 || die "ENEL startup is already in progress."
repo=$(cd -- "$(dirname -- "$0")" && pwd -P)
config=''
bundle=''
while (($#)); do
  case "$1" in
    --config) [[ $# -ge 2 ]] || die "--config requires a file."; config=$(realpath -e -- "$2"); shift 2 ;;
    --web-bundle) [[ $# -ge 2 ]] || die "--web-bundle requires a directory."; bundle=$(realpath -e -- "$2"); shift 2 ;;
    *) die "Unknown argument $1. See --help." ;;
  esac
done

if [[ -z "$config" && ! -f /etc/systemd/system/enel-ui.service ]]; then
  config="$repo/configs/examples/enel-vmware.json"
fi
if [[ -n "$config" ]]; then
  cd "$repo"
  install_appliance "$config" "$bundle"
else
  [[ -z "$bundle" ]] || die "--web-bundle requires --config."
  [[ -f /etc/systemd/system/enel-ui.service ]] || die "First run requires --config. See --help."
  start_services
fi
