# M5 HAProxy and VRRP installation inputs

The optional delivery profile extends the existing FRR installation. The engine
uses fixed units and local accounts. HAProxy binds ordinary addresses and the M5
nft guard scopes packet admission and backend egress to its dedicated UID.
Keepalived owns the VIPs and consumes a five-second engine readiness lease.

Build `./cmd/ngfw-ha-health` for Linux amd64. The staging script installs the
two disabled units, fixed accounts, protected directories and helper after
checking the pinned Ubuntu package revisions and looking for conflicting units.
The script leaves the running engine, Candidate and Running configurations alone.
Install the Ubuntu `acl` package if the base installer has made `/etc/ngfw`
private. Staging grants the local HAProxy UID traversal of that parent with
a named ACL so the daemon can reach its own config directory.

For a fresh installation, run `scripts/install-m5-linux.sh --stage HEALTH_HELPER`
to stage FRR and delivery together with an installer rollback journal.
To restore those files, first disable M5 through Commit, verify the daemons
and VIPs have stopped, and ensure both Running and Previous omit
`network_services`. Remove the opt-in engine drop-ins, stop the engine and
run `scripts/install-m5-linux.sh --uninstall`. The installer refuses files
that changed outside its journal and restores the vendor FRR files.
Keep the generated application data and journal with the release backup.

The installed profile checks expect the following root-owned 0600 manifests
under `/etc/ngfw/network-services/profiles`. Populate them after the
installed-unit cases in the [acceptance matrix](../../../docs/m5/M5_ACCEPTANCE_MATRIX.md)
have passed. Each manifest contains schema 1, the ID, the exact installed
package revision, `native_verified: true` and SHA-256 hashes keyed by absolute
filename.

| Manifest | ID | Files |
|---|---|---|
| `haproxy.json` | `ubuntu-24.04-haproxy-2.8` | `/usr/sbin/haproxy`, `/etc/systemd/system/ngfw-haproxy.service` |
| `keepalived.json` | `ubuntu-24.04-keepalived-2.2.8` | `/usr/sbin/keepalived`, `/etc/systemd/system/ngfw-keepalived.service`, `/etc/systemd/system/ngfw-keepalived-preflight@.service`, `/usr/libexec/ngfw/ngfw-ha-health` |

The preflight unit runs the native parser with the two identity switching
capabilities that Keepalived needs to verify the fixed unprivileged script
account. It reads one private staged input, rejects any diagnostic and has a
bounded lifetime. The engine invokes the verifier for Prepare and recovery.

After proof, install `engine-delivery.conf` as
`/etc/systemd/system/ngfw-engine.service.d/zz-m5-delivery.conf`. This sorts after
`routing.conf` so systemd leaves the shared `/run/ngfw-m5` tree under tmpfiles
ownership across engine restarts. Include `NGFW_M5_ROUTING=1` in the engine
environment for the M5 assembly. Keep both daemon units disabled so the engine can
verify and order startup using Running and the journal. The engine retains
NET_ADMIN. The API and web processes retain their current privileges.
