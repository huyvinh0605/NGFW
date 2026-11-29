# M5 installed Linux smoke lab

Use a disposable Ubuntu 24.04 amd64 container with systemd as PID 1 and
its own network namespace. The tests use veth pairs, synthetic routes, and
real routing and delivery daemons. The tested iproute2/kernel combination
reports `nh_info` in detailed route JSON. The [M5 matrix](../../../docs/m5/M5_ACCEPTANCE_MATRIX.md)
describes the additional appliance cases and independent boot identities.

Mount the repository read only at `/source`, the Linux amd64 `ngfw-engine`,
`ngfw-api`, and `ngfw-ha-health` binaries read only at `/bins`, and a new
writable directory at `/evidence`. The package versions are in the
[lab results](../../../artifacts/m5-core-check-20261128/RESULTS.md).
Set `NGFW_M5_LAB_TOKEN` to a new alphanumeric token in the lab container.

```sh
suite=/source/tests/integration/m5
bash "$suite/setup_systemd_lab.sh"
python3 "$suite/installed_delivery.py"
python3 "$suite/installed_vrrp_peer.py" --evidence-dir /evidence
python3 "$suite/installed_delivery.py" --disable
bash "$suite/setup_wan_peers.sh"
python3 "$suite/installed_wan.py"
python3 "$suite/installed_combined.py"
bash /source/scripts/verify-m5-linux.sh --output /evidence/installed-preflight
```

Setup creates fixture-only profiles to exercise Commit in the disposable
container. Keep those manifests in the lab. The VRRP script stops its peer
and the WAN script restores the baseline through Commit. Dispose of the
container to release the remaining peer processes and directories.
