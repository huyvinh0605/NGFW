# Routing-only deployment slice

The base `scripts/install-linux.sh` remains independent of M5.
`scripts/install-m5-linux.sh --stage HEALTH_HELPER` can stage all profiles
on a fresh Ubuntu 24.04 appliance after the pinned packages are installed
and the vendor services have been disabled. It checks the package's FRR
conffiles before replacing them and records a protected rollback journal.
`--dry-run HEALTH_HELPER` performs the collision and package checks first.
The NGFW VM was
installed, profiled and tested on 20–21 November 2026; see the
[VM report](../../../artifacts/m5-routing-finish-20261121/RESULTS.md). Its new
engine/UI remain installed, while the original disabled routing configuration
was restored after testing. This checkpoint is not an unattended installer or
full appliance production acceptance.

The engine opts in with `NGFW_M5_ROUTING=1`. The routing profile supports
schema-1 routing and the routed WAN modes. HAProxy and VRRP use additional
[delivery profiles and opt-ins](../delivery/README.md).
Without the flag, an existing M5 WAL/active accepted manifest is rejected
before ordinary legacy reconciliation. The old default remains unchanged.

Installation must be collision-aware: record the package revisions and existing
owners/content first; refuse a foreign active FRR instance. Use Ubuntu's pinned
8.4.4 family (`frr`, `frr-pythontools`), not a downloaded shell installer. Retain
the vendor `frr.service`; install `frr.conf` as its NGFW drop-in and `frr-daemons`
as `/etc/frr/daemons`. Disable autonomous FRR startup so the engine closes
admission and verifies ownership before starting it. Keep `staticd` off.

Provision root-owned protected parents and these component directories:

| Path | Owner / mode |
|---|---|
| `/var/lib/ngfw/network-services` | root:root 0700 |
| `/etc/ngfw/network-services/active/routing` | root:frr 0750 |
| `.../active/routing/frr.conf` | root:frr 0640, initially an empty integrated configuration |
| `.../active/routing/vtysh.conf` | root:frr 0640, from this directory's `vtysh.conf` |
| `/etc/ngfw/network-services/secrets` | root:root 0700; versioned files 0600 |
| `/etc/ngfw/network-services/profiles` | root:root 0700; manifest 0600 |
| `/run/ngfw-m5/frr-reload` | root:frr 0750; recreated at boot before activation |

The vendor boot configuration `/etc/frr/frr.conf` must resolve to the single
generated `active/routing/frr.conf`; do not keep an independent writable copy.
Preserve a verified prior package file before establishing that integration.
The engine's publisher atomically replaces the generated file. `/run/frr`
permissions and socket group must be validated against the actual package.
The `frr` account needs traversal of the protected parents; preserve existing
owners/ACLs and grant only the necessary traversal, not write access to engine
configuration. Keep `/etc/frr` root-owned with the audited FRR group access.
The daemon input explicitly sets `DAEMONS`: the pinned vendor common script can
otherwise enable staticd even when its individual option says no.

Before enabling the engine drop-in, run the installed-unit/capability, syntax,
JSON-schema, static reservation and recovery tests in the M5 acceptance matrix.
Build `/etc/ngfw/network-services/profiles/frr.json` only from that successful
installed proof: schema 1, id `ubuntu-24.04-frr-8.4.4`, exact package version,
`native_verified: true`, and SHA256 of the files required by
`internal/netserviceexec/profile.go` (including native tools, daemon profile and
the actual FRR drop-in). An extracted-package namespace test alone cannot seal
this manifest. Missing, incomplete or drifted profiles fail preflight before
the routing transaction mutates the kernel.

Only after the profile passes, install `engine-routing.conf` as
`/etc/systemd/system/ngfw-engine.service.d/routing.conf` and use normal engine
startup recovery. API remains outside `frr`/`frrvty` and gains no capabilities.
The engine still has only NET_ADMIN; the broader audited capabilities belong
solely to FRR's separate supervisor. `production_ready` remains false pending
whole-appliance routing acceptance. Roll back through normal configuration
disable before removing the opt-in or uninstalling owned files.
