# M5 execution map — start here

**Current scope (2026-11-28): all required M5 core features.** The source
assembles FRR, both routed WAN modes, HAProxy and Keepalived in the engine
transaction. Installed HAProxy and VRRP have been exercised with systemd in
an isolated Linux lab, including WAN HTTP delivery and a real VRRP peer.
[Current results](../../artifacts/m5-core-check-20261128/RESULTS.md).
The prior VMware routing checkpoint remains separate from the current build.
[VM routing results](../../artifacts/m5-routing-finish-20261121/RESULTS.md).
See the task ledger for remaining packaging and acceptance work.
Original specification date: 2026-10-09.

Current baseline source: HEAD `94710823bf6825012a81e1a8a9c51d7b23420115` plus
the existing dirty work, captured with SHA256 in
[baseline.json](../../artifacts/m5-coding-readiness-20261117T052151Z/baseline.json).
The old October audit in [CURRENT_ARCHITECTURE_MAP](CURRENT_ARCHITECTURE_MAP.md)
remains historical context, superseded by this checkpoint for changed modules.
Do not reset/revert those changes. The user assigns M5 to advanced networking;
older ML/risk references to “M5” are a naming conflict, not authority to rename
legacy code. The user authorized coding preparation on 2026-11-17; begin with
the routing scope. Whole-M5 completion still includes the other core subsystems.

[Current readiness review and next code slice](START_HERE.md).

## Read once, then use the relevant contract

| Document | Use |
|---|---|
| [M5_CURRENT_STATE_AUDIT](M5_CURRENT_STATE_AUDIT.md) | Existing capability/symbol evidence |
| [M5_FEATURE_INVENTORY](M5_FEATURE_INVENTORY.md) | Required / optional / future / rejected scope |
| [M5_ARCHITECTURE](M5_ARCHITECTURE.md) | Ownership, transaction/recovery order, 20 decisions |
| [M5_CODE_CONTRACTS](M5_CODE_CONTRACTS.md) | Exact config fields/defaults/validation, interfaces, errors, API |
| [M5_FILE_IMPLEMENTATION_PLAN](M5_FILE_IMPLEMENTATION_PLAN.md) | File classifications and F/B function cards |
| [M5_CODING_TASKS](M5_CODING_TASKS.md) | Small dependency-aware tasks T00–T33 |
| [M5_ACCEPTANCE_MATRIX](M5_ACCEPTANCE_MATRIX.md) | A00–A32 topology/actions/evidence/cleanup/pass-fail |
| [M5_DEPENDENCY_AND_PACKAGING](M5_DEPENDENCY_AND_PACKAGING.md) | Version families, capability proof, units/permissions/upgrade |
| [M5_RISK_REGISTER](M5_RISK_REGISTER.md) | R01–R17; O01–O05 measured prerequisites |
| [M5_COMPATIBILITY_MATRIX](M5_COMPATIBILITY_MATRIX.md) | M1–M4 impact, minimal legacy edits, regression gate |

Cache sources in CURRENT_ARCHITECTURE_MAP and [SOURCE_NOTES](SOURCE_NOTES.md).
Search exact symbol before a <=100-line read; do not re-audit unchanged directories
or re-open researched pages merely to remember their contents. Update this map
with actual task/evidence state as implementation proceeds.

## Phase order, touched modules and checkpoint gates

| Phase | Tasks / dependency order | Main files touched (full list in task cards) | Checkpoint |
|---|---|---|---|
| Baseline/package proof | T00 -> T01; T02 after T00 | execution map, verifier/profile; domain model+clone/interfaces | Old JSON and dirty baseline preserved; package proof is data, not feature enablement |
| Validation/execution/ownership | T03 after T02; T04 after T01/T02 -> T05 -> T06 | config validator; netserviceexec; state artifacts; resources/ownership; dataplane linux hook/accessor | Scoped unit tests + existing config/dataplane regression; A01/A04 readiness |
| Transaction foundation | T07 | outer WAL/state, engine network_services coordinator | Crash/compensation/cancel + exact M2/M3 activation metadata tests |
| Routing | T09 -> T10/T11 -> T12 -> T13; T14 after T03 | routingpolicy, routing/frr, connectivity prefix helper | Native syntax/JSON fixtures; static reservation + zone compatibility |
| WAN | T15 after T07/T11/T14 -> T16 | wan leases/observer/health | No route/mark writer, scoped leases, bounded fresh-socket probe |
| Local admission | T17 after T03/T04/T07 | networkservices/nftguard | New scoped table only; positive/negative protocol+LB admission |
| Load balancing | T18 -> T19 after T17 | loadbalancer/haproxy | Native TLS/config validation, JSON/new-worker reload proof, M4 conflicts |
| HA | T20 -> T21 after T17 | ha/keepalived/readiness, cmd/ngfw-ha-health | VIP exclusive writer, stale-readiness/JSON/FIFO recovery |
| Management | T22 after T02/T07 -> T23 -> T24 (adapter status deps) | optional IPC/API, web/networkServices and existing editor wiring | Authentication, old-engine reject, timeout, lossless Candidate UI, bounded status |
| Package + assemble | T25 after T19/T21/T01/T04; **T08 after all its listed deps including T22/T25** | units/installer; cmd/ngfw-engine composition | A00/A27 preflight; old no-op path unchanged; keep M3/M4 hook order |
| Live acceptance | T26 -> T27 -> T28 -> T29 -> T30 | tests/integration/m5, fresh artifacts, status in this map | Core A00–A29/A32, A31 negative boundary, directly touched tests + M1–M4 selected regressions |
| Optional IPVS | T31 -> T32 -> T33 after core | optional domain/validator, loadbalancer/ipvs, checker-only unit | Separate A30 + legacy NAT/correlation; never required for core |

T01 implements package/verifier discovery only; Go capability Probe F63 is T04,
once its typed contracts and execution adapter exist. T08 numbering is stable
but its execution is late assembly; do not construct nonexistent adapters early.

## Authority and adapter ownership

| Owner | Owns | Must not own |
|---|---|---|
| ngfw-engine / existing Manager | Candidate/Running authority, commit/rollback, policy/session/security state, adapter orchestration | Reimplemented OSPF/BGP/VRRP algorithms |
| M1 network/dataplane | Physical/VLAN/ordinary IP/static routes/firewall/NAT | Learned FRR routes or Keepalived VIP |
| routing core -> FRR adapter | Protocol config, route policy intent -> native config/reload/JSON; FRR installs dynamic FIB | M1 staticd replacement or firewall policy |
| wan observer | FIB/BFD/probe status; scoped ECMP sysctl lease | New route table/ip rule/ct-mark/session authority |
| LB core -> HAProxy adapter | Delivery sockets/backend health/TLS; engine guards admission/egress | M4 verdicts or firewall ALLOW decisions |
| HA core -> Keepalived adapter | Desired groups/readiness -> VRRP role/VIP runtime | Ordinary M1 IPs/config publisher |
| API / web | Authenticated Candidate/status management through IPC | Tool execution, secrets or NET_ADMIN |
| Optional IPVS | Checker-only Keepalived owns virtual entries, observer reads netlink | Simultaneous direct Go IPVS writer |
| Future conntrackd/VRF/PBR | No active config/runtime in core | Implicit M2 authority or unproven seamless HA |

## Invariants to check in every review

1. Absent/steady disabled M5 produces no M5 mutation/daemon/table/lease. One bounded
   read-only startup WAL/ownership check discovers an interrupted first enable.
   Transition from
   enabled to disabled cleans only owned resources once. Old configs still load.
2. M1 static reservation/provenance is exact; union(old,target) guarded in FRR
   before M1 mutation; no route flush/dynamic snapshot replay. Link dependencies
   include VIP/FRR references, not just ordinary interface fields.
3. Main FIB shared through explicit writer coordination. WAN uses FRR ECMP/failover;
   no weighted/sticky-NAT/PBR/VRF or new conntrack marks in core.
4. Dynamic prefix zones come from validated config, never arbitrary learned RIB.
   M2 identity/epoch and M3 correlation semantics remain unchanged.
5. HAProxy is DELIVERY_ONLY, explicit ordinary address and scoped INPUT/OUTPUT.
   Effective M4+HAProxy rejected in both directions; no combined pipeline invented.
6. Keepalived alone owns VIPs; engine readiness expires on crash; API restart is
   irrelevant to HA readiness. VRRP is new-flow/VIP failover, not session replication.
7. Prepare has no live mutation. WAL precedes runtime change. Preserve exact old
   inner snapshot; existing Manager publishes Running. Compensation/recovery is
   explicit; failed compensation retains journal and fences.
8. No mutex held across Prepare/Apply/Finalize callbacks. Existing commit and
   rollback acquire inspection gate in different places; per-method M5 locking
   plus in-flight flag prevents deadlock/reconcile races.
9. API stays unprivileged; engine cap bound remains NET_ADMIN. External FRR has a
   separately audited broader profile. Secret refs only in Config/log/status.
10. Status is cached/structured/bounded; schema/timeout failures show UNKNOWN/
    DEGRADED. Config-applied is distinct from routing adjacency/backend health.
11. Config mutation deadlines negotiate190s IPC/200s HTTP/205s frontend only for
    the optional M5 interface. Lost response requires Running/status inspection.
12. An M5 feature is unfinished if it breaks accepted M1–M4 behavior.

## Task status ledger

Current evidence is linked per task. Isolated Linux results and earlier
VMware results refer to their own source versions and topologies.

| Task | Title | State |
|---|---|---|
| T00 | Freeze the existing working-tree baseline | BASELINE_RECORDED; reuse exact-source legacy tests; disposable lab/A00 pending |
| T01 | Verify package and sandbox capabilities | PARTIAL_WHOLE_M5 - FRR8.4.4 installed-unit/profile/capability proof and core live tests PASS on VM; other M5 packages/subsystems are outside the current routing slice |
| T02 | Add optional shared model, clone and interfaces | IMPLEMENTED_CORE ? optional strict envelope, domain/status DTOs, clone and routing/LB/HA/WAN interfaces; assembly seams remain |
| T03 | Implement pure M5 validation and conflict checks | IMPLEMENTED ? pure validators and negative/positive tests; runtime resources/capabilities checked in later tasks |
| T04 | Build bounded execution, artifact and secret adapters | ROUTING_VM - bounded runner, protected artifacts/secrets/runtime files, unit/profile hash checks and installed FRR privilege proof; broader subsystem packaging remains separate |
| T05 | Add kernel resource observation and provenance DTOs | PARTIAL - detailed links, addresses and IPv4/IPv6 routes; explicit boot protocol, multipath and opaque attributes; RPDB/socket observation pending |
| T06 | Protect M1 mutations and expose exact rollback snapshot | PLANNER_AND_LAB - typed M1 route metadata; applied/accepted/WAL claims; original-protocol compensation and normal disable; link/VLAN/master/VIP conflict fences; real M1/kernel namespace test PASS. Full resource coverage, topology rebind and appliance assembly pending |
| T07 | Compose the outer M5 activation journal | ROUTING_SOURCE_AND_VM - exact snapshots, bounded parent WAL, compensation/recovery, unit fault matrix and native SIGKILL at LEGACY_APPLIED; not every appliance failure boundary accepted |
| T08 | Wire engine construction and startup recovery | CORE_SOURCE - assembled FRR, WAN, HAProxy, HA, transaction and startup recovery. Latest combined build tested in isolated Linux; VMware full release pending |
| T09 | Implement routing policy, FRR foundation and reservations | IMPLEMENTED_ROUTING_VM - installed FRR lifecycle, native reload/delta verification, exact static reservation/restore and core appliance tests recorded; complete whole-M5 matrix remains open |
| T10 | Render OSPFv2 and filtered redistribution | IMPLEMENTED_ROUTING_VM - live OSPF FULL/FIB/traffic checkpoint and current-source native proof; full appliance fault/topology matrix remains open |
| T11 | Render BGP and AF routing policy | IMPLEMENTED_ROUTING_VM - live BGP, import/export/default/redistribution/attributes and two-peer ECMP; received-retention limit and max-prefix overrun/recovery proved on VM |
| T12 | Normalize FRR operational status | IMPLEMENTED_ROUTING_VM - cached API/UI, generation/staleness fences and bounded workers; BGP-created BFD endpoint omissions resolved only through unique default-VRF configured bindings |
| T13 | Add FRR BFD profiles and peer binding | IMPLEMENTED_ROUTING_VM - BFD UP, carrier-up failure/withdrawal/recovery, multi-peer JSON and native admission checks; no claim of two physical-uplink acceptance |
| T14 | Extend zone attribution for routed prefixes | IMPLEMENTED_ROUTING_VM - configured-prefix zone attribution used by real forwarded flows; learned RIB never defines policy zones |
| T15 | Add scoped ECMP sysctl leases | CORE_SOURCE - standalone lease plus coordinator handoff, quiet generation renewal, compensation and new-boot defaults |
| T16 | Observe routed WAN failover and bounded health probes | INSTALLED_LINUX_LAB - real FRR across two interfaces, zebra nhid readback, ECMP and preferred/backup/recovery traffic. Optional source-bound TCP probe tested in separate native lab. Appliance matrix pending |
| T17 | Add scoped engine admission for local services/protocols | ADAPTER_AND_LAB - pure compiler, WAL/accepted provenance, Running gate, atomic nft replace/readback/restore; native packet/TCP/UID positive+negative tests PASS. Full coordinator/daemon composition and appliance acceptance pending |
| T18 | Render HAProxy delivery, algorithms and TLS | ADAPTER_AND_LAB - deterministic TCP/HTTP/TLS renderer, versioned secret validation/private staging, native HAProxy 2.8.30 syntax and delivery tests PASS. Full A14-A17 appliance acceptance pending |
| T19 | Apply and observe HAProxy lifecycle | INSTALLED_LINUX_LAB - systemd Commit, dedicated UID, cached backend status and HTTP delivery. Standalone native tests include TLS, 30s drain and 64x32 status. Full A21 fault matrix pending |
| T20 | Render VRRP and fixed unprivileged readiness helper | INSTALLED_LINUX_LAB - exact native preflight via bounded unit with SETUID/SETGID for script verification; engine cap bound kept. Helper and unit manifest checked |
| T21 | Apply and observe Keepalived role/VIPs | INSTALLED_LINUX_LAB - Commit, MASTER with JSON/kernel evidence, real peer takeover at lease expiry, recovery and normal disable. Full paired-appliance acceptance pending |
| T22 | Expose optional IPC and read-only API status | CORE_SOURCE - negotiated Candidate mutations and cached routing/WAN/HAProxy/VRRP views; VMware proof covers earlier routing build |
| T23 | Add lossless typed Candidate editor | UI_IMPLEMENTED - schema1 routing/policy/OSPF/BGP/BFD, WAN, HAProxy/TLS and VRRP forms; whole-Candidate preservation, typed reference pickers, capability/read-only gates, draft/conflict/cancellation handling and existing save/validate/commit. Windows unit/build and shared Go fixture checks; static Chrome desktop/mobile visuals. Live A01/A17/A25 and deployment remain pending; see m5-editor-20261119 evidence |
| T24 | Add typed live status views | CORE_SOURCE - routing, WAN, HAProxy and VRRP status panels, stale/generation checks and capability gates |
| T25 | Package isolated units and manifests | INSTALLED_LINUX_LAB - disabled full profile staging, privilege checks, installer rollback journal, drift rejection and vendor-file restoration. Upgrade and paired downgrade on VMware pending |
| T26 | Implement and run routing/WAN VM acceptance | PARTIAL - earlier routing VMware proof; distinct-interface Linux FRR ECMP/failover with packet delivery. Run remaining cases on the documented VMware topology |
| T27 | Implement and run LB/VRRP acceptance | PARTIAL - native installed Linux delivery, one VIP with a real peer, and cleanup. Full A14–A19 VMware cases pending |
| T28 | Run transaction and daemon failure injection | PARTIAL - coordinator fault tests, earlier native FRR SIGKILL at LEGACY_APPLIED, current VRRP lease expiry. Remaining durable boundaries and combined appliance faults pending |
| T29 | Run M1–M4 compatibility and downgrade gate | PARTIAL - Go/web regression, isolated installed M1/M2, and API/engine downgrade and re-upgrade at a legacy-compatible generation. Full live M1–M4, reboot and paired UI downgrade on VMware pending |
| T30 | Publish core readiness and evidence index | IN_PROGRESS - current evidence index published. Release gate requires the remaining VM results |
| T31 | OPTIONAL: add IPVS NAT model/validation | NOT_STARTED |
| T32 | OPTIONAL: checker-only IPVS adapter | NOT_STARTED |
| T33 | OPTIONAL: IPVS VM and legacy regression | NOT_STARTED |

### WAN Failover source checkpoint — 2026-11-28

With `NGFW_M5_ROUTING=1`, the M5 editor can save, validate and commit
`FRR_FAILOVER` after the engine verifies its installed FRR profile. Choose at
least two distinct data interfaces in the routed zone. Each path needs a BGP
neighbor with BFD on that interface. Set BGP Max paths to 1 or leave it at its
default. Use BGP import route maps with local preference to define the preferred
peer when both advertise the monitored prefix. FRR changes the route based on
BGP/BFD, while the optional TCP probe supplies diagnostic status.

[Engine integration test](../../internal/engine/routing_status_test.go) ·
[WAN UI test](../../web/tests/routing-status.test.tsx) ·
[Editor capability test](../../web/tests/network-services-editor.test.tsx).

The ECMP lease is now integrated with the transaction and startup recovery.
The installed Linux lab verified scoped sysctl activation/restoration and
distinct-interface forwarding. Two-uplink VMware acceptance remains open.
The full M5 readiness flag remains false.

## Unresolved execution gates

The installed Linux checks cover the pinned daemon versions, capability
bounds, native Keepalived preflight, protected JSON readback, real VIP
takeover and two-uplink routing. They run from the
[integration lab](../../tests/integration/m5/README.md). The VM release gate
still requires the independent peers and G2 in the appliance matrix, the full
failure and downgrade results, and the installer lifecycle evidence.
`production_ready` stays false. Optional IPVS has its own scope.

## Original planning checkpoint — 2026-10-09 (historical)

FINDINGS: eleven required deliverables and two cache documents are present.
DECISIONS: core IPv4 FRR/route policy/BFD/ECMP/routed failover + HAProxy + VRRP;
IPVS optional, VRF/PBR/conntrackd deferred with explicit boundaries.
UNRESOLVED: measured execution gates above; implementation and VM tests have not run.
FILES ALREADY INSPECTED: CURRENT_ARCHITECTURE_MAP; use the function manifest.
SOURCES ALREADY INSPECTED: SOURCE_NOTES; upstream links selected and cached.
NEXT TARGETS: T00 on a subsequent coding instruction; this specification phase ends here.

## Coding-preparation checkpoint — 2026-11-17

T02a's three standalone domain files compile and pass full Go tests on
Windows/Linux plus domain race tests. Existing deployed configuration, binaries,
service PIDs and routes/rules were preserved; no FRR package or runtime feature
was enabled. [Evidence](../../artifacts/m5-coding-readiness-20261117T052151Z/RESULTS.md).
Current next slice: complete T02's remaining contracts and strict decode, then
T03/T04 validation/runner. All M5 live cases remain NOT_RUN.

## First implementation evidence ? 2026-11-17

[Code, tests and native evidence](../../artifacts/m5-implementation-20261117/RESULTS.md).
The native proof uses extracted signed Ubuntu FRR packages in two disposable network
namespaces on NGFW; it is not an installed engine-unit or whole-appliance acceptance.
The existing appliance binary/config remains in service. No M5 commit can silently
fall through the legacy compiler/runtime/IPC while T08/T22 are not assembled.

**Corrected protocol reservation:** 196 is FRR's RTPROT_ZSTATIC and is treated as
self-originated, so it cannot identify M1 kernel routes. The design/code now reserve
200 subject to host collision checks and exact manifest proof. Native evidence shows
200 visible as kernel input, only the allowed M1 prefix exported, and foreign proto99
not exported. Historical preparation observations about 196 remain historical.
This correction does not authorize changes to routes on the running appliance.

## HAProxy adapter checkpoint — 2026-11-17/18

[Implementation and native evidence](../../artifacts/m5-haproxy-20261117/RESULTS.md).
T18/T19 now have a standalone adapter and an extracted Ubuntu HAProxy 2.8.30
namespace lab, including a master/worker running as numeric UID/GID 60001.
The lab service transport replaces systemd and a test verifier supplies the
closed-admission dependency; it does not prove installed units or a combined
coordinator transaction on the serving appliance. Production M5 activation
remains gated. T08/T15/T16/T20-T25 and the full acceptance matrix remain open.

## Keepalived review and native checkpoint — 2026-11-18

[Review, implementation and evidence](../../artifacts/m5-keepalived-20261118/RESULTS.md).
The initial three-file renderer checkpoint was reviewed and corrected for stable
instance identities, generation-bound script state on reload, disabled intent,
peer/VIP conflicts, coherent sync priorities and normalized dependencies.
New preflight verifies the fixed installed profile/helper/local account before
native config-test; one detached configuration produces both artifacts and its
digest. Readiness reads validate an O_NOFOLLOW descriptor so atomic heartbeat
replacement cannot cause a spurious inode-mismatch failure.

An extracted Ubuntu Keepalived 1:2.2.8-1build2 passed 25 native checks in a private
network/mount namespace, including two sync-group VIPs, single-interface fault
propagation, generation 7->8 rejection of old readiness, bounded expiry and
JSON/FIFO decoding. The fixed helper passed 19 native read/permission checks as
UID/GID 60001. This is a single-node lab with no peer appliance; it does not
prove paired-node failover, installed systemd/capabilities or M5 engine assembly.
Full A18/A19 acceptance stays open. The serving configuration/services were
preserved and the temporary /dev/shm task directory was removed after collection.

## WAN adapter checkpoint — 2026-11-18

[Implementation, tests and evidence](../../artifacts/m5-wan-20261118/RESULTS.md).
T15/T16 now have standalone code and private network/mount namespace proof on
Linux 6.8.0-147. Native checks cover actual ECMP sysctls, protected MGMT/global
values, journaled restoration, real source/device-bound TCP and a UID60001 child
with empty effective/permitted/bounding/ambient capabilities. FRR metadata in
this specific lab is a typed fixture; kernel routes and socket endpoints are real.
The lease currently admits one active receipt and fences replacement until the
outer transaction can preserve both generations. Wrong-boot recovery also
remains fenced rather than replaying stale interface authority. No M5 feature
was assembled into or installed over the serving NGFW. Core A10-A13/A23/A24,
status worker assembly and whole-M5 acceptance remain open.

## M5 status read checkpoint — 2026-11-18

This read-only checkpoint is followed by the config-negotiation checkpoint below.

[Implementation and verification](../../artifacts/m5-status-read-20261118/RESULTS.md).
T22 now has a reusable cache-only read surface, optional v3 IPC operations and
authenticated GET endpoints. A complete observation has at most4096 typed rows,
2MiB encoded,8KiB per row. Pagination defaults to50, caps at200, and pins at most
four immutable snapshots with512 issued continuations, expiring after30s.
Generation changes invalidate continuations before the next snapshot arrives.
Pin epochs also prevent expired tokens reviving when unchanged data is repinned.
Overflow returns an explicit capacity error; it does not evict valid readers or
silently drop observations. Producers must bound source collections and report
source truncation explicitly. Expiry is reclaimed on the next publish/read or
generation invalidation, with no timer/history worker created by a poll.
Keepalived source freshness remains5s; other views use10s. A new aggregate cannot
reset source-record age. Stale data clears positive health/VIP assertions;
RECOVERY_REQUIRED is not downgraded. Backend inputs and returned data are detached.
No status read publishes RuntimeEvents or touches RuntimeStore.

Capabilities are bounded, initially unprobed and cached for at most2s on the
client, bound to the socket path/inode and cleared on read failure. Old engines
remain explicit unsupported. Read-only support cannot advertise production
readiness or an activation deadline. Existing nonnil M5 config rejection stays
in place until paired mutation negotiation/190s IPC/200s HTTP/205s frontend and
T08 transaction assembly are ready. T22 is therefore partial, not accepted on the
serving appliance. No engine/API/service was restarted or replaced for this work.

## Config mutation negotiation checkpoint — 2026-11-18

[Code and local verification](../../artifacts/m5-config-negotiation-20261118/RESULTS.md).
T22 now negotiates config-only190s IPC,200s HTTP and205s frontend when schema1,
the requested subtree features and explicit config_mutation_timeout_ms are
supported. Read-only capability support alone retains legacy budgets. The client
checks the negotiated socket identity before and after dialing, before sending
mutation bytes. The server independently rechecks capabilities before delegation.
Other query/mutation budgets, IPC v3 envelopes and mandatory interfaces remain.
Failure to extend the HTTP deadline aborts before mutation and is audited.
No automatic mutation retry is added. A lost response can be investigated through
Running; a same-ID retry is tested against the existing engine receipt path.
Rollback UI now refreshes Running after failure and shares the commit-in-flight
guard. Production M5 activation remains refused by the unassembled engine.

The user reported VMware was not started during this work. This checkpoint uses
Windows tests/real local AF_UNIX/HTTP, web tests/build and a Linux cross-build;
it does not connect to or boot a VM, run Linux tests/race/native acceptance, or
deploy the source. Earlier Linux evidence belongs to earlier source checkpoints.
T08, T25 and live A01/A25/A27 still govern release activation/acceptance.

## Keepalived lifecycle checkpoint — 2026-11-18

[Code, tests and native evidence](../../artifacts/m5-ha-lifecycle-20261118/RESULTS.md).
The standalone HA backend now stages exact intent, requires the coordinator's
WAL/verified-closed guard and fresh explicit unready record before mutation,
and accepts a manifest only after native generation and kernel VIP verification.
Restore reloads old desired intent; it never writes addresses or forces MASTER.
A bounded retry handles JSON/kernel observations straddling a role transition.

The Linux source pins the fixed unit's MainPID to a pidfd, start ticks and cgroup
v2 membership; binary/unit integrity remains the installed profile's job.
This avoids `/proc/PID/exe` access, which the measured NET_ADMIN-only child could
not perform against the more privileged daemon. That child successfully sent the
JSON signal and read a fresh root-private dump with no added engine capabilities.

The native single-node lab passed 20 checks using real Keepalived 2.2.8, including
ignored HUP detection, same-parent reload, compensation, VIP replacement/disable
and malformed source permissions. Process service transport, manifest unit
fixture and lab TMPDIR replace installed systemd/dump mapping, so T25 and full
A18/A19/A22/A26 acceptance remain open. No production M5 assembly was enabled.

## Keepalived monitor checkpoint — 2026-11-18

[Worker/cache implementation and evidence](../../artifacts/m5-ha-monitor-20261118/RESULTS.md).
T21 now includes an explicitly started monitor: one protected FIFO drainer, one
serial JSON/kernel refresher and one latest-state cache. Configure retains only
detached HA intent plus full-Config digest; Running authority and in-flight state
are checked before and after IO. Old-generation results cannot enter the cache.

FIFO is a hint, never role/generation/transition-time authority. A periodic 2s
snapshot recovers silent event loss. Hints coalesce through one wake-up slot;
refresh spacing is at least 1s plus IO, snapshot deadline 3s and cache age 5s.
Expired/stopped/pending state clears MASTER/VIP/applied/operational assertions.
Only scalar counters and bounded current state are retained; there is no runtime
event history or process invocation per cached browser-style read.

The native single-node monitor lab passed 20 checks, including real FIFO reads,
exclusive reader lock, false MASTER hint rejection through JSON/kernel proof,
recovery after replacing the daemon's FIFO, malformed/overlong lines, unsafe path
rejection and cancellation/join. Full engine/API/UI, installed units and paired
HA acceptance remain open. LastTransition remains absent without a trusted time
source; FIFO receipt time is not used as a fabricated daemon transition time.
