# Unified inspection experiment

Current scope: a single Suricata NFQUEUE process receives routed traffic and an
internal loopback HTTP stream. This is an isolated test, not a production switch.

Run from the module root on Windows:

```powershell
go test -race ./internal/inspection/requestchannel
go test ./internal/inspection/requestpcap ./internal/proxy
python -m unittest discover -s tests/integration/unified_inspection -p test_barrier.py
```

On an authorized Linux lab with root, PyYAML, iproute2, nftables and Suricata/NFQ:

```sh
python3 tests/integration/unified_inspection/poc.py
```

The harness creates three uniquely named namespaces with no host uplink, routes
only between those namespaces, and runs Suricata on queues 401 and 402 inside
its router namespace. It tests clean, alert-only, last-body-segment drop,
concurrent queues, no-listener behavior, and an intentional pass-rule case in
which the HTTP transaction completes while tail detection is skipped. The small fixture ruleset is not a
production detection or performance benchmark. A 120-second alarm bounds the
harness; use an outer cgroup runtime/memory limit as the pinned lab runner does.
Only tracked child processes are terminated/reaped and owned namespaces removed.
Raw results, EVE, config, process identities and counters remain in the run folder.

Optional Go transport check: build `./tests/integration/unified_inspection/channel_probe`
for Linux, then pass its path with `--probe-binary`. This sends the same normalized
HTTP representation as PCAP Builder through a real TCP socket, without constructing
packets. Its IDs/rules hash are fixture metadata, not production provenance.

The new `internal/inspection/requestchannel` package structurally implements the
proxy's RequestInspector interface. It reserves bytes/concurrency before serialization,
registers a connection-specific binding, sends once, and waits for a trusted completion
receipt with exact RequestID/channel/epoch/generation/hash/byte count/deadline matching.
Context cancellation closes only its internal socket. The control coordinator is
in-process; an eventual remote adapter requires authenticated IPC and an audited
sensor-side completion producer. No such producer exists in this experiment.

`NewSink` is the bounded inspection-copy receiver. It matches the pending tuple,
byte count and SHA256, then returns a synthetic 204 for parser progress. It has
no origin transport and never calls `Submit`. The proxy retains raw-body ownership.
`Coordinator.Close` retires one sensor incarnation, interrupts blocked inspections,
and rejects subsequent jobs/receipts. The sender half-closes and drains only the
internal connection; it does not close the downstream session.

`internal/proxy/requestchannel_integration_test.go` plugs the real adapter into
the real Request Gate. It checks timeout/queue-full evidence, no upstream dial
before a fixture engine verdict, exact gzip replay after an explicit fixture
ALLOW, and nine HTTP/2 streams including one after coordinator retirement. These
are proxy contract tests with a fixture authorizer, not live completion proof.

The source audit also found that Suricata 7.0.3 `DetectFlow` calls
`AppLayerParserSetTransactionInspectId(..., true)` in its no-inspection/pass path;
that function can set `APP_LAYER_TX_INSPECTED_FLAG`. Exporting just this flag
would not repair the completion barrier. See the canonical audit report below.

The trusted receipt in unit tests is synthetic. Live tests intentionally return
UNAVAILABLE even when the sink sends HTTP 200. ACK, HTTP response, EVE observation
and receipt of a full body are not implemented as completion proofs. The Python
shadow decision and sink are diagnostics, not an origin-forwarding Request Gate.

Do not select this inspector in RuntimeBuilder until the completion producer and
full M4 safety regression pass. Do not replace production OPEN/CLOSE behavior with
the harness's no-bypass queues. Retain H2, raw replay, normalization/decompression,
generation fencing and upstream ownership in the proxy.

Canonical report: `D:/KLTN/docs/UNIFIED_INSPECTION_POC_IMPLEMENTATION_20261209.md`.
