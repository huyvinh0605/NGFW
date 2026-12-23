package config

import (
	"fmt"
	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/webinspection/body"
	"net/netip"
)

// Validation remains pure; immutable bundle existence and process readiness
// are checked by privileged activation, never by a candidate HTTP handler.
func ValidateWebInspection(c domain.Config, caps domain.WebCapabilities) []string {
	backend := domain.EffectiveWebBackend(c)
	if !backend.Valid() {
		return []string{"request_gate.backend: WEB_BACKEND_UNSUPPORTED"}
	}
	if !domain.UsesM4(c) {
		return nil
	}
	var errs []string
	if backend == domain.WebBackendLegacy {
		for _, p := range c.Profiles {
			if p.RequestGate != nil && p.RequestGate.Enabled && p.RequestGate.WebProfileID != "" {
				errs = append(errs, "profile "+p.ID+" web_profile_id requires SQUID_ICAP_MODSECURITY")
			}
		}
		return errs
	}
	w := c.RequestGate.WebInspection
	if w == nil {
		return []string{"request_gate.web_inspection is required for SQUID_ICAP_MODSECURITY"}
	}
	issue := func(field, message string) { errs = append(errs, "request_gate.web_inspection."+field+": "+message) }
	check := func(field string, v, min, max int64) {
		if v < min || v > max {
			issue(field, fmt.Sprintf("must be in %d..%d", min, max))
		}
	}
	if w.SchemaVersion != 1 || caps.SchemaVersion != 1 {
		issue("schema_version", "unsupported version")
	}
	if err := domain.ValidateIdentifier(w.BundleID); err != nil {
		issue("bundle_id", err.Error())
	}
	if w.ProtocolPolicy != domain.WebHTTP1Only || !caps.HTTP1 {
		issue("protocol_policy", "only explicit HTTP1_ONLY is supported")
	}
	if !w.RequireCompleteBody {
		issue("require_complete_body", "full raw request is required; streaming partial is unsupported")
	}
	check("max_active_requests", int64(w.MaxActiveRequests), 1, 128)
	check("max_per_client_requests", int64(w.MaxPerClientRequests), 1, int64(w.MaxActiveRequests))
	check("max_pending_jobs", int64(w.MaxPendingJobs), 0, 128)
	check("worker_processes", int64(w.WorkerProcesses), 1, 4)
	check("max_raw_bytes_total", w.MaxRawBytesTotal, 1, 1<<30)
	check("max_decoded_bytes_total", w.MaxDecodedBytesTotal, 1, 1<<30)
	check("body_read_timeout_ms", int64(w.BodyReadTimeoutMS), 100, 30000)
	check("native_timeout_ms", int64(w.NativeTimeoutMS), 1, 10000)
	check("release_timeout_ms", int64(w.ReleaseTimeoutMS), 1, 5000)
	check("drain_timeout_ms", int64(w.DrainTimeoutMS), 100, 30000)
	g := domain.EffectiveRequestGateConfig(c)
	// Validate operands before multiplication: callers may invoke this validator
	// independently of ValidateRequestGate, with untrusted machine-sized ints.
	if g.MaxRawBodyBytes < 1 || g.MaxRawBodyBytes > 1<<20 {
		issue("max_raw_bytes_total", "requires max_raw_body_bytes in 1..1048576")
	} else if w.MaxRawBytesTotal < 4*(int64(g.MaxRawBodyBytes)+1) {
		issue("max_raw_bytes_total", "must reserve all raw copies for one maximum request")
	}
	if g.MaxDecompressedBodyBytes < 1 || g.MaxDecompressedBodyBytes > 4<<20 {
		issue("max_decoded_bytes_total", "requires max_decompressed_body_bytes in 1..4194304")
	} else if w.MaxDecodedBytesTotal < 2*int64(g.MaxDecompressedBodyBytes) {
		issue("max_decoded_bytes_total", "must reserve decoded view and worker copy")
	}
	// Use the runtime estimator so validation accounts for header/codec scratch
	// and over-limit sentinels as well as body copies. No accepted configuration
	// may be unable to admit even one maximum-size request.
	reservation, reservationErr := body.EstimateRequestReservation(body.HeaderFacts{Bytes: 1}, body.Limits{
		HeaderBytes: g.MaxHeaderBytes, RawBytes: g.MaxRawBodyBytes,
		DecodedBytes: g.MaxDecompressedBodyBytes, MaxRatio: g.MaxDecompressionRatio,
	})
	if reservationErr != nil {
		issue("max_raw_bytes_total", "effective request limits cannot be reserved safely")
	} else {
		raw, decoded := reservation.Bytes()
		if w.MaxRawBytesTotal > 0 && uint64(w.MaxRawBytesTotal) < raw {
			issue("max_raw_bytes_total", "insufficient aggregate raw/header/codec reservation")
		}
		if w.MaxDecodedBytesTotal > 0 && uint64(w.MaxDecodedBytesTotal) < decoded {
			issue("max_decoded_bytes_total", "insufficient decoded/worker/scratch reservation")
		}
	}
	if len(w.Profiles) == 0 || len(w.Profiles) > 16 {
		issue("profiles", "requires 1..16 bounded profile contexts")
	}
	profiles := map[string]bool{}
	for i, p := range w.Profiles {
		prefix := fmt.Sprintf("profiles[%d]", i)
		if profiles[p.ID] {
			issue(prefix+".id", "duplicate profile id")
		}
		profiles[p.ID] = true
		for _, e := range ValidateWebProfile(p) {
			issue(prefix, e)
		}
	}
	for _, p := range c.Profiles {
		gate := p.RequestGate
		if gate == nil || !gate.Enabled {
			continue
		}
		if !profiles[gate.WebProfileID] {
			issue("profiles", "profile "+p.ID+" has missing/unknown web_profile_id")
		}
		if gate.InboundTLSBinding.Enabled() && !caps.InboundTLS {
			issue("profiles", "profile "+p.ID+" requires unsupported inbound TLS binding")
		}
		if gate.OversizeAction == "ALLOW_PARTIAL" || gate.UnsupportedEncodingAction == "ALLOW_PARTIAL" {
			issue("profiles", "profile "+p.ID+" requires unsupported partial replay")
		}
	}
	if !caps.IPv6 {
		active := map[string]bool{}
		for _, p := range c.Profiles {
			active[p.ID] = p.RequestGate != nil && p.RequestGate.Enabled
		}
		for _, p := range c.Policies {
			if !p.Enabled || !active[p.SecurityProfileID] {
				continue
			}
			for _, group := range [][]string{p.SourceAddresses, p.DestinationAddresses} {
				for _, address := range group {
					prefix, pe := netip.ParsePrefix(address)
					ip, ie := netip.ParseAddr(address)
					if pe == nil && prefix.Addr().Is6() || ie == nil && ip.Is6() {
						issue("protocol_policy", "policy "+p.ID+" requires unsupported IPv6 interception")
					}
				}
			}
		}
	}
	return errs
}

func ValidateWebProfile(p domain.WebProfile) []string {
	var errs []string
	if err := domain.ValidateIdentifier(p.ID); err != nil {
		errs = append(errs, "id: "+err.Error())
	}
	if p.Mode != domain.WebDetectOnly && p.Mode != domain.WebEnforce {
		errs = append(errs, "mode must be DETECT_ONLY or ENFORCE")
	}
	if p.ParanoiaLevel < 1 || p.ParanoiaLevel > 4 {
		errs = append(errs, "paranoia_level must be in 1..4")
	}
	if p.InboundAnomalyThreshold < 1 || p.InboundAnomalyThreshold > 1000 {
		errs = append(errs, "inbound_anomaly_threshold must be in 1..1000")
	}
	if err := domain.ValidateIdentifier(p.ExclusionBundleID); err != nil {
		errs = append(errs, "exclusion_bundle_id: "+err.Error())
	}
	return errs
}
