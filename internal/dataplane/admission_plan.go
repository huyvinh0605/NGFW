package dataplane

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strings"

	configpkg "github.com/kltngfw/ngfw/internal/config"
	"github.com/kltngfw/ngfw/internal/domain"
)

// This algorithm counts IPv4 datagrams after defragmentation, before DNAT
// and conntrack, aggregated across a rule's ingress interfaces. It does not
// count connections, infer conntrack direction, or select inspection policy.
const AdmissionEarlyAlgorithm = "nft-ipv4-aggregate-token-bucket-v1"
const MaxAdmissionExpressions = 4096

type AdmissionReservation struct {
	ID                 string   `json:"id"`
	PlatformDigest     string   `json:"platform_digest"`
	OwnershipDigest    string   `json:"ownership_digest"`
	ProofDigest        string   `json:"proof_digest"`
	EarlyPriority      int      `json:"early_priority"`
	AllowedInterfaces  []string `json:"allowed_interfaces"`
	ExcludedInterfaces []string `json:"excluded_interfaces"`
	TrackedPriority    int      `json:"tracked_priority,omitempty"`
}

type AdmissionPlanRule struct {
	Rule       domain.AdmissionRule `json:"rule"`
	Interfaces []string             `json:"interfaces"`
}

type AdmissionPlan struct {
	SchemaVersion uint16               `json:"schema_version"`
	Generation    uint64               `json:"generation"`
	Mode          string               `json:"mode"`
	Reservation   AdmissionReservation `json:"reservation"`
	Rules         []AdmissionPlanRule  `json:"rules"`
	Digest        string               `json:"digest"`
}

var admissionHash = regexp.MustCompile(`^[0-9a-f]{64}$`)
var admissionInterface = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}$`)

// ReserveAdmission is an explicit deployment operation on VALUES only. A
// nonempty proof reference is necessary but not sufficient to enable runtime:
// the coordinator must verify the evidence and current inventory independently.
func ReserveAdmission(v ProtectionInventory, priority int, allowed, excluded []string, proofDigest string) (AdmissionReservation, error) {
	if err := CheckAdmissionReservation(v, priority); err != nil {
		return AdmissionReservation{}, err
	}
	r := AdmissionReservation{ID: AdmissionEarlyAlgorithm, PlatformDigest: v.PlatformDigest, ProofDigest: proofDigest, EarlyPriority: priority, AllowedInterfaces: uniqueSorted(allowed), ExcludedInterfaces: uniqueSorted(append(append([]string(nil), excluded...), "lo"))}
	if err := r.validate(); err != nil {
		return AdmissionReservation{}, err
	}
	for _, name := range append(append([]string(nil), r.AllowedInterfaces...), r.ExcludedInterfaces...) {
		if !slices.ContainsFunc(v.Links, func(link ProtectionLink) bool { return link.Name == name }) {
			return AdmissionReservation{}, fmt.Errorf("reservation interface %s absent from platform inventory", name)
		}
	}
	for _, name := range r.AllowedInterfaces {
		index := slices.IndexFunc(v.Links, func(link ProtectionLink) bool { return link.Name == name })
		link := v.Links[index]
		if link.ReceiveAggregation == nil || *link.ReceiveAggregation || !admissionHash.MatchString(link.OffloadDigest) {
			return AdmissionReservation{}, fmt.Errorf("%w: receive aggregation must be verified OFF for ingress %s before datagram/L3-byte admission", domain.ErrProtectionUnsupported, name)
		}
	}
	r.OwnershipDigest = r.ownershipDigest()
	return r, nil
}

func (r AdmissionReservation) ownershipDigest() string {
	// Platform/proof are separate identities; ownership covers every resource
	// used by this algorithm (no packet mark, queue, NFLOG or dynamic map).
	parts := []any{AdmissionTableName, AdmissionOwnerComment, AdmissionEarlyAlgorithm, r.EarlyPriority, r.AllowedInterfaces, r.ExcludedInterfaces}
	if r.TrackedPriority != 0 {
		parts = append(parts, AdmissionTrackedAlgorithm, r.TrackedPriority)
	}
	if r.ID == AdmissionStockCombinedAlgorithm {
		parts = append(parts, AdmissionStockAlgorithm)
	}
	v, _ := json.Marshal(parts)
	return sha256Hex(v)
}

func (r AdmissionReservation) validate() error {
	validAlgorithm := r.ID == AdmissionEarlyAlgorithm && r.TrackedPriority == 0 || (r.ID == AdmissionCombinedAlgorithm || r.ID == AdmissionStockCombinedAlgorithm) && r.TrackedPriority > -15 && r.TrackedPriority < -5
	if !validAlgorithm || !admissionHash.MatchString(r.PlatformDigest) || !admissionHash.MatchString(r.ProofDigest) || r.EarlyPriority <= -400 || r.EarlyPriority >= -200 || len(r.AllowedInterfaces) == 0 || len(r.AllowedInterfaces) > 32 || len(r.ExcludedInterfaces) > 64 {
		return errors.New("invalid admission reservation")
	}
	if !slices.Contains(r.ExcludedInterfaces, "lo") {
		return errors.New("loopback must be excluded from admission")
	}
	for _, names := range [][]string{r.AllowedInterfaces, r.ExcludedInterfaces} {
		if !slices.Equal(names, uniqueSorted(names)) {
			return errors.New("reservation interfaces must be canonical")
		}
		for _, name := range names {
			if !admissionInterface.MatchString(name) {
				return errors.New("invalid reservation interface name")
			}
		}
	}
	for _, name := range r.AllowedInterfaces {
		if slices.Contains(r.ExcludedInterfaces, name) {
			return errors.New("admission interface is both allowed and excluded")
		}
	}
	return nil
}

// CompileAdmissionPlan has no I/O and never enables a capability. The first
// backend supports early aggregate packet/byte rates only; a requested stateful
// metric or inspection-selected scope must fail instead of being approximated.
func CompileAdmissionPlan(c domain.Config, generation uint64, r AdmissionReservation) (*AdmissionPlan, error) {
	if errs := configpkg.ValidateProtection(c); len(errs) != 0 {
		return nil, fmt.Errorf("invalid admission configuration: %s", strings.Join(errs, "; "))
	}
	if c.Protection == nil || c.Protection.Admission == nil || c.Protection.Admission.Mode == "OFF" {
		return nil, nil
	}
	if err := r.validate(); err != nil {
		return nil, err
	}
	if generation == 0 || r.OwnershipDigest != r.ownershipDigest() {
		return nil, errors.New("admission generation or ownership digest mismatch")
	}
	plan := &AdmissionPlan{SchemaVersion: 1, Generation: generation, Mode: c.Protection.Admission.Mode, Reservation: r}
	if r.TrackedPriority != 0 {
		plan.SchemaVersion = 2
	}
	if r.ID == AdmissionStockCombinedAlgorithm {
		plan.SchemaVersion = 3
	}
	plan.Reservation.AllowedInterfaces = slices.Clone(r.AllowedInterfaces)
	plan.Reservation.ExcludedInterfaces = slices.Clone(r.ExcludedInterfaces)
	for _, iface := range c.Interfaces {
		if iface.Mode == domain.InterfaceManagement && !slices.Contains(r.ExcludedInterfaces, iface.SystemName) {
			return nil, errors.New("management interface is not in the deployment exclusion registry")
		}
	}
	cloned := domain.CloneProtectionConfig(c.Protection)
	expressions := 12 // fixed base-chain exclusions and identity
	if r.TrackedPriority != 0 {
		expressions += 16
	}
	for _, rule := range cloned.Admission.Rules {
		stock := rule.AlgorithmID == AdmissionStockAlgorithm
		algorithmOK := rule.AlgorithmID == AdmissionEarlyAlgorithm && rule.Scope.Direction == "BOTH" || rule.AlgorithmID == AdmissionTrackedAlgorithm && r.TrackedPriority != 0
		if stock {
			if err := validateStockAdmissionRule(rule, plan.Mode, r); err != nil {
				return nil, err
			}
		} else if !algorithmOK || rule.Target == "INSPECTION" || rule.Metric != "PACKETS_PER_SECOND" && rule.Metric != "BYTES_PER_SECOND" {
			return nil, fmt.Errorf("%w: rule %s requires an unsupported admission algorithm, direction, target or metric", domain.ErrProtectionUnsupported, rule.ID)
		}
		if rule.Target == "DESTINATION" && len(rule.Scope.DestinationCIDRs) == 0 {
			return nil, errors.New("destination admission requires explicit pre-DNAT IPv4 prefixes")
		}
		// Fixed per-rule buckets allocate all state at transaction time, not per
		// arriving source. Failure leaves the previous snapshot in force; this
		// backend cannot promise DROP_SCOPE on an allocation failure.
		if !stock && rule.OnResourceFailure != "CONTINUE_LEGACY" {
			return nil, fmt.Errorf("%w: fixed-bucket backend cannot guarantee DROP_SCOPE on resource allocation failure", domain.ErrProtectionUnsupported)
		}
		// nft's burst wire value is u32. Rate must retain a nonzero nanosecond
		// token cost, and byte rate+burst multiplication must not overflow u64.
		if rule.Burst > math.MaxUint32 || rule.Rate > 1_000_000_000 || (rule.Metric == "BYTES_PER_SECOND" && rule.Rate+rule.Burst > math.MaxUint64/1_000_000_000) {
			return nil, errors.New("admission rate/burst exceeds kernel arithmetic bounds")
		}
		var interfaces []string
		for _, zone := range rule.Scope.ZoneIDs {
			var zoneInterfaces []string
			for _, iface := range c.Interfaces {
				if iface.ZoneID != zone {
					continue
				}
				if (iface.Mode != domain.InterfaceL3 && iface.Mode != domain.InterfaceVLANSub) || !iface.AdminState || !slices.Contains(r.AllowedInterfaces, iface.SystemName) {
					return nil, fmt.Errorf("admission zone %s contains an inactive or unreserved interface", zone)
				}
				zoneInterfaces = append(zoneInterfaces, iface.SystemName)
			}
			if len(zoneInterfaces) == 0 {
				return nil, fmt.Errorf("admission zone %s has no registered ingress interface", zone)
			}
			interfaces = append(interfaces, zoneInterfaces...)
		}
		rule.Scope.ZoneIDs = uniqueSorted(rule.Scope.ZoneIDs)
		rule.Scope.DestinationCIDRs = uniqueSorted(rule.Scope.DestinationCIDRs)
		rule.Scope.Services, _ = domain.CanonicalServiceList(rule.Scope.Services)
		expressions += 7 + max(1, len(rule.Scope.Services))
		if stock {
			expressions += 4
		}
		if expressions > MaxAdmissionExpressions {
			return nil, domain.ErrProtectionCapacity
		}
		plan.Rules = append(plan.Rules, AdmissionPlanRule{Rule: rule, Interfaces: uniqueSorted(interfaces)})
	}
	plan.Digest = plan.digest()
	return plan, nil
}

func (p AdmissionPlan) digest() string {
	p.Digest = ""
	v, _ := json.Marshal(p)
	return sha256Hex(v)
}

func (p AdmissionPlan) Clone() AdmissionPlan {
	raw, _ := json.Marshal(p)
	var out AdmissionPlan
	_ = json.Unmarshal(raw, &out)
	return out
}

func admissionRuleName(id string) string { return "r_" + sha256Hex([]byte(id))[:24] }

// RenderAdmissionTable emits only the reserved table. Replacement/deletion,
// inventory fencing, validation, readback and rollback belong to the existing
// activation coordinator; this function never runs nft or flushes other tables.
// Shared fixed buckets preserve identical packet/byte accounting across placements.
func renderAdmissionBuckets(b *strings.Builder, p AdmissionPlan) error {
	seen := map[string]bool{}
	expressions := 12
	if p.Reservation.TrackedPriority != 0 {
		expressions += 16
	}
	for _, pr := range p.Rules {
		r := pr.Rule
		expressions += 7 + max(1, len(r.Scope.Services))
		if r.AlgorithmID == AdmissionStockAlgorithm {
			expressions += 4
		}
		if expressions > MaxAdmissionExpressions {
			return domain.ErrProtectionCapacity
		}
		if seen[r.ID] {
			return errors.New("duplicate admission rule identity")
		}
		seen[r.ID] = true
		if err := validateAdmissionPlanRule(pr, p.Reservation, p.Mode); err != nil {
			return err
		}
		name := admissionRuleName(r.ID)
		if r.AlgorithmID == AdmissionStockAlgorithm {
			renderStockAdmissionMeter(b, p, pr)
		} else {
			fmt.Fprintf(b, " counter %s_under {}\n counter %s_over {}\n chain %s_meter {\n", name, name, name)
			limit := fmt.Sprintf("limit rate over %d/second burst %d packets", r.Rate, r.Burst)
			if r.Metric == "BYTES_PER_SECOND" {
				limit = fmt.Sprintf("limit rate over %d bytes/second burst %d bytes", r.Rate, r.Burst)
			}
			verdict := "return"
			if p.Mode == "ENFORCE" {
				verdict = "drop"
			}
			fmt.Fprintf(b, "  %s counter name %s_over %s\n  counter name %s_under return\n }\n", limit, name, verdict, name)
		}
		fmt.Fprintf(b, " chain %s_scope {\n", name)
		if len(r.Scope.Services) == 0 || slices.Contains(r.Scope.Services, "any") {
			fmt.Fprintf(b, "  goto %s_meter\n", name)
		} else {
			for _, service := range r.Scope.Services {
				expr, err := serviceExpression(service)
				if r.AlgorithmID == AdmissionTrackedAlgorithm || r.AlgorithmID == AdmissionStockAlgorithm {
					expr, err = trackedAdmissionService(service)
				}
				if err != nil {
					return err
				}
				// goto returns to the base-chain caller after the meter returns;
				// overlapping services therefore cannot debit one packet twice.
				fmt.Fprintf(b, "  %s goto %s_meter\n", expr, name)
			}
		}
		b.WriteString(" }\n")
	}
	return nil
}

func RenderAdmissionTable(p AdmissionPlan) (string, error) {
	validSchema := p.SchemaVersion == 1 && p.Reservation.ID == AdmissionEarlyAlgorithm || p.SchemaVersion == 2 && p.Reservation.ID == AdmissionCombinedAlgorithm || p.SchemaVersion == 3 && p.Reservation.ID == AdmissionStockCombinedAlgorithm
	if !validSchema || p.Generation == 0 || p.Mode != "OBSERVE" && p.Mode != "ENFORCE" || len(p.Rules) == 0 || len(p.Rules) > configpkg.MaxAdmissionRules || p.Digest != p.digest() || p.Reservation.OwnershipDigest != p.Reservation.ownershipDigest() {
		return "", errors.New("invalid admission plan identity")
	}
	if err := p.Reservation.validate(); err != nil {
		return "", err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "table inet %s {\n comment \"%s\"\n chain identity { comment \"%s\"; }\n", AdmissionTableName, AdmissionOwnerComment, p.Digest)
	if err := renderAdmissionBuckets(&b, p); err != nil {
		return "", err
	}
	fmt.Fprintf(&b, " chain early {\n type filter hook prerouting priority %d; policy accept;\n", p.Reservation.EarlyPriority)
	b.WriteString("  meta nfproto != ipv4 return\n")
	fmt.Fprintf(&b, "  iifname %s return\n", quoteSet(p.Reservation.ExcludedInterfaces))
	// Control-plane protocols are excluded even when a selected zone carries
	// them. Exemptions are deliberately visible and part of the algorithm ID.
	b.WriteString("  ip protocol { 89, 112 } return\n  ip daddr { 224.0.0.0/4, 255.255.255.255 } return\n")
	b.WriteString("  tcp sport 179 return\n  tcp dport 179 return\n  udp sport { 67, 68, 3784, 3785, 4784 } return\n  udp dport { 67, 68, 3784, 3785, 4784 } return\n")
	for _, pr := range p.Rules {
		if pr.Rule.AlgorithmID != AdmissionEarlyAlgorithm {
			continue
		}
		fmt.Fprintf(&b, "  iifname %s ", quoteSet(pr.Interfaces))
		if len(pr.Rule.Scope.DestinationCIDRs) != 0 {
			fmt.Fprintf(&b, "ip daddr %s ", valueOrSet(pr.Rule.Scope.DestinationCIDRs, false))
		}
		fmt.Fprintf(&b, "jump %s_scope\n", admissionRuleName(pr.Rule.ID))
	}
	b.WriteString(" }\n")
	if p.Reservation.TrackedPriority != 0 {
		renderTrackedAdmissionChain(&b, p)
	}
	b.WriteString("}\n")
	return b.String(), nil
}

// Revalidate serialized IR through the same compiler, rather than trusting
// hash equality as validation of fields or accepting raw nft strings.
func validateAdmissionPlanRule(pr AdmissionPlanRule, r AdmissionReservation, mode string) error {
	if !slices.Equal(pr.Interfaces, uniqueSorted(pr.Interfaces)) || len(pr.Interfaces) == 0 || len(pr.Rule.Scope.ZoneIDs) == 0 {
		return errors.New("invalid admission plan interfaces or zones")
	}
	c := domain.Config{Protection: &domain.ProtectionConfig{SchemaVersion: 1, Admission: &domain.AdmissionConfig{Mode: mode, Rules: []domain.AdmissionRule{pr.Rule}}}}
	for _, zone := range pr.Rule.Scope.ZoneIDs {
		c.Zones = append(c.Zones, domain.Zone{ID: zone})
	}
	// Scope/interface mapping is bound by the original config in an activation
	// snapshot. Here it suffices to validate the IR's selectors and safety bounds.
	for _, name := range pr.Interfaces {
		c.Interfaces = append(c.Interfaces, domain.Interface{SystemName: name, Mode: domain.InterfaceL3, AdminState: true, ZoneID: pr.Rule.Scope.ZoneIDs[0]})
	}
	for _, zone := range pr.Rule.Scope.ZoneIDs[1:] {
		c.Interfaces = append(c.Interfaces, domain.Interface{SystemName: pr.Interfaces[0], Mode: domain.InterfaceL3, AdminState: true, ZoneID: zone})
	}
	_, err := CompileAdmissionPlan(c, 1, r)
	return err
}
