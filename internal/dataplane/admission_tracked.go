package dataplane

import (
	"errors"
	"fmt"
	"strings"

	"github.com/kltngfw/ngfw/internal/domain"
)

// This algorithm counts routed IPv4 packets/L3 bytes, not connections. Zones
// select the CURRENT ingress interface; destination/service selectors use the
// ORIGINAL conntrack tuple (pre-DNAT) in both directions. Each rule owns one
// fixed token bucket shared across its selected interfaces and directions.
const AdmissionTrackedAlgorithm = "nft-ipv4-tracked-token-bucket-v1"
const AdmissionCombinedAlgorithm = "nft-ipv4-admission-combined-v2"

// ReserveTrackedAdmission extends the early reservation only after a distinct
// deployment proof. No marks, queues, per-flow sets or conntrack writes exist.
func ReserveTrackedAdmission(v ProtectionInventory, early, tracked int, allowed, excluded []string, proof string) (AdmissionReservation, error) {
	r, err := ReserveAdmission(v, early, allowed, excluded, proof)
	if err != nil {
		return AdmissionReservation{}, err
	}
	// Preserve M2 revoke (-20), M3 App Guard (-15), DNAT zone guard (-5),
	// M1/M2 policy (0) and inspection (10). Never pick a priority implicitly.
	if tracked <= -15 || tracked >= -5 {
		return AdmissionReservation{}, errors.New("tracked admission must follow App Guard and precede DNAT zone guard")
	}
	for _, hook := range v.Hooks {
		if (hook.Family == "ip" || hook.Family == "ip6" || hook.Family == "inet") && hook.Hook == "forward" && hook.Priority == tracked && hook.Table != AdmissionTableName {
			return AdmissionReservation{}, errors.New("tracked admission hook priority is occupied")
		}
	}
	r.ID, r.TrackedPriority = AdmissionCombinedAlgorithm, tracked
	r.OwnershipDigest = r.ownershipDigest()
	return r, r.validate()
}

func trackedAdmissionService(raw string) (string, error) {
	s, err := domain.ParseServiceSelector(raw)
	if err != nil {
		return "", err
	}
	if s.Protocol == "any" {
		return "", nil
	}
	expr := "meta l4proto " + s.Protocol
	if s.AllPorts {
		return expr, nil
	}
	ports := fmt.Sprint(s.First)
	if s.Last != s.First {
		ports += "-" + fmt.Sprint(s.Last)
	}
	return expr + " ct original proto-dst " + ports, nil
}

func renderTrackedAdmissionChain(b *strings.Builder, p AdmissionPlan) {
	fmt.Fprintf(b, " chain tracked {\n type filter hook forward priority %d; policy accept;\n", p.Reservation.TrackedPriority)
	b.WriteString("  meta nfproto != ipv4 return\n  ct state { invalid, untracked } return\n")
	fmt.Fprintf(b, "  iifname %s return\n  oifname %s return\n", quoteSet(p.Reservation.ExcludedInterfaces), quoteSet(p.Reservation.ExcludedInterfaces))
	b.WriteString("  ip protocol { 89, 112 } return\n  ip daddr { 224.0.0.0/4, 255.255.255.255 } return\n")
	b.WriteString("  tcp sport 179 return\n  tcp dport 179 return\n  udp sport { 67, 68, 3784, 3785, 4784 } return\n  udp dport { 67, 68, 3784, 3785, 4784 } return\n")
	// Also exclude NAT-translated control ports from their original tuple.
	b.WriteString("  meta l4proto tcp ct original proto-dst 179 return\n  meta l4proto udp ct original proto-dst { 67, 68, 3784, 3785, 4784 } return\n")
	for _, pr := range p.Rules {
		if pr.Rule.AlgorithmID != AdmissionTrackedAlgorithm && pr.Rule.AlgorithmID != AdmissionStockAlgorithm {
			continue
		}
		fmt.Fprintf(b, "  iifname %s ", quoteSet(pr.Interfaces))
		if pr.Rule.Scope.Direction != "BOTH" {
			fmt.Fprintf(b, "ct direction %s ", strings.ToLower(pr.Rule.Scope.Direction))
		}
		if len(pr.Rule.Scope.DestinationCIDRs) > 0 {
			fmt.Fprintf(b, "ct original ip daddr %s ", valueOrSet(pr.Rule.Scope.DestinationCIDRs, false))
		}
		fmt.Fprintf(b, "jump %s_scope\n", admissionRuleName(pr.Rule.ID))
	}
	b.WriteString(" }\n")
}
