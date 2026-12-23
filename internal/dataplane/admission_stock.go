package dataplane

import (
	"errors"
	"fmt"
	"math"
	"strings"

	"github.com/kltngfw/ngfw/internal/domain"
)

const AdmissionStockAlgorithm = domain.AdmissionConnectionAlgorithm
const AdmissionStockCombinedAlgorithm = "nft-ipv4-admission-stock-v3"

var stockAdmissionProofCases = []string{
	"concurrent-budget", "confirmed-bypass", "old-idle-coverage", "native-time-wait-release",
	"observe-without-connlimit", "later-policy-still-enforced", "routed-nat-and-scope",
	"epoch-reapply-and-recreate", "native-counter-semantics", "provisional-zone-and-reuse",
	"udp-expiry-and-denied-retries",
	"confirmed-still-subject-to-packet-budget", "shared-clients-and-control-exclusion",
	"tcp-confirmed-retransmission",
}

// A distinct reservation prevents packet/byte-only deployment evidence from
// enabling connection enforcement. No new hooks, marks or tracking source.
func ReserveStockAdmission(v ProtectionInventory, early, tracked int, allowed, excluded []string, proof string) (AdmissionReservation, error) {
	r, err := ReserveTrackedAdmission(v, early, tracked, allowed, excluded, proof)
	if err != nil {
		return AdmissionReservation{}, err
	}
	r.ID = AdmissionStockCombinedAlgorithm
	r.OwnershipDigest = r.ownershipDigest()
	return r, r.validate()
}

func validateStockAdmissionRule(rule domain.AdmissionRule, mode string, r AdmissionReservation) error {
	if r.ID != AdmissionStockCombinedAlgorithm || r.TrackedPriority == 0 || rule.Metric != "CONCURRENT_CONNECTIONS" || rule.Scope.Direction != "ORIGINAL" || rule.Target != "NGFW" && rule.Target != "DESTINATION" {
		return fmt.Errorf("%w: stock connlimit requires registered IPv4 ORIGINAL NGFW/DESTINATION placement", domain.ErrProtectionUnsupported)
	}
	if rule.ConcurrentMax == 0 || rule.ConcurrentMax > math.MaxUint32 || rule.Rate != 0 || rule.Burst != 0 || rule.ByteLayer != "" {
		return errors.New("stock connlimit requires a positive u32 concurrent_max and no rate/burst/byte_layer")
	}
	if rule.OnResourceFailure != "KERNEL_NATIVE" && !(mode == "OBSERVE" && rule.OnResourceFailure == "CONTINUE_LEGACY") {
		return fmt.Errorf("%w: stock connlimit cannot guarantee allocator fail-open", domain.ErrProtectionUnsupported)
	}
	if len(rule.Scope.Services) == 0 {
		return fmt.Errorf("%w: stock connlimit requires explicit TCP/UDP service selectors", domain.ErrProtectionUnsupported)
	}
	for _, raw := range rule.Scope.Services {
		s, err := domain.ParseServiceSelector(raw)
		if err != nil || s.Protocol != "tcp" && s.Protocol != "udp" {
			return fmt.Errorf("%w: stock connlimit only supports explicit TCP/UDP services", domain.ErrProtectionUnsupported)
		}
	}
	return nil
}

// Exactly one meter per rule: goto from overlapping services returns to the
// base-chain caller, so neither interfaces nor service overlap multiply quota.
// Confirmed bypass is local to this rule; later packet/byte and security rules
// still run. OBSERVE never evaluates connlimit (even without an explicit drop).
func renderStockAdmissionMeter(b *strings.Builder, p AdmissionPlan, pr AdmissionPlanRule) {
	r := pr.Rule
	n := admissionRuleName(r.ID)
	fmt.Fprintf(b, " counter %s_under {}\n counter %s_over {}\n counter %s_seen {}\n counter %s_bypass {}\n chain %s_meter {\n", n, n, n, n, n)
	fmt.Fprintf(b, "  counter name %s_seen\n  ct status confirmed counter name %s_bypass counter name %s_under return\n", n, n, n)
	if p.Mode == "ENFORCE" {
		fmt.Fprintf(b, "  ct count over %d counter name %s_over drop\n", r.ConcurrentMax, n)
	}
	fmt.Fprintf(b, "  counter name %s_under return\n }\n", n)
}
