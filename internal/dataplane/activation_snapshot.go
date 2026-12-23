package dataplane

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/kltngfw/ngfw/internal/connectivity"
	"github.com/kltngfw/ngfw/internal/domain"
)

const (
	ActivationSnapshotSchema           = 4
	ProtectionActivationSnapshotSchema = 5
	repairedActivationSnapshotSchema   = 3
)

// ActivationSnapshot is the immutable compiler input and output identity for
// one Linux dataplane generation.  Keeping the previous snapshot in the
// activation journal prevents rollback from accidentally compiling the old
// Config with the target generation's epoch, zone slots, or inspection plan.
type ActivationSnapshot struct {
	WebArtifacts        *domain.WebKernelReceipt     `json:"web_artifacts,omitempty"`
	Schema              int                          `json:"schema"`
	Config              domain.Config                `json:"config"`
	Generation          uint64                       `json:"generation"`
	M2Options           M2CompileOptions             `json:"m2_options"`
	InspectionPlan      InspectionPlan               `json:"inspection_plan"`
	UsesM3              bool                         `json:"uses_m3"`
	ArtifactHash        string                       `json:"artifact_hash"`
	StaticRulesetHash   string                       `json:"static_ruleset_hash"`
	ProxyPlan           *ProxySelectionPlan          `json:"proxy_plan,omitempty"`
	ProxyArtifacts      *domain.RequestGateArtifacts `json:"proxy_artifacts,omitempty"`
	ProxyRoute          *TPROXYRoutePlan             `json:"proxy_route,omitempty"`
	AdmissionPlan       *AdmissionPlan               `json:"admission_plan,omitempty"`
	InspectionAdmission *InspectionPlacementSnapshot `json:"inspection_admission,omitempty"`
}

// PrepareM3Activation compiles all policy and inspection selection state
// before any kernel mutation.  It is valid for an inspection-OFF target too;
// the resulting empty inspection chain is what removes a previous M3 selector.
func PrepareM3Activation(value domain.Config, generation uint64, options M2CompileOptions) (ActivationSnapshot, connectivity.Program, RulesetBundle, error) {
	return prepareActivation(value, generation, options, false, ActivationSnapshotSchema)
}

// PrepareNetworkServicesActivation is an explicit coordinator-only compiler
// entry point. Public/legacy activation remains gated until T08 assembly.
func PrepareNetworkServicesActivation(value domain.Config, generation uint64, options M2CompileOptions) (ActivationSnapshot, connectivity.Program, RulesetBundle, error) {
	return prepareActivation(value, generation, options, true, ActivationSnapshotSchema)
}
func prepareActivation(value domain.Config, generation uint64, options M2CompileOptions, networkServices bool, schema int) (ActivationSnapshot, connectivity.Program, RulesetBundle, error) {
	program, err := connectivity.CompileForCapabilities(value, generation, connectivity.Capabilities{Inspection: true, RequestGate: true, NetworkServices: networkServices})
	if err != nil {
		return ActivationSnapshot{}, connectivity.Program{}, RulesetBundle{}, err
	}
	proxyPlan, err := CompileM4ProxySelection(value, generation)
	if err != nil {
		return ActivationSnapshot{}, connectivity.Program{}, RulesetBundle{}, err
	}
	plan, err := CompileInspectionPlan(value, program)
	if err != nil {
		return ActivationSnapshot{}, connectivity.Program{}, RulesetBundle{}, err
	}
	usesM3 := domain.UsesM3(value)
	var bundle RulesetBundle
	if usesM3 {
		bundle, err = compileM3BundleForSchema(value, options, plan, schema)
	} else {
		bundle, err = compileRollbackBundle(value, options, generation, schema)
	}
	if err != nil {
		return ActivationSnapshot{}, connectivity.Program{}, RulesetBundle{}, err
	}
	configCopy, err := cloneActivationConfig(value)
	if err != nil {
		return ActivationSnapshot{}, connectivity.Program{}, RulesetBundle{}, err
	}
	snapshot := ActivationSnapshot{
		Schema:         schema,
		Config:         configCopy,
		Generation:     generation,
		M2Options:      options.Clone(),
		InspectionPlan: cloneInspectionPlan(plan),
		UsesM3:         usesM3,
		ProxyPlan:      &proxyPlan,
	}
	if proxyPlan.Enabled {
		route := M4TPROXYRoutePlan()
		snapshot.ProxyRoute = &route
	}
	bundle, err = withM4Bundle(bundle, value, proxyPlan)
	if err != nil {
		return ActivationSnapshot{}, connectivity.Program{}, RulesetBundle{}, err
	}
	snapshot.ArtifactHash, err = activationArtifactHash(snapshot)
	if err != nil {
		return ActivationSnapshot{}, connectivity.Program{}, RulesetBundle{}, err
	}
	snapshot.StaticRulesetHash, err = rulesetBundleHash(bundle)
	if err != nil {
		return ActivationSnapshot{}, connectivity.Program{}, RulesetBundle{}, err
	}
	return snapshot, program, bundle, nil
}

// CompileActivationSnapshot verifies both persisted hashes and returns the
// exact static bundle represented by the snapshot.  A corrupt/stale journal is
// rejected before network or nftables state is touched.
func CompileActivationSnapshot(snapshot ActivationSnapshot) (RulesetBundle, error) {
	if pin := snapshot.WebArtifacts; pin != nil {
		if !snapshotUsesM4(&snapshot) || !domain.UsesWebInspection(snapshot.Config) || snapshot.ProxyArtifacts != nil || !validWebSelectorPin(*pin, *snapshot.ProxyPlan) {
			return RulesetBundle{}, errors.New("invalid web selector identity in activation snapshot")
		}
	}
	if snapshot.Schema != ComposedAdmissionActivationSnapshotSchema && snapshot.InspectionAdmission != nil {
		return RulesetBundle{}, errors.New("inspection admission requires schema 6")
	}
	if snapshot.Schema != ProtectionActivationSnapshotSchema && snapshot.Schema != ComposedAdmissionActivationSnapshotSchema && (domain.UsesProtection(snapshot.Config) || snapshot.AdmissionPlan != nil) {
		return RulesetBundle{}, errors.New("PROTECTION_UNSUPPORTED: snapshot requires an uninstalled protection backend")
	}
	switch snapshot.Schema {
	case 1, 2, repairedActivationSnapshotSchema, ActivationSnapshotSchema, ProtectionActivationSnapshotSchema, ComposedAdmissionActivationSnapshotSchema:
	default:
		return RulesetBundle{}, fmt.Errorf("unsupported activation snapshot schema %d", snapshot.Schema)
	}
	expectedArtifact, err := activationArtifactHash(snapshot)
	if err != nil {
		return RulesetBundle{}, err
	}
	if snapshot.ArtifactHash == "" || snapshot.ArtifactHash != expectedArtifact {
		return RulesetBundle{}, errors.New("activation snapshot artifact hash mismatch")
	}
	compilerConfig := snapshot.Config
	if snapshot.Schema == ComposedAdmissionActivationSnapshotSchema {
		if snapshot.InspectionAdmission == nil || snapshot.AdmissionPlan != nil || snapshot.InspectionAdmission.Generation != snapshot.Generation {
			return RulesetBundle{}, errors.New("invalid composed admission snapshot")
		}
		compilerConfig = admissionLegacyProjection(snapshot.Config)
	}
	if snapshot.Schema == ProtectionActivationSnapshotSchema {
		if snapshot.AdmissionPlan == nil {
			return RulesetBundle{}, errors.New("protection snapshot lacks admission plan")
		}
		expected, err := CompileAdmissionPlan(snapshot.Config, snapshot.Generation, snapshot.AdmissionPlan.Reservation)
		if err != nil {
			return RulesetBundle{}, err
		}
		if expected == nil || expected.Digest != snapshot.AdmissionPlan.Digest || snapshot.AdmissionPlan.digest() != expected.Digest {
			return RulesetBundle{}, errors.New("protection snapshot plan differs from configuration or generation")
		}
		compilerConfig = admissionLegacyProjection(snapshot.Config)
	}
	var bundle RulesetBundle
	if snapshot.UsesM3 {
		bundle, err = compileM3BundleForSchema(compilerConfig, snapshot.M2Options, snapshot.InspectionPlan, snapshot.Schema)
	} else {
		bundle, err = compileRollbackBundle(compilerConfig, snapshot.M2Options, snapshot.Generation, snapshot.Schema)
	}
	if err != nil {
		return RulesetBundle{}, err
	}
	if snapshot.Schema >= 2 {
		if snapshot.ProxyPlan == nil || snapshot.ProxyPlan.Generation != snapshot.Generation {
			return RulesetBundle{}, errors.New("activation snapshot lacks matching proxy plan")
		}
		if snapshot.ProxyPlan.Enabled {
			if snapshot.ProxyRoute == nil || *snapshot.ProxyRoute != M4TPROXYRoutePlan() {
				return RulesetBundle{}, errors.New("activation snapshot has inconsistent M4 policy routing")
			}
		} else if snapshot.ProxyRoute != nil {
			return RulesetBundle{}, errors.New("disabled proxy snapshot contains policy routing")
		}
		bundle, err = withM4Bundle(bundle, compilerConfig, *snapshot.ProxyPlan)
		if err != nil {
			return RulesetBundle{}, err
		}
	} else if domain.UsesM4(snapshot.Config) {
		return RulesetBundle{}, errors.New("legacy activation snapshot cannot enable M4")
	}
	if snapshot.Schema < repairedActivationSnapshotSchema {
		bundle.InspectionSchema = legacyInspectionSchemaScript()
		bundle.PolicyTransaction = strings.ReplaceAll(bundle.PolicyTransaction,
			"meta l4proto { tcp, udp } ct id vmap @app_denied_v4\n",
			"meta l4proto { tcp, udp } ct zone . ct id . ct original ip saddr . ct original proto-src . ct original ip daddr . ct original proto-dst . meta l4proto @app_denied_v4 drop\n")
	}
	if snapshot.AdmissionPlan != nil {
		if _, err := RenderAdmissionTable(*snapshot.AdmissionPlan); err != nil {
			return RulesetBundle{}, err
		}
		plan := snapshot.AdmissionPlan.Clone()
		bundle.AdmissionPlan = &plan
	}
	if snapshot.InspectionAdmission != nil {
		s := *snapshot.InspectionAdmission
		s.Reservation = cloneAdmissionReservation(s.Reservation)
		p, err := compileAdmissionComposition(snapshot.Config, snapshot.Generation, s.Reservation, s.Priority, s.Proof, connectivity.Capabilities{Inspection: true, RequestGate: true, NetworkServices: domain.UsesNetworkServices(snapshot.Config)})
		if err != nil {
			return RulesetBundle{}, err
		}
		if p == nil {
			return RulesetBundle{}, errors.New("composed admission snapshot has no rules")
		}
		table, err := p.Render()
		if err != nil {
			return RulesetBundle{}, err
		}
		cfg, err := cloneActivationConfig(snapshot.Config)
		if err != nil {
			return RulesetBundle{}, err
		}
		bundle.ComposedAdmission = &ComposedAdmissionArtifact{Config: cfg, Placement: s, TableHash: sha256Hex([]byte(table))}
		if _, err := bundle.ComposedAdmission.Compile(); err != nil {
			return RulesetBundle{}, err
		}
	}
	expectedRules, err := rulesetBundleHash(bundle)
	if err != nil {
		return RulesetBundle{}, err
	}
	if snapshot.StaticRulesetHash == "" || snapshot.StaticRulesetHash != expectedRules {
		// Authenticate the exact historical port-only Squid selector. Old
		// journals remain readable, while new compilations target loopback.
		if snapshot.StaticRulesetHash != "" && domain.UsesWebInspection(snapshot.Config) {
			legacy := bundle
			legacy.PolicyTransaction = strings.ReplaceAll(legacy.PolicyTransaction, "tproxy ip to 127.0.0.1:", "tproxy ip to :")
			if legacyHash, e := rulesetBundleHash(legacy); e == nil && legacyHash == snapshot.StaticRulesetHash {
				return legacy, nil
			}
		}
		return RulesetBundle{}, errors.New("activation snapshot static ruleset hash mismatch")
	}
	return bundle, nil
}

// Authenticate historical bytes before recompiling their exact configuration
// and generation for the fixed kernel schema. Legacy hashes remain readable;
// compensation and startup never reinstall the broken seven-field guard.
func upgradeActivationSnapshot(snapshot ActivationSnapshot) (ActivationSnapshot, error) {
	if _, err := CompileActivationSnapshot(snapshot); err != nil {
		return ActivationSnapshot{}, err
	}
	if snapshot.Schema >= repairedActivationSnapshotSchema {
		return cloneActivationSnapshot(snapshot), nil
	}
	next, _, _, err := prepareActivation(snapshot.Config, snapshot.Generation, snapshot.M2Options,
		domain.UsesNetworkServices(snapshot.Config), repairedActivationSnapshotSchema)
	if err != nil {
		return ActivationSnapshot{}, err
	}
	if snapshot.WebArtifacts != nil {
		copy := *snapshot.WebArtifacts
		next.WebArtifacts = &copy
	}
	if snapshot.ProxyArtifacts != nil {
		copy := *snapshot.ProxyArtifacts
		next.ProxyArtifacts = &copy
	}
	next.ArtifactHash, err = activationArtifactHash(next)
	return next, err
}

func cloneActivationSnapshot(value ActivationSnapshot) ActivationSnapshot {
	if value.InspectionAdmission != nil {
		copy := *value.InspectionAdmission
		copy.Reservation = cloneAdmissionReservation(copy.Reservation)
		value.InspectionAdmission = &copy
	}
	if configCopy, err := cloneActivationConfig(value.Config); err == nil {
		value.Config = configCopy
	}
	value.M2Options = value.M2Options.Clone()
	value.InspectionPlan = cloneInspectionPlan(value.InspectionPlan)
	if value.ProxyPlan != nil {
		plan := value.ProxyPlan.Clone()
		value.ProxyPlan = &plan
	}
	if value.WebArtifacts != nil {
		copy := *value.WebArtifacts
		value.WebArtifacts = &copy
	}
	if value.ProxyArtifacts != nil {
		artifacts := *value.ProxyArtifacts
		value.ProxyArtifacts = &artifacts
	}
	if value.ProxyRoute != nil {
		route := *value.ProxyRoute
		value.ProxyRoute = &route
	}
	if value.AdmissionPlan != nil {
		plan := value.AdmissionPlan.Clone()
		value.AdmissionPlan = &plan
	}
	return value
}

func cloneActivationConfig(value domain.Config) (domain.Config, error) {
	payload, err := json.Marshal(value)
	if err != nil {
		return domain.Config{}, err
	}
	var result domain.Config
	if err := json.Unmarshal(payload, &result); err != nil {
		return domain.Config{}, err
	}
	return result, nil
}

func cloneInspectionPlan(value InspectionPlan) InspectionPlan {
	result := value
	result.Rules = append([]InspectionRule(nil), value.Rules...)
	for i := range result.Rules {
		result.Rules[i].Policy = cloneSecurityPolicy(value.Rules[i].Policy)
		selection := value.Rules[i].Selection
		selection.AllowedApps = append([]string(nil), selection.AllowedApps...)
		result.Rules[i].Selection = selection
	}
	return result
}

func cloneSecurityPolicy(value domain.SecurityPolicy) domain.SecurityPolicy {
	value.SourceZones = append([]string(nil), value.SourceZones...)
	value.DestinationZones = append([]string(nil), value.DestinationZones...)
	value.SourceAddresses = append([]string(nil), value.SourceAddresses...)
	value.DestinationAddresses = append([]string(nil), value.DestinationAddresses...)
	value.Services = append([]string(nil), value.Services...)
	value.Applications = append([]string(nil), value.Applications...)
	return value
}

func activationArtifactHash(snapshot ActivationSnapshot) (string, error) {
	copy := cloneActivationSnapshot(snapshot)
	copy.ArtifactHash = ""
	copy.StaticRulesetHash = ""
	payload, err := json.Marshal(copy)
	if err != nil {
		return "", err
	}
	return sha256Hex(payload), nil
}

func rulesetBundleHash(bundle RulesetBundle) (string, error) {
	payload, err := json.Marshal(bundle)
	if err != nil {
		return "", err
	}
	return sha256Hex(payload), nil
}

func sha256Hex(value []byte) string {
	sum := sha256.Sum256(value)
	return hex.EncodeToString(sum[:])
}
