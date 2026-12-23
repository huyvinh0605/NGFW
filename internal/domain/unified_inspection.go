package domain

import (
	"encoding/hex"
	"strings"
	"unicode"
	"unicode/utf8"
)

// UnifiedInspectionPlan is an immutable, comparable copy of the original
// policy's inspection descriptor. No field is inferred from the internal TCP
// tuple or supplied through HTTP headers. It does not authorize replay.
type UnifiedInspectionPlan struct {
	PolicyID              string         `json:"policy_id"`
	ConfigGeneration      uint64         `json:"config_generation"`
	Mode                  InspectionMode `json:"mode"`
	FailMode              GateFailMode   `json:"fail_mode"`
	RulesetID             string         `json:"ruleset_id"`
	RulesetHash           string         `json:"ruleset_hash"`
	InspectionProfileHash string         `json:"inspection_profile_hash"`
	SensorID              string         `json:"sensor_id"`
	SensorEpoch           string         `json:"sensor_epoch"`
	SensorConfigHash      string         `json:"sensor_config_hash"`
}

func (p UnifiedInspectionPlan) Valid() bool {
	identifier := func(s string) bool {
		return len(s) > 0 && len(s) <= 128 && utf8.ValidString(s) &&
			strings.IndexFunc(s, unicode.IsControl) < 0 && strings.TrimSpace(s) == s
	}
	hash := func(s string) bool {
		if len(s) != 64 {
			return false
		}
		_, err := hex.DecodeString(s)
		return err == nil
	}
	return identifier(p.PolicyID) && p.ConfigGeneration != 0 &&
		(p.Mode == InspectionModeIDS || p.Mode == InspectionModeIPS) && p.FailMode.Valid() &&
		identifier(p.RulesetID) && identifier(p.SensorID) && identifier(p.SensorEpoch) &&
		hash(p.RulesetHash) && hash(p.InspectionProfileHash) && hash(p.SensorConfigHash)
}
