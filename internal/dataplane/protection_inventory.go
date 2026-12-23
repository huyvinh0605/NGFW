package dataplane

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
)

const AdmissionTableName = "ngfw_admission"
const AdmissionOwnerComment = "sentinel:admission:v1"

type ProtectionHook struct {
	Family   string `json:"family"`
	Table    string `json:"table"`
	Name     string `json:"name"`
	Hook     string `json:"hook"`
	Priority int    `json:"priority"`
	Kind     string `json:"kind"` // chain or flowtable
}
type ProtectionTable struct {
	Family  string `json:"family"`
	Name    string `json:"name"`
	Comment string `json:"comment,omitempty"`
}
type ProtectionLink struct {
	Name               string `json:"name"`
	Index              int    `json:"index"`
	MTU                int    `json:"mtu"`
	ReceiveAggregation *bool  `json:"receive_aggregation,omitempty"`
	OffloadDigest      string `json:"offload_digest,omitempty"`
}
type ProtectionInventory struct {
	SchemaVersion         uint16            `json:"schema_version"`
	ObservedAt            time.Time         `json:"observed_at"`
	Kernel                string            `json:"kernel"`
	NftVersion            string            `json:"nft_version"`
	BootID                string            `json:"boot_id"`
	NetworkNS             string            `json:"network_namespace"`
	RulesetDigest         string            `json:"ruleset_digest"`
	PlatformDigest        string            `json:"platform_digest"`
	Hooks                 []ProtectionHook  `json:"hooks"`
	Tables                []ProtectionTable `json:"tables"`
	Links                 []ProtectionLink  `json:"links"`
	LiveAdmissionVerified bool              `json:"live_admission_verified"`
}

// A fixed, read-only probe surface. Candidate never supplies executable names,
// nft programs or arbitrary argv to this interface.
type ProtectionInventoryProbe interface {
	ProbeProtection(context.Context, string) ([]byte, error)
}
type ExecProtectionInventoryProbe struct{ NftBinary, IPBinary string }

type inventoryBuffer struct {
	bytes.Buffer
	max int
}

func (b *inventoryBuffer) Write(p []byte) (int, error) {
	if len(p) > b.max-b.Len() {
		return 0, errors.New("inventory output exceeds limit")
	}
	return b.Buffer.Write(p)
}

func (p ExecProtectionInventoryProbe) ProbeProtection(ctx context.Context, probe string) ([]byte, error) {
	if runtime.GOOS != "linux" {
		return nil, domain.ErrProtectionUnsupported
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	switch probe {
	case "boot":
		return os.ReadFile("/proc/sys/kernel/random/boot_id")
	case "namespace":
		v, e := os.Readlink("/proc/self/ns/net")
		return []byte(v), e
	}
	if strings.HasPrefix(probe, "offload:") {
		name := strings.TrimPrefix(probe, "offload:")
		if !admissionInterface.MatchString(name) {
			return nil, errors.New("invalid inventory interface")
		}
		cmd := exec.CommandContext(ctx, "ethtool", "--show-features", name)
		cmd.Env = append(os.Environ(), "LC_ALL=C")
		cmd.WaitDelay = time.Second
		out, diagnostic := &inventoryBuffer{max: 32 << 10}, &inventoryBuffer{max: 4 << 10}
		cmd.Stdout, cmd.Stderr = out, diagnostic
		if err := cmd.Run(); err != nil {
			return nil, fmt.Errorf("offload inventory failed: %w", err)
		}
		return out.Bytes(), nil
	}
	binary := p.NftBinary
	if binary == "" {
		binary = "nft"
	}
	var args []string
	switch probe {
	case "kernel":
		binary = "uname"
		args = []string{"-sr"}
	case "nft-version":
		args = []string{"--version"}
	case "ruleset":
		args = []string{"--json", "list", "ruleset"}
	case "links":
		binary = p.IPBinary
		if binary == "" {
			binary = "ip"
		}
		args = []string{"-json", "link", "show"}
	default:
		return nil, errors.New("unknown read-only protection probe")
	}
	cmd := exec.CommandContext(ctx, binary, args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	cmd.WaitDelay = time.Second
	output := &inventoryBuffer{max: 8 << 20}
	diagnostic := &inventoryBuffer{max: 8 << 10}
	cmd.Stdout = output
	cmd.Stderr = diagnostic
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("protection inventory probe %s failed: %w", probe, err)
	}
	return output.Bytes(), nil
}

// CollectProtectionInventory changes no rules, interfaces, conntrack or
// process state. The result is inventory evidence, never limiter proof.
func CollectProtectionInventory(ctx context.Context, probe ProtectionInventoryProbe, now time.Time) (ProtectionInventory, error) {
	if probe == nil || now.IsZero() {
		return ProtectionInventory{}, errors.New("probe and observation time required")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	data := map[string][]byte{}
	for _, name := range []string{"kernel", "nft-version", "boot", "namespace", "ruleset", "links"} {
		v, err := probe.ProbeProtection(ctx, name)
		if err != nil {
			return ProtectionInventory{}, err
		}
		if err = ctx.Err(); err != nil {
			return ProtectionInventory{}, err
		}
		if len(v) == 0 || len(v) > 8<<20 {
			return ProtectionInventory{}, errors.New("empty or oversized inventory response")
		}
		data[name] = v
	}
	value := ProtectionInventory{SchemaVersion: 1, ObservedAt: now.UTC(), Kernel: strings.TrimSpace(string(data["kernel"])), NftVersion: strings.TrimSpace(string(data["nft-version"])), BootID: strings.TrimSpace(string(data["boot"])), NetworkNS: strings.TrimSpace(string(data["namespace"])), Hooks: []ProtectionHook{}, Tables: []ProtectionTable{}, Links: []ProtectionLink{}}
	for _, s := range []string{value.Kernel, value.NftVersion, value.BootID, value.NetworkNS} {
		if s == "" || len(s) > 256 {
			return ProtectionInventory{}, errors.New("invalid platform identity")
		}
	}
	if !strings.HasPrefix(value.Kernel, "Linux ") || !strings.HasPrefix(value.NftVersion, "nftables ") {
		return ProtectionInventory{}, domain.ErrProtectionUnsupported
	}
	var nft struct {
		Objects []map[string]json.RawMessage `json:"nftables"`
	}
	if err := json.Unmarshal(data["ruleset"], &nft); err != nil || nft.Objects == nil {
		return ProtectionInventory{}, errors.New("invalid nft inventory document")
	}
	if len(nft.Objects) > 100000 {
		return ProtectionInventory{}, domain.ErrProtectionCapacity
	}
	for _, object := range nft.Objects {
		for _, kind := range []string{"table", "chain", "flowtable"} {
			raw, ok := object[kind]
			if !ok {
				continue
			}
			var object struct {
				Family   string `json:"family"`
				Table    string `json:"table"`
				Name     string `json:"name"`
				Hook     string `json:"hook"`
				Priority *int   `json:"prio"`
				Comment  string `json:"comment"`
			}
			if err := json.Unmarshal(raw, &object); err != nil {
				return ProtectionInventory{}, errors.New("invalid nft object")
			}
			if object.Family == "" || object.Name == "" {
				return ProtectionInventory{}, errors.New("missing nft object identity")
			}
			if kind == "table" {
				value.Tables = append(value.Tables, ProtectionTable{object.Family, object.Name, object.Comment})
				continue
			}
			if object.Hook == "" {
				continue
			}
			if object.Priority == nil || object.Table == "" {
				return ProtectionInventory{}, errors.New("base hook priority or table is missing")
			}
			value.Hooks = append(value.Hooks, ProtectionHook{object.Family, object.Table, object.Name, object.Hook, *object.Priority, kind})
		}
	}
	var links []struct {
		Index int    `json:"ifindex"`
		Name  string `json:"ifname"`
		MTU   int    `json:"mtu"`
	}
	if err := json.Unmarshal(data["links"], &links); err != nil || links == nil {
		return ProtectionInventory{}, errors.New("invalid link inventory")
	}
	if len(links) > 4096 {
		return ProtectionInventory{}, domain.ErrProtectionCapacity
	}
	for _, link := range links {
		if err := ctx.Err(); err != nil {
			return ProtectionInventory{}, err
		}
		if link.Index <= 0 || link.Name == "" || len(link.Name) > 64 {
			return ProtectionInventory{}, errors.New("invalid link identity")
		}
		entry := ProtectionLink{Name: link.Name, Index: link.Index, MTU: link.MTU}
		// Missing ethtool/support is UNKNOWN, never a false assertion that GRO
		// is disabled. Inventory remains useful; reservation fails for an
		// eligible ingress whose receive aggregation state is not verified OFF.
		if raw, err := probe.ProbeProtection(ctx, "offload:"+link.Name); err == nil && len(raw) <= 32<<10 {
			entry.ReceiveAggregation = parseReceiveAggregation(raw)
			entry.OffloadDigest = sha256Hex(raw)
		}
		value.Links = append(value.Links, entry)
	}
	if err := ctx.Err(); err != nil {
		return ProtectionInventory{}, err
	}
	sort.Slice(value.Tables, func(i, j int) bool {
		return value.Tables[i].Family+"/"+value.Tables[i].Name < value.Tables[j].Family+"/"+value.Tables[j].Name
	})
	sort.Slice(value.Hooks, func(i, j int) bool {
		a, b := value.Hooks[i], value.Hooks[j]
		return fmt.Sprintf("%s/%s/%d/%s/%s", a.Family, a.Hook, a.Priority, a.Table, a.Name) < fmt.Sprintf("%s/%s/%d/%s/%s", b.Family, b.Hook, b.Priority, b.Table, b.Name)
	})
	sort.Slice(value.Links, func(i, j int) bool { return value.Links[i].Index < value.Links[j].Index })
	rulesHash := sha256.Sum256(data["ruleset"])
	value.RulesetDigest = hex.EncodeToString(rulesHash[:])
	platform, _ := json.Marshal([]any{value.Kernel, value.NftVersion, value.BootID, value.NetworkNS, value.Links})
	platformHash := sha256.Sum256(platform)
	value.PlatformDigest = hex.EncodeToString(platformHash[:])
	return value, nil
}

func parseReceiveAggregation(raw []byte) *bool {
	values := map[string]bool{}
	for _, line := range strings.Split(string(raw), "\n") {
		name, value, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok {
			continue
		}
		switch name {
		case "generic-receive-offload", "large-receive-offload", "rx-gro-hw", "rx-gro-list":
			fields := strings.Fields(value)
			if len(fields) == 0 || fields[0] != "on" && fields[0] != "off" {
				return nil
			}
			if _, exists := values[name]; exists {
				return nil
			}
			values[name] = fields[0] == "on"
		}
	}
	if len(values) != 4 {
		return nil
	}
	enabled := false
	for _, v := range values {
		enabled = enabled || v
	}
	return &enabled
}

// CheckAdmissionReservation only excludes known conflicts. A successful check
// is NOT permission to apply: live timing/scope/rollback proof remains required.
// Priority is supplied by deployment; this code never picks a free number.
func CheckAdmissionReservation(v ProtectionInventory, priority int) error {
	if v.SchemaVersion != 1 || v.PlatformDigest == "" || v.RulesetDigest == "" {
		return errors.New("complete platform inventory required")
	}
	// IPv4 defrag (-400) precedes the proposed hook; conntrack (-200) follows.
	if priority <= -400 || priority >= -200 {
		return errors.New("early admission must be after defrag and before conntrack")
	}
	for _, table := range v.Tables {
		if table.Name == AdmissionTableName && (table.Family != "inet" || table.Comment != AdmissionOwnerComment) {
			return errors.New("admission table name is occupied by an unowned object")
		}
	}
	for _, hook := range v.Hooks {
		if hook.Kind == "flowtable" {
			return errors.New("flowtable bypass requires explicit coverage proof")
		}
		if (hook.Family == "inet" || hook.Family == "ip" || hook.Family == "ip6") && hook.Hook == "prerouting" && hook.Priority == priority && hook.Table != AdmissionTableName {
			return errors.New("admission hook priority is already occupied")
		}
	}
	return nil
}

func WriteProtectionInventory(out io.Writer, v ProtectionInventory) error {
	e := json.NewEncoder(out)
	e.SetIndent("", "  ")
	return e.Encode(v)
}
