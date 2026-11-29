package keepalived

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	maxEventBytes    = 4 << 10
	maxSnapshotBytes = 2 << 20
	maxInstances     = 8
)

// VRRPState is a daemon role, not evidence of readiness or kernel VIP ownership.
type VRRPState string

const (
	StateInit    VRRPState = "INIT"
	StateBackup  VRRPState = "BACKUP"
	StateMaster  VRRPState = "MASTER"
	StateFault   VRRPState = "FAULT"
	StateDeleted VRRPState = "DELETED"
	StateStop    VRRPState = "STOP"
)

// VRRPTransition retains the exact notification token in State. In particular,
// MASTER_PRIORITY, BACKUP_PRIORITY and MASTER_RX_LOWER_PRI are events, not roles.
// Kind is INSTANCE or GROUP; ID is the validated intent ID, Name the daemon name.
type VRRPTransition struct {
	Kind, Name, ID, State string
	Priority              uint8
}

// InstanceState contains only consumed fields from data in the native JSON v2
// dump. VIPs are normalized IPv4 host/prefix strings, not kernel observations.
// LastTransitionSeconds retains the daemon's numeric time value without assuming
// a wall-clock epoch, freshness, or a known transition when the value is zero.
type InstanceState struct {
	Name, ID, Interface                   string
	State, WantState                      VRRPState
	VRID, BasePriority, EffectivePriority uint8
	Version                               uint8
	VIPSet                                bool
	VIPs                                  []string
	TrackScripts                          []string
	LastTransitionSeconds                 float64
}

var (
	managedIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,47}$`)
	statusIfPattern  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$`)
	fifoPattern      = regexp.MustCompile(`^(INSTANCE|GROUP) "([^"]+)" ([A-Z_]+) (0|[1-9][0-9]{0,2})$`)
)

func statusError() error { return errors.New("M5_OBSERVATION_INVALID: Keepalived status") }

func managedID(name, kind string) (string, bool) {
	prefix := instanceName("")
	if kind == "GROUP" {
		prefix = syncName("")
	}
	id, ok := strings.CutPrefix(name, prefix)
	return id, ok && managedIDPattern.MatchString(id) && !strings.HasPrefix(strings.ToLower(id), "ngfw_")
}

// DecodeEvent accepts exactly one pinned FIFO record, with an optional final LF
// so that a caller may pass either a complete record or a bufio.Scanner token.
// It does not accept arbitrary whitespace, CRLF, multiple records or foreign IDs.
// Keepalived v2.2.8 vrrp_notify.c:notify_fifo writes
// "%s \"%s\" %s %d\n"; notify_group_fifo always supplies priority zero.
// https://github.com/acassen/keepalived/blob/v2.2.8/keepalived/vrrp/vrrp_notify.c#L85-L150
func DecodeEvent(line []byte) (VRRPTransition, error) {
	var out VRRPTransition
	if len(line) == 0 || len(line) > maxEventBytes {
		return out, statusError()
	}
	line = bytes.TrimSuffix(line, []byte{'\n'})
	m := fifoPattern.FindSubmatch(line)
	if m == nil {
		return out, statusError()
	}
	kind, name, state := string(m[1]), string(m[2]), string(m[3])
	id, ok := managedID(name, kind)
	priority, err := strconv.ParseUint(string(m[4]), 10, 8)
	if !ok || err != nil {
		return out, statusError()
	}
	if kind == "GROUP" {
		if priority != 0 || (state != "MASTER" && state != "BACKUP" && state != "FAULT" && state != "STOP") {
			return out, statusError()
		}
	} else {
		if priority == 0 {
			return out, statusError()
		}
		switch state {
		case "MASTER", "BACKUP", "FAULT", "STOP", "DELETED", "MASTER_RX_LOWER_PRI", "MASTER_PRIORITY", "BACKUP_PRIORITY":
		default:
			return out, statusError()
		}
	}
	return VRRPTransition{Kind: kind, Name: name, ID: id, State: state, Priority: uint8(priority)}, nil
}

// nativeState uses the tag's internal state values, not the on-wire VRRP states:
// INIT=0, BACK=1, MAST=2, FAULT=3, DELETED=97, STOP=98. Values 1000..1002
// are notification-only pseudo states and cannot be snapshot roles.
// https://github.com/acassen/keepalived/blob/v2.2.8/keepalived/include/vrrp.h#L392-L401
func nativeState(n uint16) (VRRPState, bool) {
	switch n {
	case 0:
		return StateInit, true
	case 1:
		return StateBackup, true
	case 2:
		return StateMaster, true
	case 3:
		return StateFault, true
	case 97:
		return StateDeleted, true
	case 98:
		return StateStop, true
	default:
		return "", false
	}
}

// checkStatusJSON bounds nesting and rejects duplicate keys (including escaped
// spellings) before encoding/json can silently choose the last value. Unknown
// additive fields remain allowed; UseNumber avoids interpreting their numbers.
func checkStatusJSON(raw []byte) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var value func(int) error
	value = func(depth int) error {
		if depth > 32 {
			return statusError()
		}
		t, err := d.Token()
		if err != nil {
			return err
		}
		switch t {
		case json.Delim('{'):
			keys := map[string]bool{}
			for d.More() {
				key, err := d.Token()
				if err != nil {
					return err
				}
				k, ok := key.(string)
				if !ok || keys[k] {
					return statusError()
				}
				keys[k] = true
				if err := value(depth + 1); err != nil {
					return err
				}
			}
			_, err = d.Token()
		case json.Delim('['):
			for d.More() {
				if err := value(depth + 1); err != nil {
					return err
				}
			}
			_, err = d.Token()
		}
		return err
	}
	if err := value(0); err != nil {
		return statusError()
	}
	if _, err := d.Token(); err != io.EOF {
		return statusError()
	}
	return nil
}

func statusObject(raw []byte) (map[string]json.RawMessage, error) {
	var out map[string]json.RawMessage
	if json.Unmarshal(raw, &out) != nil || out == nil {
		return nil, statusError()
	}
	return out, nil
}

func statusField(fields map[string]json.RawMessage, key string, out any) error {
	raw, ok := fields[key]
	if !ok || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) || json.Unmarshal(raw, out) != nil {
		return statusError()
	}
	return nil
}

// statusVIP consumes format_ipaddress output for the rendered IPv4 profile:
// "IP[/prefix] dev IFACE scope global[ set]". A /32 is omitted by ipaddresstos.
// Other address attributes require an explicit profile extension, not guessing.
// https://github.com/acassen/keepalived/blob/v2.2.8/keepalived/vrrp/vrrp_ipaddress.c#L262-L336
func statusVIP(s, iface string) (netip.Prefix, error) {
	if len(s) == 0 || len(s) > 255 {
		return netip.Prefix{}, statusError()
	}
	f := strings.Split(s, " ")
	if (len(f) != 5 && len(f) != 6) || f[1] != "dev" || f[2] != iface || f[3] != "scope" || f[4] != "global" || (len(f) == 6 && f[5] != "set") {
		return netip.Prefix{}, statusError()
	}
	prefix := f[0]
	if !strings.Contains(prefix, "/") {
		prefix += "/32"
	}
	p, err := netip.ParsePrefix(prefix)
	if err != nil || !p.Addr().Is4() || !p.Addr().IsGlobalUnicast() || p.Addr().IsLoopback() || p.String() != prefix {
		return netip.Prefix{}, statusError()
	}
	return p, nil
}

func decodeInstance(raw []byte) (InstanceState, error) {
	var out InstanceState
	row, err := statusObject(raw)
	if err != nil {
		return out, err
	}
	data, err := statusObject(row["data"])
	if err != nil {
		return out, err
	}
	var state, wantState uint16
	var vips []string
	// Exact map lookups avoid encoding/json's case-insensitive struct matching.
	for _, field := range []struct {
		key string
		out any
	}{
		{"iname", &out.Name}, {"ifp_ifname", &out.Interface}, {"vrid", &out.VRID},
		{"base_priority", &out.BasePriority}, {"effective_priority", &out.EffectivePriority},
		{"state", &state}, {"wantstate", &wantState}, {"version", &out.Version},
		{"vipset", &out.VIPSet}, {"last_transition", &out.LastTransitionSeconds}, {"vips", &vips},
	} {
		if err := statusField(data, field.key, field.out); err != nil {
			return InstanceState{}, err
		}
	}
	var ok bool
	if _, present := data["track_script"]; present {
		if statusField(data, "track_script", &out.TrackScripts) != nil || len(out.TrackScripts) > 8 {
			return InstanceState{}, statusError()
		}
		for _, command := range out.TrackScripts {
			if len(command) > 1024 {
				return InstanceState{}, statusError()
			}
		}
	}
	out.ID, ok = managedID(out.Name, "INSTANCE")
	if !ok || !statusIfPattern.MatchString(out.Interface) || out.VRID == 0 || out.BasePriority == 0 || out.EffectivePriority == 0 || out.Version != 3 || out.LastTransitionSeconds < 0 || math.IsNaN(out.LastTransitionSeconds) || math.IsInf(out.LastTransitionSeconds, 0) || len(vips) == 0 || len(vips) > 8 {
		return InstanceState{}, statusError()
	}
	if out.State, ok = nativeState(state); !ok {
		return InstanceState{}, statusError()
	}
	if out.WantState, ok = nativeState(wantState); !ok {
		return InstanceState{}, statusError()
	}
	// These are known native fields with unsupported ownership semantics, not
	// additive counters or diagnostic fields that can safely be ignored.
	for _, key := range []string{"evips", "vroutes", "vrules"} {
		if _, present := data[key]; present {
			var values []json.RawMessage
			if statusField(data, key, &values) != nil || len(values) != 0 {
				return InstanceState{}, statusError()
			}
		}
	}
	seen := map[netip.Addr]bool{}
	for _, s := range vips {
		p, err := statusVIP(s, out.Interface)
		if err != nil || seen[p.Addr()] {
			return InstanceState{}, statusError()
		}
		seen[p.Addr()] = true
		out.VIPs = append(out.VIPs, p.String())
	}
	return out, nil
}

// DecodeSnapshot reads the dedicated managed IPv4 VRRPv3 service's JSON v2.
// vrrp_json.c:vrrp_json_dump emits {"vrrp":[{"data":{...},"stats":{...}}]},
// with no JSON version field and no sync-group objects. See the pinned source
// artifacts/m5-keepalived-20261118/vrrp_json.c, vrrp_json_data_dump/dump.
// Unknown additive fields are ignored. Malformed/unsupported managed data fails
// the whole snapshot; no partial observations, freshness or readiness is inferred.
func DecodeSnapshot(raw []byte) ([]InstanceState, error) {
	if len(raw) == 0 || len(raw) > maxSnapshotBytes || !utf8.Valid(raw) || checkStatusJSON(raw) != nil {
		return nil, statusError()
	}
	root, err := statusObject(raw)
	if err != nil {
		return nil, err
	}
	var rows []json.RawMessage
	if statusField(root, "vrrp", &rows) != nil || len(rows) > maxInstances {
		return nil, statusError()
	}
	out := make([]InstanceState, 0, len(rows))
	seen := map[string]bool{}
	for _, row := range rows {
		instance, err := decodeInstance(row)
		if err != nil || seen[instance.ID] {
			return nil, statusError()
		}
		seen[instance.ID] = true
		out = append(out, instance)
	}
	return out, nil
}
