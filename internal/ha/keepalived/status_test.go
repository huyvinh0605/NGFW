package keepalived

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// Native-shaped JSON_VERSION_V2 output, following v2.2.8 vrrp_json.c's
// vrrp_json_data_dump, vrrp_json_stats_dump and vrrp_json_dump. In particular,
// state/wantstate are integers and vips contains format_ipaddress descriptions.
// This is a source-derived fixture, not evidence of a live daemon observation.
const nativeSnapshot = `{
  "vrrp": [{
    "data": {
      "iname": "ngfw_vrrp_edge-1",
      "dont_track_primary": 0,
      "skip_check_adv_addr": 0,
      "strict_mode": 0,
      "vmac_ifname": "",
      "ifp_ifname": "eth1",
      "master_priority": 150,
      "last_transition": 1234.500000,
      "garp_delay": 5,
      "garp_refresh": 0,
      "garp_rep": 5,
      "garp_refresh_rep": 1,
      "garp_lower_prio_delay": 0,
      "garp_lower_prio_rep": 0,
      "lower_prio_no_advert": 0,
      "higher_prio_send_advert": 0,
      "vrid": 42,
      "base_priority": 100,
      "effective_priority": 100,
      "vipset": false,
      "promote_secondaries": false,
      "adver_int": 1,
      "master_adver_int": 1,
      "accept": 1,
      "nopreempt": true,
      "preempt_delay": 0,
      "state": 1,
      "wantstate": 2,
      "version": 3,
      "smtp_alert": false,
      "notify_deleted": false,
      "vips": ["10.10.0.10/24 dev eth1 scope global"],
      "track_script": ["/usr/libexec/ngfw/ngfw-ha-health -generation 4 -dependencies ENGINE,M1"]
    },
    "stats": {
      "advert_rcvd": 12,
      "advert_sent": 0,
      "become_master": 0,
      "release_master": 0,
      "packet_len_err": 0,
      "advert_interval_err": 0,
      "ip_ttl_err": 0,
      "invalid_type_rcvd": 0,
      "addr_list_err": 0,
      "invalid_authtype": 0,
      "pri_zero_rcvd": 0,
      "pri_zero_sent": 0
    }
  }]
}`

// Captured from the isolated native run on 2026-11-18, after both sync members
// became MASTER using generation 7. Original artifact:
// artifacts/m5-keepalived-20261118/initial-keepalived.json (2151 bytes).
// Producer: Ubuntu keepalived 1:2.2.8-1build2; package-version.json and
// initial-daemon.log record v2.2.8, git commit v2.2.7-154-g292b299e+.
// The artifact's CRLF is retained explicitly so the hash pins its exact bytes.
// This proves decoder compatibility with that capture, not whole-lab acceptance.
const capturedMasterSnapshotSHA256 = "e736bd233bee6bb0bf89c0e810122c32d2560a1eb70899504e60fd801022363b"
const capturedMasterSnapshot = `{"vrrp":[{"data":{"iname":"ngfw_vrrp_ha1","dont_track_primary":0,"skip_check_adv_addr":0,"strict_mode":0,"vmac_ifname":"","ifp_ifname":"eth1","master_priority":0,"last_transition":1794985230.973557,"garp_delay":5,"garp_refresh":0,"garp_rep":5,"garp_refresh_rep":1,"garp_lower_prio_delay":5,"garp_lower_prio_rep":5,"lower_prio_no_advert":0,"higher_prio_send_advert":0,"vrid":42,"base_priority":100,"effective_priority":100,"vipset":true,"promote_secondaries":false,"adver_int":1,"master_adver_int":1,"accept":1,"nopreempt":true,"preempt_delay":0,"state":2,"wantstate":2,"version":3,"smtp_alert":false,"notify_deleted":false,"vips":["10.10.0.10\/24 dev eth1 scope global set"],"track_ifp":["eth2"],"track_script":["'\/usr\/libexec\/ngfw\/ngfw-ha-health' '-generation' '7' '-dependencies' 'ENGINE,M1'"],"auth_type":0},"stats":{"advert_rcvd":0,"advert_sent":1,"become_master":1,"release_master":0,"packet_len_err":0,"advert_interval_err":0,"ip_ttl_err":0,"invalid_type_rcvd":0,"addr_list_err":0,"invalid_authtype":0,"authtype_mismatch":0,"auth_failure":0,"pri_zero_rcvd":0,"pri_zero_sent":0}},{"data":{"iname":"ngfw_vrrp_ha2","dont_track_primary":0,"skip_check_adv_addr":0,"strict_mode":0,"vmac_ifname":"","ifp_ifname":"eth2","master_priority":0,"last_transition":1794985230.976016,"garp_delay":5,"garp_refresh":0,"garp_rep":5,"garp_refresh_rep":1,"garp_lower_prio_delay":5,"garp_lower_prio_rep":5,"lower_prio_no_advert":0,"higher_prio_send_advert":0,"vrid":43,"base_priority":100,"effective_priority":100,"vipset":true,"promote_secondaries":false,"adver_int":1,"master_adver_int":1,"accept":1,"nopreempt":true,"preempt_delay":0,"state":2,"wantstate":2,"version":3,"smtp_alert":false,"notify_deleted":false,"vips":["10.11.0.10\/24 dev eth2 scope global set"],"track_script":["'\/usr\/libexec\/ngfw\/ngfw-ha-health' '-generation' '7' '-dependencies' 'ENGINE,M1'"],"auth_type":0},"stats":{"advert_rcvd":0,"advert_sent":1,"become_master":1,"release_master":0,"packet_len_err":0,"advert_interval_err":0,"ip_ttl_err":0,"invalid_type_rcvd":0,"addr_list_err":0,"invalid_authtype":0,"authtype_mismatch":0,"auth_failure":0,"pri_zero_rcvd":0,"pri_zero_sent":0}}]}` + "\r\n"

func TestDecodeSnapshotCapturedKeepalived228Master(t *testing.T) {
	raw := []byte(capturedMasterSnapshot)
	if digest := fmt.Sprintf("%x", sha256.Sum256(raw)); digest != capturedMasterSnapshotSHA256 {
		t.Fatalf("captured fixture digest %s; want %s", digest, capturedMasterSnapshotSHA256)
	}
	got, err := DecodeSnapshot(raw)
	want := []InstanceState{
		{Name: "ngfw_vrrp_ha1", ID: "ha1", Interface: "eth1", State: StateMaster, WantState: StateMaster,
			VRID: 42, BasePriority: 100, EffectivePriority: 100, Version: 3, VIPSet: true,
			VIPs: []string{"10.10.0.10/24"}, TrackScripts: []string{"'/usr/libexec/ngfw/ngfw-ha-health' '-generation' '7' '-dependencies' 'ENGINE,M1'"}, LastTransitionSeconds: 1794985230.973557},
		{Name: "ngfw_vrrp_ha2", ID: "ha2", Interface: "eth2", State: StateMaster, WantState: StateMaster,
			VRID: 43, BasePriority: 100, EffectivePriority: 100, Version: 3, VIPSet: true,
			VIPs: []string{"10.11.0.10/24"}, TrackScripts: []string{"'/usr/libexec/ngfw/ngfw-ha-health' '-generation' '7' '-dependencies' 'ENGINE,M1'"}, LastTransitionSeconds: 1794985230.976016},
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("captured native JSON: got %+v, %v; want %+v", got, err, want)
	}
}

func TestDecodeEventNativeRecords(t *testing.T) {
	for _, state := range []string{"MASTER", "BACKUP", "FAULT", "STOP", "DELETED", "MASTER_RX_LOWER_PRI", "MASTER_PRIORITY", "BACKUP_PRIORITY"} {
		t.Run("instance/"+state, func(t *testing.T) {
			for _, end := range []string{"", "\n"} {
				line := fmt.Sprintf("INSTANCE \"%s\" %s 100%s", instanceName("edge-1"), state, end)
				got, err := DecodeEvent([]byte(line))
				want := VRRPTransition{Kind: "INSTANCE", Name: "ngfw_vrrp_edge-1", ID: "edge-1", State: state, Priority: 100}
				if err != nil || got != want {
					t.Fatalf("got %+v, %v; want %+v", got, err, want)
				}
			}
		})
	}
	for _, state := range []string{"MASTER", "BACKUP", "FAULT", "STOP"} {
		t.Run("group/"+state, func(t *testing.T) {
			got, err := DecodeEvent([]byte(fmt.Sprintf("GROUP \"%s\" %s 0\n", syncName("pair_A"), state)))
			want := VRRPTransition{Kind: "GROUP", Name: "ngfw_sync_pair_A", ID: "pair_A", State: state}
			if err != nil || got != want {
				t.Fatalf("got %+v, %v; want %+v", got, err, want)
			}
		})
	}
	for _, priority := range []int{1, 254, 255} {
		got, err := DecodeEvent([]byte(fmt.Sprintf("INSTANCE \"ngfw_vrrp_1\" BACKUP %d", priority)))
		if err != nil || got.Priority != uint8(priority) {
			t.Fatalf("native priority %d: %+v, %v", priority, got, err)
		}
	}
	if _, err := DecodeEvent([]byte(fmt.Sprintf("INSTANCE \"%s\" MASTER 100", instanceName(strings.Repeat("a", 48))))); err != nil {
		t.Fatal("maximum validated ID rejected", err)
	}
}

func TestDecodeEventRejectsMalformedOrUnsupportedRecords(t *testing.T) {
	base := `INSTANCE "ngfw_vrrp_edge-1" MASTER 100`
	cases := map[string]string{
		"empty": "", "truncated-type": "INSTANCE", "missing-priority": `INSTANCE "ngfw_vrrp_edge-1" MASTER`,
		"unterminated-name": `INSTANCE "ngfw_vrrp_edge-1 MASTER 100`, "unquoted-name": `INSTANCE ngfw_vrrp_edge-1 MASTER 100`,
		"foreign-name": `INSTANCE "VI_1" MASTER 100`, "empty-id": `INSTANCE "ngfw_vrrp_" MASTER 100`,
		"reserved-id": `INSTANCE "ngfw_vrrp_NGFW_private" MASTER 100`, "unsafe-id": `INSTANCE "ngfw_vrrp_bad.id" MASTER 100`,
		"leading-underscore": `INSTANCE "ngfw_vrrp__edge" MASTER 100`, "too-long-id": fmt.Sprintf(`INSTANCE "%s" MASTER 100`, instanceName(strings.Repeat("a", 49))),
		"instance-sync-name": `INSTANCE "ngfw_sync_pair" MASTER 100`, "group-instance-name": `GROUP "ngfw_vrrp_edge-1" MASTER 0`,
		"group-positive-priority": `GROUP "ngfw_sync_pair" MASTER 100`, "instance-zero-priority": `INSTANCE "ngfw_vrrp_edge-1" FAULT 0`,
		"overflow-priority": strings.Replace(base, "100", "256", 1), "negative-priority": strings.Replace(base, "100", "-1", 1),
		"signed-priority": strings.Replace(base, "100", "+1", 1), "fraction-priority": strings.Replace(base, "100", "1.5", 1),
		"leading-zero-priority": strings.Replace(base, "100", "010", 1), "group-leading-zero": `GROUP "ngfw_sync_pair" BACKUP 00`,
		"unknown-state": strings.Replace(base, "MASTER", "HEALTHY", 1), "numeric-state": strings.Replace(base, "MASTER", "2", 1),
		"init-not-a-fifo-role": strings.Replace(base, "MASTER", "INIT", 1), "native-unknown-token": strings.Replace(base, "MASTER", "{UNKNOWN}", 1),
		"group-instance-event": `GROUP "ngfw_sync_pair" MASTER_PRIORITY 0`, "group-deleted": `GROUP "ngfw_sync_pair" DELETED 0`,
		"lowercase-type": strings.Replace(base, "INSTANCE", "instance", 1), "lowercase-state": strings.Replace(base, "MASTER", "master", 1),
		"extra-token": base + " extra", "leading-space": " " + base, "trailing-space": base + " ",
		"double-space": strings.Replace(base, " MASTER", "  MASTER", 1), "tab": strings.Replace(base, " MASTER", "\tMASTER", 1),
		"crlf": base + "\r\n", "nul": base + "\x00", "multiple-records": base + "\n" + base + "\n",
		"extra-newline": base + "\n\n", "oversized": strings.Repeat("x", maxEventBytes+1),
	}
	for name, line := range cases {
		t.Run(name, func(t *testing.T) {
			got, err := DecodeEvent([]byte(line))
			if err == nil || got != (VRRPTransition{}) {
				t.Fatalf("invalid record returned %+v, %v", got, err)
			}
		})
	}
}

func snapshotFixture(t *testing.T) map[string]any {
	t.Helper()
	var root map[string]any
	if err := json.Unmarshal([]byte(nativeSnapshot), &root); err != nil {
		t.Fatal(err)
	}
	return root
}

func snapshotData(root map[string]any) map[string]any {
	return root["vrrp"].([]any)[0].(map[string]any)["data"].(map[string]any)
}

func snapshotJSON(t *testing.T, root map[string]any) []byte {
	t.Helper()
	raw, err := json.Marshal(root)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestDecodeSnapshotNativeJSONV2(t *testing.T) {
	got, err := DecodeSnapshot([]byte(nativeSnapshot))
	want := []InstanceState{{Name: "ngfw_vrrp_edge-1", ID: "edge-1", Interface: "eth1", State: StateBackup, WantState: StateMaster,
		VRID: 42, BasePriority: 100, EffectivePriority: 100, Version: 3, VIPSet: false, VIPs: []string{"10.10.0.10/24"}, TrackScripts: []string{"/usr/libexec/ngfw/ngfw-ha-health -generation 4 -dependencies ENGINE,M1"}, LastTransitionSeconds: 1234.5}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, %v; want %+v", got, err, want)
	}
	root := snapshotFixture(t)
	data := snapshotData(root)
	data["vips"] = []string{"10.10.0.10 dev eth1 scope global set", "10.10.0.11/24 dev eth1 scope global"}
	data["last_transition"] = 0
	data["vipset"] = true
	// Unknown additive fields at each native object level must not change roles.
	root["future_diagnostic"] = map[string]any{"items": []any{1, false, nil}}
	root["vrrp"].([]any)[0].(map[string]any)["future_row"] = true
	data["State"] = 3 // differently cased additive field cannot override "state".
	got, err = DecodeSnapshot(snapshotJSON(t, root))
	if err != nil || len(got) != 1 || got[0].State != StateBackup || !got[0].VIPSet || got[0].LastTransitionSeconds != 0 || !reflect.DeepEqual(got[0].VIPs, []string{"10.10.0.10/32", "10.10.0.11/24"}) {
		t.Fatalf("native /32, set marker and additive fields: %+v, %v", got, err)
	}
	got, err = DecodeSnapshot([]byte(`{"vrrp":[]}`))
	if err != nil || got == nil || len(got) != 0 {
		t.Fatalf("empty instance array: %+v, %v", got, err)
	}
}

func TestDecodeSnapshotPinnedNumericStates(t *testing.T) {
	// Values are from Keepalived v2.2.8 keepalived/include/vrrp.h:392-401.
	for number, role := range map[int]VRRPState{0: StateInit, 1: StateBackup, 2: StateMaster, 3: StateFault, 97: StateDeleted, 98: StateStop} {
		t.Run(string(role), func(t *testing.T) {
			root := snapshotFixture(t)
			data := snapshotData(root)
			data["state"], data["wantstate"] = number, number
			got, err := DecodeSnapshot(snapshotJSON(t, root))
			if err != nil || len(got) != 1 || got[0].State != role || got[0].WantState != role {
				t.Fatalf("state %d: %+v, %v", number, got, err)
			}
		})
	}
}

func TestDecodeSnapshotRequiresConsumedKeys(t *testing.T) {
	for _, key := range []string{"iname", "ifp_ifname", "vrid", "base_priority", "effective_priority", "vipset", "state", "wantstate", "version", "last_transition", "vips"} {
		for _, mode := range []string{"missing", "null", "wrong-case"} {
			t.Run(key+"/"+mode, func(t *testing.T) {
				root := snapshotFixture(t)
				data := snapshotData(root)
				switch mode {
				case "missing":
					delete(data, key)
				case "null":
					data[key] = nil
				case "wrong-case":
					data[strings.ToUpper(key)] = data[key]
					delete(data, key)
				}
				if got, err := DecodeSnapshot(snapshotJSON(t, root)); err == nil || got != nil {
					t.Fatalf("incomplete record returned %+v, %v", got, err)
				}
			})
		}
	}
}

func TestDecodeSnapshotRejectsUnsupportedValues(t *testing.T) {
	cases := []struct {
		name, key string
		value     any
	}{
		{"foreign", "iname", "VI_1"}, {"sync-name", "iname", "ngfw_sync_pair"}, {"empty-name", "iname", ""},
		{"reserved-id", "iname", "ngfw_vrrp_ngfw_reserved"}, {"unsafe-id", "iname", "ngfw_vrrp_edge\n1"},
		{"overlong-id", "iname", instanceName(strings.Repeat("a", 49))},
		{"empty-interface", "ifp_ifname", ""}, {"unsafe-interface", "ifp_ifname", "eth1\n"}, {"overlong-interface", "ifp_ifname", strings.Repeat("a", 16)},
		{"zero-vrid", "vrid", 0}, {"overflow-vrid", "vrid", 256}, {"negative-vrid", "vrid", -1}, {"fraction-vrid", "vrid", 1.5},
		{"zero-base", "base_priority", 0}, {"overflow-base", "base_priority", 256}, {"zero-effective", "effective_priority", 0},
		{"overflow-effective", "effective_priority", 256}, {"string-priority", "effective_priority", "100"},
		{"string-state", "state", "MASTER"}, {"bool-state", "state", true}, {"negative-state", "state", -1},
		{"unknown-state", "state", 4}, {"event-state", "state", 1000}, {"overflow-state", "state", 65536},
		{"fraction-state", "state", 2.5}, {"invalid-wantstate", "wantstate", 1001},
		{"vrrp-v2", "version", 2}, {"unknown-version", "version", 4}, {"numeric-vipset", "vipset", 1},
		{"negative-transition", "last_transition", -0.1}, {"string-transition", "last_transition", "1234.5"},
		{"empty-vips", "vips", []string{}}, {"vips-object", "vips", map[string]any{}}, {"null-vip", "vips", []any{nil}},
		{"vips-cap", "vips", []string{"a", "b", "c", "d", "e", "f", "g", "h", "i"}},
		{"ipv6-vip", "vips", []string{"2001:db8::1/64 dev eth1 scope global"}},
		{"invalid-vip", "vips", []string{"not-an-address dev eth1 scope global"}},
		{"missing-vip-interface", "vips", []string{"10.10.0.10/24"}},
		{"other-vip-interface", "vips", []string{"10.10.0.10/24 dev eth2 scope global"}},
		{"non-global-scope", "vips", []string{"10.10.0.10/24 dev eth1 scope host"}},
		{"unsupported-vip-flag", "vips", []string{"10.10.0.10/24 dev eth1 scope global no_track"}},
		{"duplicate-vip", "vips", []string{"10.10.0.10/24 dev eth1 scope global", "10.10.0.10/32 dev eth1 scope global set"}},
		{"evips", "evips", []string{"10.10.0.11/24 dev eth1 scope global"}},
		{"virtual-routes", "vroutes", []string{"default via 10.10.0.2 dev eth1"}},
		{"virtual-rules", "vrules", []string{"from 10.10.0.0/24 table 10"}},
		{"null-unsupported-field", "evips", nil}, {"wrong-unsupported-field-type", "vroutes", "none"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := snapshotFixture(t)
			snapshotData(root)[tc.key] = tc.value
			if got, err := DecodeSnapshot(snapshotJSON(t, root)); err == nil || got != nil {
				t.Fatalf("unsupported record returned %+v, %v", got, err)
			}
		})
	}
}

func TestDecodeSnapshotRejectsMalformedAmbiguousAndTruncatedJSON(t *testing.T) {
	base := []byte(nativeSnapshot)
	cases := map[string][]byte{
		"empty": nil, "null-root": []byte("null"), "v1-array": []byte(`[{"data":{}}]`), "empty-object": []byte(`{}`),
		"null-vrrp": []byte(`{"vrrp":null}`), "object-vrrp": []byte(`{"vrrp":{}}`), "null-row": []byte(`{"vrrp":[null]}`),
		"missing-data": []byte(`{"vrrp":[{"stats":{}}]}`), "null-data": []byte(`{"vrrp":[{"data":null}]}`),
		"array-data": []byte(`{"vrrp":[{"data":[]}]}`), "trailing-value": append(bytes.Clone(base), []byte("{}")...),
		"duplicate-root-key":      bytes.Replace(base, []byte(`"vrrp":`), []byte(`"vrrp":[],"vrrp":`), 1),
		"duplicate-state":         bytes.Replace(base, []byte(`"state": 1`), []byte(`"state": 3,"state": 1`), 1),
		"escaped-duplicate-state": bytes.Replace(base, []byte(`"state": 1`), []byte(`"state": 3,"\u0073tate": 1`), 1),
		"duplicate-additive-key":  bytes.Replace(base, []byte(`"stats": {`), []byte(`"stats": {"extra":1,"extra":2,`), 1),
		"non-finite-transition":   bytes.Replace(base, []byte("1234.500000"), []byte("1e400"), 1),
		"invalid-utf8":            bytes.Replace(base, []byte(`"stats": {`), append([]byte(`"extra":"`), append([]byte{0xff}, []byte(`","stats": {`)...)...), 1),
		"oversized":               bytes.Repeat([]byte{' '}, maxSnapshotBytes+1),
		"excess-nesting":          bytes.Replace(base, []byte(`"stats": {`), []byte(`"extra":`+strings.Repeat("[", 40)+"0"+strings.Repeat("]", 40)+`,"stats": {`), 1),
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			if got, err := DecodeSnapshot(raw); err == nil || got != nil {
				t.Fatalf("invalid snapshot returned %+v, %v", got, err)
			}
		})
	}
	trimmed := bytes.TrimSpace(base)
	for end := 0; end < len(trimmed); end++ {
		if got, err := DecodeSnapshot(trimmed[:end]); err == nil || got != nil {
			t.Fatalf("truncated JSON accepted at byte %d", end)
		}
	}
}

func TestDecodeSnapshotCountIdentityAndByteBounds(t *testing.T) {
	root := snapshotFixture(t)
	rows := []any{}
	for i := 0; i < maxInstances; i++ {
		row := snapshotFixture(t)["vrrp"].([]any)[0].(map[string]any)
		data := row["data"].(map[string]any)
		data["iname"] = instanceName(fmt.Sprintf("edge-%d", i))
		data["vrid"] = i + 1
		rows = append(rows, row)
	}
	root["vrrp"] = rows
	if got, err := DecodeSnapshot(snapshotJSON(t, root)); err != nil || len(got) != maxInstances {
		t.Fatalf("eight instances: %+v, %v", got, err)
	}
	root["vrrp"] = append(rows, snapshotFixture(t)["vrrp"].([]any)[0])
	if got, err := DecodeSnapshot(snapshotJSON(t, root)); err == nil || got != nil {
		t.Fatalf("instance cap not enforced: %+v, %v", got, err)
	}
	root["vrrp"] = []any{rows[0], rows[0]}
	if got, err := DecodeSnapshot(snapshotJSON(t, root)); err == nil || got != nil {
		t.Fatalf("duplicate managed identity accepted: %+v, %v", got, err)
	}
	// A later malformed row must not leak an earlier valid observation.
	root["vrrp"] = []any{rows[0], map[string]any{"data": map[string]any{"iname": instanceName("broken")}}}
	if got, err := DecodeSnapshot(snapshotJSON(t, root)); err == nil || got != nil {
		t.Fatalf("partial snapshot returned: %+v, %v", got, err)
	}
	padding := bytes.Repeat([]byte{' '}, maxSnapshotBytes-len(nativeSnapshot))
	if got, err := DecodeSnapshot(append([]byte(nativeSnapshot), padding...)); err != nil || len(got) != 1 {
		t.Fatalf("exact byte limit rejected: %+v, %v", got, err)
	}
}
