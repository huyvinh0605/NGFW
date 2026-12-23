package haproxy

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
	ns "github.com/kltngfw/ngfw/internal/networkservices"
)

// The native 2.8 schema is deliberately pinned. A changed vendor schema needs
// an explicit profile update, not default-zero counters that look healthy.
//
//go:embed testdata/schema.json
var runtimeSchema []byte

type typedValue struct {
	Type  string          `json:"type"`
	Value json.RawMessage `json:"value"`
}
type runtimeField struct {
	Field struct {
		Name string `json:"name"`
	} `json:"field"`
	Process int        `json:"processNum"`
	Object  string     `json:"objType"`
	ProxyID int        `json:"proxyId"`
	ID      int        `json:"id"`
	Value   typedValue `json:"value"`
}
type RuntimeInfo struct {
	PID                  int
	Description, Version string
	Stopping             bool
}
type StatRow struct {
	Object, Proxy, Server, State        string
	Active, Total, Requests, LastChange uint64
	RequestsReported                    bool
}
type Observation struct {
	Info RuntimeInfo
	Rows []StatRow
}

func observationError() error { return errors.New("M5_OBSERVATION_INVALID: HAProxy runtime") }
func (v typedValue) text() (string, error) {
	var s string
	if v.Type != "str" || json.Unmarshal(v.Value, &s) != nil || len(s) > 1024 || strings.ContainsAny(s, "\x00\r\n") {
		return "", observationError()
	}
	return s, nil
}
func (v typedValue) number() (uint64, error) {
	if v.Type != "u32" && v.Type != "u64" {
		return 0, observationError()
	}
	n, e := strconv.ParseUint(string(v.Value), 10, 64)
	if e != nil || (v.Type == "u32" && n > 1<<32-1) {
		return 0, observationError()
	}
	return n, nil
}
func fieldMap(raw []byte) (map[string]typedValue, []runtimeField, error) {
	var fs []runtimeField
	if len(raw) > 2<<20 || json.Unmarshal(raw, &fs) != nil || len(fs) == 0 || len(fs) > 512 {
		return nil, nil, observationError()
	}
	m := map[string]typedValue{}
	for _, f := range fs {
		if f.Field.Name == "" || f.Process != 1 {
			return nil, nil, observationError()
		}
		if _, ok := m[f.Field.Name]; ok {
			return nil, nil, observationError()
		}
		m[f.Field.Name] = f.Value
	}
	return m, fs, nil
}
func DecodeInfo(raw []byte) (RuntimeInfo, error) {
	var info RuntimeInfo
	m, _, e := fieldMap(raw)
	if e != nil {
		return info, e
	}
	name, e := m["Name"].text()
	if e != nil || name != "HAProxy" {
		return info, observationError()
	}
	info.Version, e = m["Version"].text()
	if e != nil || !strings.HasPrefix(info.Version, "2.8.") {
		return info, observationError()
	}
	info.Description, e = m["description"].text()
	if e != nil {
		return info, e
	}
	pid, e := m["Pid"].number()
	if e != nil || pid == 0 || pid > 1<<31-1 {
		return info, observationError()
	}
	info.PID = int(pid)
	for _, k := range []string{"Nbproc", "Nbthread", "Process_num"} {
		n, e := m[k].number()
		if e != nil || n != 1 {
			return info, observationError()
		}
	}
	stopping, e := m["Stopping"].number()
	if e != nil || stopping > 1 {
		return info, observationError()
	}
	info.Stopping = stopping == 1
	return info, nil
}
func DecodeRuntime(schema, info, stats []byte) (Observation, error) {
	var out Observation
	var want, got any
	if len(schema) > 64<<10 || json.Unmarshal(runtimeSchema, &want) != nil || json.Unmarshal(schema, &got) != nil {
		return out, observationError()
	}
	a, _ := json.Marshal(want)
	b, _ := json.Marshal(got)
	if !bytes.Equal(a, b) {
		return out, observationError()
	}
	var e error
	if out.Info, e = DecodeInfo(info); e != nil {
		return out, e
	}
	var rows []json.RawMessage
	if len(stats) > 2<<20 || json.Unmarshal(stats, &rows) != nil || len(rows) == 0 || len(rows) > 2208 {
		return out, observationError()
	}
	seen := map[string]bool{}
	for _, raw := range rows {
		m, fs, e := fieldMap(raw)
		if e != nil {
			return out, e
		}
		r := StatRow{Object: fs[0].Object}
		for _, f := range fs {
			if f.Object != r.Object || f.ProxyID != fs[0].ProxyID || f.ID != fs[0].ID {
				return out, observationError()
			}
		}
		r.Proxy, e = m["pxname"].text()
		if e != nil {
			return out, e
		}
		r.Server, e = m["svname"].text()
		if e != nil {
			return out, e
		}
		r.State, e = m["status"].text()
		if e != nil {
			return out, e
		}
		kind, e := m["type"].number()
		if e != nil {
			return out, e
		}
		expected := map[string]uint64{"Frontend": 0, "Backend": 1, "Server": 2, "Listener": 3}
		if k, ok := expected[r.Object]; !ok || k != kind {
			return out, observationError()
		}
		r.Active, e = m["scur"].number()
		if e != nil {
			return out, e
		}
		r.Total, e = m["stot"].number()
		if e != nil {
			return out, e
		}
		if v, ok := m["req_tot"]; ok {
			r.RequestsReported = true
			r.Requests, e = v.number()
			if e != nil {
				return out, e
			}
		}
		if r.Object == "Server" {
			r.LastChange, e = m["lastchg"].number()
			if e != nil {
				return out, e
			}
		}
		key := r.Object + "/" + r.Proxy + "/" + r.Server
		if seen[key] {
			return out, observationError()
		}
		seen[key] = true
		out.Rows = append(out.Rows, r)
	}
	return out, nil
}

// MapStatus requires every configured frontend/backend/server exactly once and
// rejects foreign proxy rows. Backend DOWN remains Applied but not Operational.
func MapStatus(c domain.Config, g ns.Generation, o Observation, now time.Time) (domain.LoadBalancerStatus, error) {
	var out domain.LoadBalancerStatus
	if !enabled(c) || o.Info.Description != marker(c, g) || o.Info.Stopping || o.Info.PID <= 0 {
		return out, observationError()
	}
	rows := map[string]StatRow{}
	for _, r := range o.Rows {
		if r.Object == "Listener" {
			continue
		}
		key := r.Object + "/" + r.Proxy + "/" + r.Server
		if _, ok := rows[key]; ok {
			return out, observationError()
		}
		rows[key] = r
	}
	take := func(kind, proxy, server string) (StatRow, error) {
		key := kind + "/" + proxy + "/" + server
		r, ok := rows[key]
		if !ok {
			return r, observationError()
		}
		delete(rows, key)
		return r, nil
	}
	base := func(id string) domain.NetworkStatusRecord {
		return domain.NetworkStatusRecord{ID: id, Generation: uint64(g), ObservedAt: now, Reason: "NATIVE_RUNTIME"}
	}
	operational := true
	for _, s := range c.NetworkServices.LoadBalancer.Services {
		r, e := take("Frontend", "fe_"+s.ID, "FRONTEND")
		if e != nil || r.State != "OPEN" || s.Mode == "HTTP" && !r.RequestsReported {
			return out, observationError()
		}
		out.Services = append(out.Services, domain.LBServiceStatus{NetworkStatusRecord: base(s.ID), ListenAddress: s.ListenAddress, Port: s.Port, Mode: s.Mode, State: r.State, InspectionMode: "DELIVERY_ONLY", ActiveConnections: r.Active, TotalConnections: r.Total, Requests: r.Requests})
	}
	for _, b := range c.NetworkServices.LoadBalancer.Backends {
		r, e := take("Backend", "be_"+b.ID, "BACKEND")
		if e != nil || (r.State != "UP" && r.State != "DOWN") {
			return out, observationError()
		}
		var available uint32
		for _, s := range b.Servers {
			r, e := take("Server", "be_"+b.ID, "srv_"+s.ID)
			if e != nil {
				return out, e
			}
			// The native string carries a rise/fall suffix during a transition.
			state := strings.Fields(r.State)
			if len(state) == 0 || (state[0] != "UP" && state[0] != "DOWN" && state[0] != "MAINT" && state[0] != "DRAIN" && state[0] != "NOLB") || r.LastChange > uint64(now.Unix()) {
				return out, observationError()
			}
			if state[0] == "UP" {
				available++
			}
			out.Servers = append(out.Servers, domain.LBServerStatus{NetworkStatusRecord: base(b.ID + "/" + s.ID), BackendID: b.ID, Address: s.Address, Port: s.Port, Health: r.State, ActiveConnections: r.Active, TotalConnections: r.Total, LastChange: now.Add(-time.Duration(r.LastChange) * time.Second)})
		}
		if available == 0 || r.State != "UP" {
			operational = false
		}
		algorithm := b.Algorithm
		if algorithm == "" {
			algorithm = "ROUND_ROBIN"
		}
		out.Backends = append(out.Backends, domain.LBBackendStatus{NetworkStatusRecord: base(b.ID), State: r.State, Algorithm: algorithm, AvailableServers: available, ActiveConnections: r.Active})
	}
	if len(rows) != 0 {
		return out, fmt.Errorf("M5_OBSERVATION_INVALID: foreign HAProxy objects")
	}
	state, reason := "READY", "NATIVE_RUNTIME"
	if !operational {
		state = "DEGRADED"
		reason = "M5_BACKEND_UNAVAILABLE"
	}
	out.Subsystem = domain.SubsystemStatus{Configured: true, Reachable: true, Applied: true, Operational: operational, State: state, ReasonCode: reason}
	return out, nil
}
