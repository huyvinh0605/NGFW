package nftguard

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"sort"
	"strings"

	"github.com/kltngfw/ngfw/internal/networkservices/state"
)

func decode(raw []byte) (document, error) {
	var d document
	if len(raw) > state.MaxArtifactBytes {
		return d, errors.New("oversized nft observation")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	dec.DisallowUnknownFields()
	if e := dec.Decode(&d); e != nil {
		return d, e
	}
	if _, e := dec.Token(); e != io.EOF {
		return d, errors.New("trailing nft observation")
	}
	if d.NFT == nil || len(d.NFT) > maxRules+64 {
		return d, errors.New("missing or oversized nft objects")
	}
	return d, nil
}
func onlyKeys(v object, keys ...string) bool {
	for k := range v {
		found := false
		for _, key := range keys {
			found = found || k == key
		}
		if !found {
			return false
		}
	}
	return true
}

// Normalize only kernel handles and anonymous counter values. Extra rules,
// expressions, flags, policies, hooks, comments, sets and objects remain drift.
// Rule order within each chain remains significant; object enumeration does not.
func normalize(raw []byte) ([]byte, error) {
	d, e := decode(raw)
	if e != nil {
		return nil, e
	}
	groups := map[string][]object{}
	definitions := []object{}
	tables := 0
	chains := map[string]bool{}
	for _, o := range d.NFT {
		if len(o) != 1 {
			return nil, errors.New("ambiguous nft object")
		}
		if _, ok := o["metainfo"]; ok {
			continue
		}
		for kind, value := range o {
			v, ok := value.(map[string]any)
			if !ok || v["family"] != "inet" {
				return nil, errors.New("invalid nft object family")
			}
			switch kind {
			case "table":
				tables++
				if tables != 1 || v["name"] != Table || !strings.HasPrefix(stringValue(v["comment"]), owner+" generation=") || !onlyKeys(v, "family", "name", "comment", "handle") {
					return nil, errors.New("unowned or unsupported nft table")
				}
				delete(v, "handle")
				definitions = append(definitions, object{kind: v})
			case "chain":
				name := stringValue(v["name"])
				if v["table"] != Table || name == "" || chains[name] || !onlyKeys(v, "family", "table", "name", "type", "hook", "prio", "policy", "handle") {
					return nil, errors.New("unsupported nft chain")
				}
				chains[name] = true
				delete(v, "handle")
				definitions = append(definitions, object{kind: v})
			case "rule":
				name := stringValue(v["chain"])
				if v["table"] != Table || name == "" || !onlyKeys(v, "family", "table", "chain", "expr", "comment", "handle") {
					return nil, errors.New("unsupported nft rule")
				}
				expr, ok := v["expr"].([]any)
				if !ok || len(expr) == 0 || len(expr) > 24 {
					return nil, errors.New("invalid nft expressions")
				}
				for _, value := range expr {
					x, ok := value.(map[string]any)
					if !ok || len(x) != 1 {
						return nil, errors.New("invalid nft expression")
					}
					if counter, ok := x["counter"]; ok && counter != nil {
						cv, ok := counter.(map[string]any)
						if !ok || !onlyKeys(cv, "packets", "bytes") {
							return nil, errors.New("unsupported nft counter")
						}
						x["counter"] = nil
					}
				}
				delete(v, "handle")
				groups[name] = append(groups[name], object{kind: v})
			default:
				return nil, errors.New("unsupported nft object")
			}
		}
	}
	if tables == 0 {
		if len(definitions) != 0 || len(groups) != 0 {
			return nil, errors.New("missing nft table")
		}
		return []byte("{\"nftables\":[]}"), nil
	}
	for name := range groups {
		if !chains[name] {
			return nil, errors.New("missing nft chain")
		}
	}
	sort.Slice(definitions, func(i, j int) bool {
		_, ti := definitions[i]["table"]
		_, tj := definitions[j]["table"]
		if ti != tj {
			return ti
		}
		return stringValue(definitions[i]["chain"].(map[string]any)["name"]) < stringValue(definitions[j]["chain"].(map[string]any)["name"])
	})
	names := make([]string, 0, len(groups))
	for name := range groups {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		definitions = append(definitions, groups[name]...)
	}
	return json.Marshal(document{NFT: definitions})
}
func stringValue(v any) string { s, _ := v.(string); return s }
