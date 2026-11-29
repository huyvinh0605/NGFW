package observer

import (
	"context"
	"strings"
	"testing"

	"github.com/kltngfw/ngfw/internal/netserviceexec"
)

type runnerFixture struct{ routes, rules string }

func (r runnerFixture) Run(_ context.Context, c netserviceexec.Command) (netserviceexec.Result, error) {
	if c.Tool != netserviceexec.IP || c.Phase != netserviceexec.Snapshot {
		panic("observer attempted mutation")
	}
	if strings.Contains(strings.Join(c.Args, " "), "link show") {
		return netserviceexec.Result{Stdout: []byte(`[{"ifindex":1,"ifname":"lo"},{"ifindex":2,"ifname":"eth0"}]`)}, nil
	}
	if strings.Contains(strings.Join(c.Args, " "), "rule show") && c.Args[0] == "-4" {
		return netserviceexec.Result{Stdout: []byte(r.rules)}, nil
	}
	if strings.Contains(strings.Join(c.Args, " "), "address show") || c.Args[0] == "-6" {
		return netserviceexec.Result{Stdout: []byte(`[]`)}, nil
	}
	return netserviceexec.Result{Stdout: []byte(r.routes)}, nil
}
func TestKernelObserverPreservesForeignPolicyRuleSelectors(t *testing.T) {
	const rules = `[{"priority":0,"src":"all","table":"local"},{"priority":900,"iif":"eth0","fwmark":"0x1","table":"108"}]`
	o := IPObserver{Runner: runnerFixture{routes: "[]", rules: rules}, PolicyRules: true}
	s, err := o.Observe(context.Background())
	if err != nil || len(s.Rules) != 2 || s.Rules[0].Priority != 0 || s.Rules[1].InputInterface != "eth0" ||
		!strings.Contains(string(s.Rules[1].Native), `"fwmark":"0x1"`) {
		t.Fatal(s.Rules, err)
	}
}
func TestNumericModeDecodesTypesAsStringsAndNumbers(t *testing.T) {
	for _, typ := range []string{`"2"`, `2`, `"local"`} {
		raw := `[{"dst":"127.0.0.1","dev":"lo","type":` + typ + `,"table":"255","protocol":"2"}]`
		s, e := (IPObserver{Runner: runnerFixture{routes: raw}}).Observe(context.Background())
		if e != nil || len(s.Routes) != 1 || s.Routes[0].Key.Type != 2 {
			t.Fatal("native numeric type rejected", typ, e)
		}
	}
	for _, typ := range []string{`null`, `"999"`, `0`} {
		if _, e := (IPObserver{Runner: runnerFixture{routes: `[{"dst":"127.0.0.1","dev":"lo","type":` + typ + `}]`}}).Observe(context.Background()); e == nil {
			t.Fatal("unknown/null route type accepted", typ)
		}
	}
}
func TestKernelObserverKeepsForeignAndLocalProvenance(t *testing.T) {
	o := IPObserver{Runner: runnerFixture{routes: `[{"dst":"default","gateway":"192.0.2.1","dev":"eth0","protocol":"dhcp","table":"108","metric":200},{"dst":"127.0.0.1","dev":"lo","type":"local","table":"local","protocol":"kernel"},{"dst":"198.18.0.0/24","gateway":"192.0.2.1","dev":"eth0","protocol":200}]`}}
	s, e := o.Observe(context.Background())
	if e != nil || len(s.Routes) != 3 || s.Routes[0].Key.Table != 108 || s.Routes[0].Protocol != 16 || s.Routes[1].Key.Type != 2 || s.Routes[2].Protocol != 200 {
		t.Fatalf("snapshot=%#v error=%v", s, e)
	}
	for _, raw := range []string{`null`, `[{"dst":"203.0.113.0/24","dev":"missing"}]`, `[{"dst":"203.0.113.0/24","protocol":null}]`, `[{"dst":"203.0.113.0/24","protocol":"unrecognized"}]`} {
		if _, e := (IPObserver{Runner: runnerFixture{routes: raw}}).Observe(context.Background()); e == nil {
			t.Fatal("ambiguous native schema accepted", raw)
		}
	}
}
