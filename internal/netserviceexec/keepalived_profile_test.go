package netserviceexec

import (
	"strings"
	"testing"

	"github.com/kltngfw/ngfw/internal/ha/readiness"
)

func TestKeepalivedProfilePinsDaemonHelperAndUnit(t *testing.T) {
	good := func() InstalledProfileManifest {
		return InstalledProfileManifest{Schema: 1, ID: KeepalivedProfileID, Version: "1:2.2.8-1build2", NativeVerified: true, Files: map[string]string{
			"/usr/sbin/keepalived":                        strings.Repeat("a", 64),
			readiness.HelperPath:                          strings.Repeat("b", 64),
			"/etc/systemd/system/ngfw-keepalived.service": strings.Repeat("c", 64),
		}}
	}
	if e := validateKeepalivedProfile(good()); e != nil {
		t.Fatal(e)
	}
	installed := good()
	installed.Files[KeepalivedPreflightUnit] = strings.Repeat("d", 64)
	if e := validateKeepalivedProfile(installed); e != nil {
		t.Fatal(e)
	}
	for _, change := range []func(*InstalledProfileManifest){
		func(m *InstalledProfileManifest) { delete(m.Files, readiness.HelperPath) },
		func(m *InstalledProfileManifest) { m.Files[readiness.HelperPath] = strings.Repeat("X", 64) },
		func(m *InstalledProfileManifest) {
			m.Files["/tmp/arbitrary-helper"] = m.Files[readiness.HelperPath]
			delete(m.Files, readiness.HelperPath)
		},
		func(m *InstalledProfileManifest) { m.Version = "2.3.0" },
		func(m *InstalledProfileManifest) { m.NativeVerified = false },
		func(m *InstalledProfileManifest) {
			m.Files["/etc/systemd/system/arbitrary.service"] = strings.Repeat("d", 64)
		},
	} {
		m := good()
		change(&m)
		if validateKeepalivedProfile(m) == nil {
			t.Fatal("accepted unsupported profile")
		}
	}
}

func TestHAAccountMustBeUniqueLocalAndUnprivileged(t *testing.T) {
	passwd := "ngfw-ha:x:60001:60001:HA:/nonexistent:/usr/sbin/nologin\n"
	group := "ngfw-ha:x:60001:\n"
	if e := validateHAAccount([]byte(passwd), []byte(group)); e != nil {
		t.Fatal(e)
	}
	for _, pair := range [][2]string{{"", group}, {passwd, ""}, {passwd + passwd, group}, {passwd, group + group}, {strings.Replace(passwd, ":60001:", ":00:", 1), group}, {passwd, "ngfw-ha:x:60002:\n"}} {
		if validateHAAccount([]byte(pair[0]), []byte(pair[1])) == nil {
			t.Fatal("accepted unsafe account")
		}
	}
}
