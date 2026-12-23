package runtime

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"github.com/kltngfw/ngfw/internal/config"
	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/webinspection/waf"
)

type PreparedProfile struct {
	ProfileDigest, RulesDigest string
	Configuration              []byte
}

// RenderNativeProfile uses only registered pinned CRS files and typed profile
// fields. It does not accept inline rules, filesystem paths or detector text
// from API configuration. Engine DETECT_ONLY still uses native On, so the
// native result records would-block without authorizing a network write.
func RenderNativeProfile(b *Bundle, p domain.WebProfile, l waf.WorkerLimits) (PreparedProfile, error) {
	if b == nil || len(config.ValidateWebProfile(p)) != 0 || p.ExclusionBundleID != "none" || l.HeaderBytes < 1 || l.HeaderBytes > 64<<10 || l.URLBytes < 1 || l.URLBytes > 16<<10 || l.DecodedBytes < 1 || l.DecodedBytes > 4<<20 {
		return PreparedProfile{}, ErrArtifact
	}
	setup, record, err := b.Artifact("crs/crs-setup.conf.example")
	if err != nil || record.Kind != "CONFIG" {
		return PreparedProfile{}, ErrArtifact
	}
	quoted, err := quoteInclude(setup)
	if err != nil {
		return PreparedProfile{}, err
	}
	var names []string
	for name, f := range b.files {
		if strings.HasPrefix(name, "crs/rules/REQUEST-") && strings.HasSuffix(name, ".conf") {
			if f.Kind != "RULES" {
				return PreparedProfile{}, ErrArtifact
			}
			names = append(names, name)
		}
	}
	if _, ok := b.files["crs/rules/REQUEST-901-INITIALIZATION.conf"]; !ok {
		return PreparedProfile{}, ErrArtifact
	}
	if _, ok := b.files["crs/rules/REQUEST-949-BLOCKING-EVALUATION.conf"]; !ok {
		return PreparedProfile{}, ErrArtifact
	}
	sort.Strings(names)
	var text strings.Builder
	fmt.Fprintf(&text, "# Generated from a verified SENTINEL bundle; request phases only.\nSecRuleEngine On\nSecRequestBodyAccess On\nSecRequestBodyLimit %d\nSecRequestBodyNoFilesLimit %d\nSecRequestBodyLimitAction Reject\nSecResponseBodyAccess Off\nSecXMLExternalEntity Off\nSecUploadKeepFiles Off\nSecAuditEngine RelevantOnly\nSecAuditLogType Serial\nSecAuditLogParts AZ\nSecAuditLog /dev/null\nSecDebugLogLevel 0\nSecRequestBodyJsonDepthLimit 512\nSecArgumentsLimit 1000\n", l.DecodedBytes, l.DecodedBytes)
	// Processor selection and argument-bound guards follow the pinned native
	// recommended configuration. They are not replacement SQLi/XSS signatures.
	text.WriteString(`SecRule REQUEST_HEADERS:Content-Type "^(?:application(?:/soap\+|/)|text/)xml(?:;|$)" "id:200000,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=XML"
SecRule REQUEST_HEADERS:Content-Type "^application/(?:json|[a-z0-9.-]+[+]json)(?:;|$)" "id:200001,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON"
SecRule &ARGS "@ge 1000" "id:200007,phase:2,t:none,log,deny,status:400,msg:'Argument count limit',severity:2"
`)
	fmt.Fprintf(&text, "Include %s\n", quoted)
	fmt.Fprintf(&text, "SecAction \"id:900000,phase:1,pass,nolog,t:none,setvar:tx.blocking_paranoia_level=%d,setvar:tx.detection_paranoia_level=%d,setvar:tx.inbound_anomaly_score_threshold=%d\"\n", p.ParanoiaLevel, p.ParanoiaLevel, p.InboundAnomalyThreshold)
	for _, name := range names {
		file, _, err := b.Artifact(name)
		if err != nil {
			return PreparedProfile{}, err
		}
		q, err := quoteInclude(file)
		if err != nil {
			return PreparedProfile{}, err
		}
		fmt.Fprintf(&text, "Include %s\n", q)
	}
	if text.Len() > 256<<10 {
		return PreparedProfile{}, ErrArtifact
	}
	content := []byte(text.String())
	sum := sha256.New()
	_, _ = sum.Write([]byte("SENTINEL-NATIVE-CONTEXT-v1\x00" + b.pin.ManifestSHA256 + "\x00"))
	_, _ = sum.Write(content)
	return PreparedProfile{ProfileDigest: domain.WebProfileDigest(b.pin.ID, p), RulesDigest: hex.EncodeToString(sum.Sum(nil)), Configuration: content}, nil
}

func quoteInclude(s string) (string, error) {
	s = filepath.ToSlash(s)
	if strings.ContainsAny(s, "\"\\\r\n\x00") {
		return "", ErrArtifact
	}
	for _, c := range s {
		if c < 32 || c > 126 {
			return "", ErrArtifact
		}
	}
	return `"` + s + `"`, nil
}
