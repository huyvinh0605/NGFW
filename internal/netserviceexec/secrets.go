package netserviceexec

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/kltngfw/ngfw/internal/networkservices/state"
)

type SecretPurpose string

const (
	OSPFKey        SecretPurpose = "ospf-md5"
	BGPKey         SecretPurpose = "bgp-md5"
	TLSCertificate SecretPurpose = "tls-pem"
	TLSCA          SecretPurpose = "ca-pem"
)

type SecretMaterial struct {
	Reference   string
	SHA256      string
	Bytes       []byte            `json:"-"`
	Certificate *x509.Certificate `json:"-"`
}
type SecretResolver interface {
	Resolve(context.Context, string, SecretPurpose) (SecretMaterial, error)
}
type FileSecrets struct {
	Root string
	Now  func() time.Time
}

var secretReference = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9_-]{0,47})@([A-Za-z0-9][A-Za-z0-9_.-]{0,47})$`)

func (s FileSecrets) Resolve(ctx context.Context, ref string, p SecretPurpose) (SecretMaterial, error) {
	if e := ctx.Err(); e != nil {
		return SecretMaterial{}, e
	}
	m := secretReference.FindStringSubmatch(ref)
	if len(m) != 3 || !filepath.IsAbs(s.Root) || (p != OSPFKey && p != BGPKey && p != TLSCertificate && p != TLSCA) {
		return SecretMaterial{}, errors.New("M5_SECRET_UNAVAILABLE")
	}
	data, e := state.ReadPrivate(filepath.Join(s.Root, m[1], m[2], string(p)), 1<<20, true)
	if e != nil {
		return SecretMaterial{}, errors.New("M5_SECRET_UNAVAILABLE")
	}
	material := SecretMaterial{Reference: ref, SHA256: state.Digest(data), Bytes: data}
	now := time.Now()
	if s.Now != nil {
		now = s.Now()
	}
	switch p {
	case OSPFKey, BGPKey:
		max := 16
		if p == BGPKey {
			max = 80
		}
		if len(data) == 0 || len(data) > max {
			return SecretMaterial{}, errors.New("M5_SECRET_UNAVAILABLE")
		}
		for _, b := range data {
			if b < 33 || b > 126 || b == '"' || b == '\'' || b == '\\' || b == '!' || b == '#' {
				return SecretMaterial{}, errors.New("M5_SECRET_UNAVAILABLE")
			}
		}
	case TLSCertificate:
		pair, e := tls.X509KeyPair(data, data)
		if e != nil || len(pair.Certificate) == 0 {
			return SecretMaterial{}, errors.New("M5_SECRET_UNAVAILABLE")
		}
		cert, e := x509.ParseCertificate(pair.Certificate[0])
		if e != nil || now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) || cert.IsCA {
			return SecretMaterial{}, errors.New("M5_SECRET_UNAVAILABLE")
		}
		material.Certificate = cert
	case TLSCA:
		remaining := data
		count := 0
		for len(strings.TrimSpace(string(remaining))) > 0 {
			block, rest := pem.Decode(remaining)
			if block == nil || block.Type != "CERTIFICATE" {
				return SecretMaterial{}, errors.New("M5_SECRET_UNAVAILABLE")
			}
			cert, e := x509.ParseCertificate(block.Bytes)
			if e != nil || !cert.IsCA || now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
				return SecretMaterial{}, errors.New("M5_SECRET_UNAVAILABLE")
			}
			count++
			remaining = rest
		}
		if count == 0 {
			return SecretMaterial{}, errors.New("M5_SECRET_UNAVAILABLE")
		}
	}
	return material, nil
}
