package haproxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"sort"
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
	ex "github.com/kltngfw/ngfw/internal/netserviceexec"
	ns "github.com/kltngfw/ngfw/internal/networkservices"
	"github.com/kltngfw/ngfw/internal/networkservices/state"
)

func checkSecret(s SecretBlob, now time.Time) (*x509.Certificate, error) {
	fail := func() (*x509.Certificate, error) { return nil, errors.New("M5_SECRET_UNAVAILABLE") }
	if len(s.Bytes) == 0 || len(s.Bytes) > 1<<20 || state.Digest(s.Bytes) != s.SHA256 {
		return fail()
	}
	if s.Purpose == ex.TLSCertificate {
		pair, e := tls.X509KeyPair(s.Bytes, s.Bytes)
		if e != nil || len(pair.Certificate) == 0 {
			return fail()
		}
		cert, e := x509.ParseCertificate(pair.Certificate[0])
		if e != nil || cert.IsCA || now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) || (len(cert.DNSNames) == 0 && len(cert.IPAddresses) == 0) {
			return fail()
		}
		if len(cert.ExtKeyUsage) > 0 {
			valid := false
			for _, u := range cert.ExtKeyUsage {
				if u == x509.ExtKeyUsageAny || u == x509.ExtKeyUsageServerAuth {
					valid = true
				}
			}
			if !valid {
				return fail()
			}
		}
		return cert, nil
	}
	if s.Purpose != ex.TLSCA {
		return fail()
	}
	remaining := bytes.TrimSpace(s.Bytes)
	count := 0
	for len(remaining) > 0 {
		if !bytes.HasPrefix(remaining, []byte("-----BEGIN CERTIFICATE-----")) {
			return fail()
		}
		block, rest := pem.Decode(remaining)
		if block == nil || block.Type != "CERTIFICATE" {
			return fail()
		}
		cert, e := x509.ParseCertificate(block.Bytes)
		if e != nil || !cert.IsCA || !cert.BasicConstraintsValid || now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) || cert.KeyUsage&x509.KeyUsageCertSign == 0 {
			return fail()
		}
		remaining = bytes.TrimSpace(rest)
		count++
	}
	if count == 0 {
		return fail()
	}
	return nil, nil
}
func secretKey(ref string, p ex.SecretPurpose) string { return string(p) + "/" + ref }
func secretRefs(c domain.Config) map[string]SecretBlob {
	out := map[string]SecretBlob{}
	if enabled(c) {
		for _, s := range c.NetworkServices.LoadBalancer.Services {
			if s.TLSMode == "TERMINATE" {
				out[secretKey(s.CertificateRef, ex.TLSCertificate)] = SecretBlob{Reference: s.CertificateRef, Purpose: ex.TLSCertificate}
			}
		}
		for _, b := range c.NetworkServices.LoadBalancer.Backends {
			if b.TLS.Enabled {
				out[secretKey(b.TLS.CARef, ex.TLSCA)] = SecretBlob{Reference: b.TLS.CARef, Purpose: ex.TLSCA}
			}
		}
	}
	return out
}
func (b *Backend) resolve(ctx context.Context, c domain.Config) ([]SecretBlob, error) {
	refs := secretRefs(c)
	keys := make([]string, 0, len(refs))
	for k := range refs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []SecretBlob
	for _, k := range keys {
		s := refs[k]
		v, e := b.opts.Secrets.Resolve(ctx, s.Reference, s.Purpose)
		if e != nil || v.Reference != s.Reference {
			clearBlobs(out)
			return nil, backendError("PREPARE", "M5_SECRET_UNAVAILABLE", nil)
		}
		s.Bytes = bytes.Clone(v.Bytes)
		s.SHA256 = v.SHA256
		out = append(out, s)
	}
	return out, nil
}
func clearBlobs(blobs []SecretBlob) {
	for _, s := range blobs {
		clear(s.Bytes)
	}
}
func (b *Backend) bindings(c domain.Config, generation ns.Generation, blobs []SecretBlob) (RenderBindings, error) {
	bindings := RenderBindings{Generation: generation, RuntimeDirectory: b.opts.RuntimeDirectory, Certificates: map[string]string{}, CAs: map[string]string{}}
	refs := secretRefs(c)
	certs := map[string]*x509.Certificate{}
	for _, s := range blobs {
		k := secretKey(s.Reference, s.Purpose)
		if _, ok := refs[k]; !ok {
			return bindings, errors.New("M5_SECRET_UNAVAILABLE")
		}
		delete(refs, k)
		cert, e := checkSecret(s, b.opts.Clock.Now())
		if e != nil {
			return bindings, e
		}
		path, e := b.opts.Publisher.SecretPath(s)
		if e != nil {
			return bindings, e
		}
		if s.Purpose == ex.TLSCertificate {
			bindings.Certificates[s.Reference] = path
			certs[s.Reference] = cert
		} else {
			bindings.CAs[s.Reference] = path
		}
	}
	if len(refs) != 0 {
		return bindings, errors.New("M5_SECRET_UNAVAILABLE")
	}
	if enabled(c) {
		for _, s := range c.NetworkServices.LoadBalancer.Services {
			if s.TLSMode != "TERMINATE" {
				continue
			}
			cert := certs[s.CertificateRef]
			for _, r := range s.Rules {
				for _, host := range []string{r.Host, r.SNI} {
					if host != "" && cert.VerifyHostname(host) != nil {
						return bindings, errors.New("M5_SECRET_UNAVAILABLE")
					}
				}
			}
		}
	}
	return bindings, nil
}
