package proxy

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"time"

	configpkg "github.com/kltngfw/ngfw/internal/config"
	"github.com/kltngfw/ngfw/internal/domain"
)

var errInboundCertificate = errors.New("GATE_INBOUND_CERTIFICATE_UNAVAILABLE")

type inboundTLSMaterial struct {
	certificate tls.Certificate
	roots       *x509.CertPool
}

func loadInboundTLS(bindings []domain.InboundTLSBinding, root string, now time.Time) (map[domain.InboundTLSBinding]inboundTLSMaterial, string, error) {
	if len(bindings) == 0 {
		return nil, "", nil
	}
	if !filepath.IsAbs(root) || len(bindings) > configpkg.MaxInboundTLSBindings {
		return nil, "", errInboundCertificate
	}
	materials := make(map[domain.InboundTLSBinding]inboundTLSMaterial, len(bindings))
	manifest := sha256.New()
	for _, binding := range bindings {
		if err := configpkg.ValidateInboundTLSBinding(binding); err != nil {
			return nil, "", errInboundCertificate
		}
		certPEM, err := boundedArtifact(filepath.Join(root, binding.InboundCertificateRef+".crt"))
		if err != nil {
			return nil, "", errInboundCertificate
		}
		keyPEM, err := readInboundKey(filepath.Join(root, binding.InboundCertificateRef+".key"))
		if err != nil {
			return nil, "", errInboundCertificate
		}
		pair, err := tls.X509KeyPair(certPEM, keyPEM)
		clear(keyPEM)
		if err != nil {
			return nil, "", errInboundCertificate
		}
		pair.Leaf, err = x509.ParseCertificate(pair.Certificate[0])
		if err != nil || !usableInboundLeaf(pair.Leaf, binding.InboundServerName, now) {
			return nil, "", errInboundCertificate
		}
		var roots *x509.CertPool
		var caPEM []byte
		if binding.UpstreamCARef != "" {
			caPEM, err = boundedArtifact(filepath.Join(root, binding.UpstreamCARef+".ca.crt"))
			roots = x509.NewCertPool()
			if err != nil || !roots.AppendCertsFromPEM(caPEM) {
				return nil, "", errInboundCertificate
			}
		}
		materials[binding] = inboundTLSMaterial{certificate: pair, roots: roots}
		encoded, _ := json.Marshal(binding)
		manifest.Write(encoded)
		certHash, caHash := sha256.Sum256(certPEM), sha256.Sum256(caPEM)
		manifest.Write(certHash[:])
		manifest.Write(caHash[:])
	}
	return materials, hex.EncodeToString(manifest.Sum(nil)), nil
}

func readInboundKey(path string) ([]byte, error) {
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() {
		return nil, errInboundCertificate
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, errInboundCertificate
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !os.SameFile(before, info) || info.Size() <= 0 || info.Size() > 1<<20 ||
		runtime.GOOS != "windows" && info.Mode().Perm()&0137 != 0 {
		return nil, errInboundCertificate
	}
	data, err := io.ReadAll(io.LimitReader(file, (1<<20)+1))
	if err != nil || len(data) == 0 || len(data) > 1<<20 {
		return nil, errInboundCertificate
	}
	return data, nil
}

func usableInboundLeaf(leaf *x509.Certificate, hostname string, now time.Time) bool {
	if leaf.IsCA || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) || leaf.VerifyHostname(hostname) != nil {
		return false
	}
	for _, usage := range leaf.ExtKeyUsage {
		if usage == x509.ExtKeyUsageServerAuth || usage == x509.ExtKeyUsageAny {
			return true
		}
	}
	return len(leaf.ExtKeyUsage) == 0 && len(leaf.UnknownExtKeyUsage) == 0
}

func matchesInboundHost(authority, hostname string) bool {
	if host, _, err := net.SplitHostPort(authority); err == nil {
		authority = host
	}
	canonical, err := configpkg.CanonicalTLSDomain(authority)
	return err == nil && canonical == hostname
}
