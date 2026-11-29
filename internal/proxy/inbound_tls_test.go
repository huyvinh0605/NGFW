package proxy

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/inspection"
)

func TestInboundTLSLoadsOnlyMatchingWebsiteCertificate(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "certificates")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	issuer := filepath.Join(dir, "issuer.ca.crt")
	ca, err := inspection.InitMITMCA(issuer, filepath.Join(dir, "issuer.key"))
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := ca.CertificateFor("test.example.com")
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.MarshalPKCS8PrivateKey(leaf.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, "website.key")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "website.crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Certificate[0]}), 0644); err != nil {
		t.Fatal(err)
	}
	binding := domain.InboundTLSBinding{InboundCertificateRef: "website", InboundServerName: "test.example.com", UpstreamCARef: "issuer"}
	materials, hash, err := loadInboundTLS([]domain.InboundTLSBinding{binding}, dir, time.Now())
	if err != nil || len(hash) != 64 || materials[binding].roots == nil {
		t.Fatalf("materials did not load: hash=%q err=%v", hash, err)
	}
	for _, name := range []string{"unrelated.example.com", "*.example.com"} {
		mismatch := binding
		mismatch.InboundServerName = name
		if _, _, err := loadInboundTLS([]domain.InboundTLSBinding{mismatch}, dir, time.Now()); !errors.Is(err, errInboundCertificate) {
			t.Fatalf("invalid certificate name %q accepted: %v", name, err)
		}
	}
	if _, _, err := loadInboundTLS([]domain.InboundTLSBinding{binding}, dir, materials[binding].certificate.Leaf.NotAfter); !errors.Is(err, errInboundCertificate) {
		t.Fatalf("expired certificate accepted: %v", err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(keyPath, 0644); err != nil {
			t.Fatal(err)
		}
		if _, _, err := loadInboundTLS([]domain.InboundTLSBinding{binding}, dir, time.Now()); !errors.Is(err, errInboundCertificate) {
			t.Fatalf("public key-file permissions accepted: %v", err)
		}
	}
}
