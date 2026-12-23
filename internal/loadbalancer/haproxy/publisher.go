package haproxy

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"

	ex "github.com/kltngfw/ngfw/internal/netserviceexec"
	"github.com/kltngfw/ngfw/internal/networkservices/state"
)

// SecretBlob lives only in private artifacts and local provisioning paths. It
// is never included in status, Prepared, receipts or an API response.
type SecretBlob struct {
	Reference string           `json:"reference"`
	Purpose   ex.SecretPurpose `json:"purpose"`
	SHA256    string           `json:"sha256"`
	Bytes     []byte           `json:"bytes"`
}
type Publication interface {
	SecretPath(SecretBlob) (string, error)
	Stage([]SecretBlob) error
	Publish([]byte) error
	Verify([]byte) error
}

type FilePublication struct {
	ConfigPath, SecretDirectory string
	GroupID                     int
}

func (p FilePublication) SecretPath(s SecretBlob) (string, error) {
	if !safeFile(filepath.ToSlash(p.SecretDirectory)) || len(s.SHA256) != 64 || strings.Trim(s.SHA256, "0123456789abcdef") != "" || (s.Purpose != ex.TLSCertificate && s.Purpose != ex.TLSCA) {
		return "", errors.New("M5_FIELD_INVALID: HAProxy secret path")
	}
	return filepath.Join(p.SecretDirectory, s.SHA256+"."+string(s.Purpose)+".pem"), nil
}
func (p FilePublication) Stage(secrets []SecretBlob) error {
	if len(secrets) > 96 {
		return errors.New("M5_OUTPUT_LIMIT: secret count")
	}
	if len(secrets) > 0 {
		if e := state.CheckPrivateTree(p.SecretDirectory, true); e != nil {
			return e
		}
		files, e := os.ReadDir(p.SecretDirectory)
		if e != nil {
			return e
		}
		names := map[string]bool{}
		for _, f := range files {
			names[f.Name()] = true
		}
		for _, s := range secrets {
			path, e := p.SecretPath(s)
			if e != nil {
				return e
			}
			names[filepath.Base(path)] = true
		}
		if len(names) > 128 {
			return errors.New("M5_RESOURCE_CONFLICT: secret retention limit; explicit collection required")
		}
	}
	for _, s := range secrets {
		path, e := p.SecretPath(s)
		if e != nil {
			return e
		}
		if len(s.Bytes) == 0 || len(s.Bytes) > 1<<20 || state.Digest(s.Bytes) != s.SHA256 {
			return errors.New("M5_SECRET_UNAVAILABLE")
		}
		if e = (state.RuntimeFile{Path: path, GroupID: p.GroupID}).Publish(s.Bytes); e != nil {
			return e
		}
		raw, e := readPublished(path, p.GroupID)
		if e != nil || !bytes.Equal(raw, s.Bytes) {
			return errors.New("M5_VERIFY_FAILED: published secret")
		}
	}
	return nil
}
func (p FilePublication) Publish(raw []byte) error {
	if !safeFile(filepath.ToSlash(p.ConfigPath)) {
		return errors.New("M5_FIELD_INVALID: HAProxy active path")
	}
	return (state.RuntimeFile{Path: p.ConfigPath, GroupID: p.GroupID}).Publish(raw)
}
func (p FilePublication) Verify(want []byte) error {
	raw, e := readPublished(p.ConfigPath, p.GroupID)
	if e != nil || !bytes.Equal(raw, want) {
		return errors.New("M5_VERIFY_FAILED: active HAProxy artifact")
	}
	return nil
}
