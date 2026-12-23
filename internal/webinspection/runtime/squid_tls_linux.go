//go:build linux

package runtime

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"os"
	"os/exec"
	"time"

	"golang.org/x/sys/unix"
)

// Seal two small files for this parser/child only. The persistent key stays
// root-only. Squid reopens the immutable snapshots through /proc/self/fd.
func attachSquidTLS(cmd *exec.Cmd, t *SquidTLSIdentity, uid, gid uint32) (func(), error) {
	var files []*os.File
	closeFiles := func() {
		for _, f := range files {
			f.Close()
		}
	}
	if t == nil {
		return closeFiles, nil
	}
	if !t.valid() || len(cmd.ExtraFiles) != 0 {
		return closeFiles, ErrArtifact
	}
	read := func(path string, secret bool) ([]byte, error) {
		if trustedPath(path) != nil {
			return nil, ErrArtifact
		}
		f, err := os.Open(path)
		if err != nil {
			return nil, ErrArtifact
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil || !info.Mode().IsRegular() || secret && info.Mode().Perm()&0077 != 0 || info.Size() < 1 || info.Size() > 65536 {
			return nil, ErrArtifact
		}
		b, err := io.ReadAll(io.LimitReader(f, 65537))
		if err != nil || int64(len(b)) != info.Size() {
			return nil, ErrArtifact
		}
		return b, nil
	}
	cert, err := read(t.Certificate, false)
	if err != nil {
		return closeFiles, err
	}
	key, err := read(t.Key, true)
	if err != nil {
		return closeFiles, err
	}
	defer clear(key)
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil || len(pair.Certificate) == 0 || bytesDigest(pair.Certificate[0]) != t.Fingerprint {
		return closeFiles, ErrArtifact
	}
	ca, err := x509.ParseCertificate(pair.Certificate[0])
	now := time.Now()
	if err != nil || !ca.IsCA || !ca.BasicConstraintsValid || ca.KeyUsage&x509.KeyUsageCertSign == 0 || now.Before(ca.NotBefore) || !now.Before(ca.NotAfter) {
		return closeFiles, ErrArtifact
	}
	for _, b := range [][]byte{cert, key} {
		fd, e := unix.MemfdCreate("squid-tls", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
		if e != nil {
			return closeFiles, e
		}
		f := os.NewFile(uintptr(fd), "squid-tls")
		files = append(files, f)
		if n, e := f.Write(b); e != nil || n != len(b) {
			return closeFiles, ErrArtifact
		}
		if _, e := f.Seek(0, 0); e != nil {
			return closeFiles, e
		}
		if e := f.Chown(int(uid), int(gid)); e != nil {
			return closeFiles, e
		}
		if e := f.Chmod(0400); e != nil {
			return closeFiles, e
		}
		if _, e := unix.FcntlInt(f.Fd(), unix.F_ADD_SEALS, unix.F_SEAL_WRITE|unix.F_SEAL_GROW|unix.F_SEAL_SHRINK|unix.F_SEAL_SEAL); e != nil {
			return closeFiles, e
		}
	}
	cmd.Env = append(cmd.Env, "SENTINEL_WEB_TLS_FDS=1")
	cmd.ExtraFiles = files
	return closeFiles, nil
}
