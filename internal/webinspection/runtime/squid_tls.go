package runtime

import (
	"bytes"
	"debug/elf"
	"io"
)

// Only the appliance installation supplies CA paths and a pinned DER digest.
// Neither management requests nor bootstrap receipts contain private key bytes.
type SquidTLSIdentity struct {
	Certificate string `json:"certificate"`
	Key         string `json:"key"`
	Fingerprint string `json:"fingerprint"`
}

func (t *SquidTLSIdentity) valid() bool {
	return t != nil && squidPath(t.Certificate) && squidPath(t.Key) && t.Certificate != t.Key && validDigest(t.Fingerprint)
}

func verifyTLSConnector(binary string) error {
	f, err := elf.Open(binary)
	if err != nil {
		return ErrArtifact
	}
	defer f.Close()
	const abi = "sentinel-web-ssl-bump-v1\x00"
	section := f.Section(".sentinel.web")
	if section == nil || section.Size != uint64(len(abi)) {
		return ErrArtifact
	}
	data, err := io.ReadAll(io.LimitReader(section.Open(), int64(len(abi)+1)))
	if err != nil || !bytes.Equal(data, []byte(abi)) {
		return ErrArtifact
	}
	return nil
}
