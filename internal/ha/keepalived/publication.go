package keepalived

import (
	"bytes"
	"path/filepath"

	"github.com/kltngfw/ngfw/internal/networkservices/state"
)

type Publication interface {
	Publish([]byte) error
	Verify([]byte) error
}
type FilePublication struct{}

func (FilePublication) Publish(raw []byte) error {
	if e := state.CheckPrivateTree(filepath.Dir(ConfigPath), true); e != nil {
		return e
	}
	return state.AtomicPrivate(ConfigPath, raw)
}
func (FilePublication) Verify(want []byte) error {
	raw, e := state.ReadPrivate(ConfigPath, state.MaxArtifactBytes, true)
	if e != nil {
		return e
	}
	if !bytes.Equal(raw, want) {
		return haError("VERIFY", "M5_CONFIG_DRIFT")
	}
	return nil
}
