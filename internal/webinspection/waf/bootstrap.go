package waf

import (
	"io"
	"path/filepath"
	"strings"

	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/gateipc"
	"github.com/kltngfw/ngfw/internal/inspection/completion"
)

// Bootstrap is sent only on the supervisor's inherited read descriptor, not
// command-line arguments or an HTTP/native job. It contains no request body.
type Bootstrap struct {
	Version     uint16                  `json:"version"`
	Socket      string                  `json:"socket"`
	RulesFile   string                  `json:"rules_file"`
	WorkerEpoch string                  `json:"worker_epoch"`
	Parent      completion.PeerIdentity `json:"parent"`
	Artifacts   ArtifactIdentity        `json:"artifacts"`
	Limits      WorkerLimits            `json:"limits"`
}

func (b Bootstrap) Validate() error {
	if b.Version != 1 || !filepath.IsAbs(b.Socket) || len(b.Socket) > 100 || !filepath.IsAbs(b.RulesFile) || len(b.RulesFile) > 4096 || strings.ContainsAny(b.Socket+b.RulesFile, "\x00\r\n") || !domain.ValidGateInstanceID(b.WorkerEpoch) || !b.Artifacts.valid() || b.Parent.PID < 1 || b.Parent.StartTicks == 0 || b.Parent.BootID == "" {
		return ErrUnavailable
	}
	if _, err := b.Limits.headerCap(); err != nil {
		return err
	}
	return nil
}

func ReadBootstrap(r io.Reader) (Bootstrap, error) {
	raw, err := gateipc.ReadWebFrame(r)
	if err != nil {
		return Bootstrap{}, ErrUnavailable
	}
	var b Bootstrap
	if err = gateipc.DecodeWebObject(raw, &b, "version", "socket", "rules_file", "worker_epoch", "parent", "artifacts", "limits"); err != nil {
		return Bootstrap{}, ErrUnavailable
	}
	if err = b.Validate(); err != nil {
		return Bootstrap{}, err
	}
	return b, nil
}

type WorkerReady struct {
	Version       uint16           `json:"version"`
	Epoch         string           `json:"worker_epoch"`
	Artifacts     ArtifactIdentity `json:"artifacts"`
	NetworkDenied bool             `json:"network_denied"`
}

func ReadWorkerReady(r io.Reader, expected Bootstrap) (WorkerReceipt, error) {
	if expected.Validate() != nil {
		return WorkerReceipt{}, ErrUnavailable
	}
	raw, err := gateipc.ReadWebFrame(r)
	if err != nil {
		return WorkerReceipt{}, ErrUnavailable
	}
	var ready WorkerReady
	if gateipc.DecodeWebObject(raw, &ready, "version", "worker_epoch", "artifacts", "network_denied") != nil || ready.Version != 1 || ready.Epoch != expected.WorkerEpoch || ready.Artifacts != expected.Artifacts || !ready.NetworkDenied {
		return WorkerReceipt{}, ErrUnavailable
	}
	return WorkerReceipt{Artifacts: ready.Artifacts, Epoch: ready.Epoch}, nil
}
