package runtime

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/gateipc"
	"github.com/kltngfw/ngfw/internal/webinspection/bridge"
	"github.com/kltngfw/ngfw/internal/webinspection/control"
)

// HeartbeatClient is implemented by the authenticated v2 gate.Client. A lost
// reply never authorizes a local state change or a retry with the same sequence.
type HeartbeatClient interface {
	SyncWebRuntime(context.Context, control.Heartbeat) (control.Directive, error)
}

// RuntimeObservation is a bounded snapshot of locally owned resources. The
// owner must derive it from listener/process/native/budget receipts, not config.
// Snapshot must not perform blocking I/O. Quiesce stops new broker admissions
// and connector writes; it is NOT an engine ReleaseLedger drain receipt.
type RuntimeObservation struct {
	Components                  control.Components
	HTTPReady, TLSReady         bool
	CAFingerprint               string
	ActiveRequests, PendingJobs uint32
	RawBytes, DecodedBytes      uint64
}
type HeartbeatResources interface {
	Snapshot() (RuntimeObservation, error)
	Activate(context.Context) error
	Quiesce(context.Context) error
}

// ControlPreparation is bootstrap metadata supplied by the local preparation
// owner after engine registration. It cannot be loaded from incoming requests.
// Pins identify resources; they never manufacture a ready observation.
type ControlPreparation struct {
	Runtime                         bridge.RuntimeBinding
	PreparationID, DescriptorDigest string
	Components                      control.Components
	HTTPReady, TLSReady             bool
	CAFingerprint                   string
}

// HeartbeatController owns only the control exchange, not OS resources. F10's
// resource owner remains responsible for reap and quota release after Run exits.
// It is single use: failure requires a new preparation/epoch, never self-resume.
type HeartbeatController struct {
	mu            sync.Mutex
	reapedBarrier string // accessed only by the serialized exchange loop
	started       bool
	phase         string
	sequence      gateipc.WebUint64
	preparation   ControlPreparation
	client        HeartbeatClient
	resources     HeartbeatResources
}

func NewHeartbeatController(p ControlPreparation, client HeartbeatClient, resources HeartbeatResources) (*HeartbeatController, error) {
	h := control.Heartbeat{Runtime: p.Runtime, PreparationID: p.PreparationID, DescriptorDigest: p.DescriptorDigest, Sequence: 1, Phase: "STARTING", Components: p.Components, HTTPReady: p.HTTPReady, TLSReady: p.TLSReady, CAFingerprint: p.CAFingerprint}
	if client == nil || resources == nil || h.Validate() != nil || !p.HTTPReady && !p.TLSReady || p.TLSReady && !control.Digest(p.CAFingerprint) {
		return nil, ErrResource
	}
	for _, c := range p.Components {
		if c.Ready != c.Processes || c.Quarantined != 0 {
			return nil, ErrResource
		}
	}
	p.Components = append(control.Components(nil), p.Components...)
	return &HeartbeatController{phase: "STARTING", preparation: p, client: client, resources: resources}, nil
}

func (c *HeartbeatController) Phase() string {
	if c == nil {
		return "FAILED"
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.phase
}
func (c *HeartbeatController) setPhase(phase string) { c.mu.Lock(); c.phase = phase; c.mu.Unlock() }

func (c *HeartbeatController) observation() (control.Heartbeat, bool, error) {
	o, err := c.resources.Snapshot()
	if err != nil {
		return control.Heartbeat{}, false, err
	}
	p := c.preparation
	h := control.Heartbeat{Runtime: p.Runtime, PreparationID: p.PreparationID, DescriptorDigest: p.DescriptorDigest, Sequence: c.sequence + 1, Phase: c.Phase(), Components: append(control.Components(nil), o.Components...), HTTPReady: o.HTTPReady, TLSReady: o.TLSReady, CAFingerprint: o.CAFingerprint, ActiveRequests: o.ActiveRequests, PendingJobs: o.PendingJobs, RawBytes: gateipc.WebUint64(o.RawBytes), DecodedBytes: gateipc.WebUint64(o.DecodedBytes)}
	h.ReapedBarrier = c.reapedBarrier
	if h.Validate() != nil || o.CAFingerprint != p.CAFingerprint || o.HTTPReady && !p.HTTPReady || o.TLSReady && !p.TLSReady {
		return h, false, ErrResource
	}
	ready := o.HTTPReady == p.HTTPReady && o.TLSReady == p.TLSReady
	for _, want := range p.Components {
		found := false
		for _, got := range o.Components {
			if got.Kind == want.Kind {
				found = got.Epoch == want.Epoch && got.ArtifactDigest == want.ArtifactDigest && got.Processes == want.Processes
				ready = ready && got.Ready == got.Processes && got.Quarantined == 0
			}
		}
		if !found {
			return h, false, ErrArtifact
		}
	}
	return h, ready, nil
}

// exchange is serialized by Run. The ACTIVE heartbeat is sent only on the next
// exchange after a valid ACTIVATE directive and successful local activation.
func (c *HeartbeatController) exchange(ctx context.Context) error {
	h, ready, err := c.observation()
	if err != nil {
		return err
	}
	if h.Phase == "FAILED" {
		return ErrResource
	}
	if h.Phase == "STARTING" && ready {
		h.Phase = "PREPARED"
		c.setPhase(h.Phase)
	}
	if (h.Phase == "PREPARED" || h.Phase == "ACTIVE") && !ready {
		return ErrResource
	}
	c.sequence = h.Sequence
	d, err := c.client.SyncWebRuntime(ctx, h)
	if err != nil {
		return err
	}
	if ctx.Err() != nil || d.Validate(h) != nil {
		return domain.ErrWebUnavailable
	}
	switch d.Command {
	case "PREPARE":
		if h.Phase != "STARTING" && h.Phase != "PREPARED" {
			return domain.ErrWebUnavailable
		}
	case "ACTIVATE":
		if h.Phase == "ACTIVE" {
			return nil
		}
		if h.Phase != "PREPARED" || !ready {
			return domain.ErrWebUnavailable
		}
		if err := c.resources.Activate(ctx); err != nil {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		c.setPhase("ACTIVE")
	case "QUIESCE":
		if d.BarrierID != "" && c.reapedBarrier != d.BarrierID {
			if c.reapedBarrier != "" {
				return ErrResource
			}
			owner, ok := c.resources.(interface{ ReapForBarrier(context.Context) error })
			if !ok {
				return ErrResource
			}
			if err := owner.ReapForBarrier(ctx); err != nil {
				return err
			}
			c.reapedBarrier = d.BarrierID
			c.setPhase("QUIESCED")
			return ctx.Err()
		}
		if h.Phase != "QUIESCED" {
			if err := c.resources.Quiesce(ctx); err != nil {
				return err
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			c.setPhase("QUIESCED")
		}
	}
	return nil
}

// Run sends immediately, then at one-second intervals (engine TTL is five
// seconds). RPC/action deadlines are one second. On every exit, quiesce uses a
// separate bounded context even when the caller was cancelled. No reconnect,
// unbounded retry, origin retry, implicit bypass or synthetic drain is allowed.
func (c *HeartbeatController) Run(ctx context.Context) (err error) {
	if c == nil || ctx == nil {
		return ErrResource
	}
	c.mu.Lock()
	if c.started {
		c.mu.Unlock()
		return ErrResource
	}
	c.started = true
	c.mu.Unlock()
	defer func() {
		c.setPhase("FAILED")
		cleanup, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		// Framing/auth clients intentionally return a generic rejection. Preserve
		// caller cancellation as well when it interrupted that exchange.
		err = errors.Join(err, ctx.Err(), c.resources.Quiesce(cleanup))
	}()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		call, cancel := context.WithTimeout(ctx, time.Second)
		err = c.exchange(call)
		cancel()
		if err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}
