package engineipc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"

	"github.com/kltngfw/ngfw/internal/domain"
)

type ProtectionRuntimeService interface {
	ProtectionCapabilities(context.Context) (domain.ProtectionCapabilities, error)
	ProtectionHealth(context.Context) (domain.ProtectionHealth, error)
	ProtectionStats(context.Context) (domain.ProtectionStatistics, error)
	ProtectionEvents(context.Context, domain.ProtectionEventQuery) (domain.ProtectionEventPage, error)
}

func (c *RuntimeClient) ProtectionCapabilities(ctx context.Context) (domain.ProtectionCapabilities, error) {
	var v domain.ProtectionCapabilities
	err := c.call(ctx, "protection_capabilities", nil, &v, false)
	if err == nil && (v.SchemaVersion != 1 || v.RuntimeEpoch == "") {
		err = domain.ErrProtectionUnavailable
	}
	return v, err
}
func (c *RuntimeClient) ProtectionHealth(ctx context.Context) (domain.ProtectionHealth, error) {
	var v domain.ProtectionHealth
	err := c.call(ctx, "protection_health", nil, &v, false)
	if err == nil && (v.SchemaVersion != 1 || v.RuntimeEpoch == "" || v.ObservedAt.IsZero()) {
		err = domain.ErrProtectionUnavailable
	}
	return v, err
}
func (c *RuntimeClient) ProtectionStats(ctx context.Context) (domain.ProtectionStatistics, error) {
	var v domain.ProtectionStatistics
	err := c.call(ctx, "protection_stats", nil, &v, false)
	if err == nil && (v.SchemaVersion != 1 || v.RuntimeEpoch == "") {
		err = domain.ErrProtectionUnavailable
	}
	return v, err
}
func (c *RuntimeClient) ProtectionEvents(ctx context.Context, q domain.ProtectionEventQuery) (domain.ProtectionEventPage, error) {
	if err := q.Validate(); err != nil {
		return domain.ProtectionEventPage{}, err
	}
	var v domain.ProtectionEventPage
	err := c.call(ctx, "protection_events", q, &v, false)
	if err == nil && (v.StreamID == "" || len(v.Items) > int(q.Limit)) {
		err = domain.ErrProtectionUnavailable
	}
	return v, err
}

func (s *RuntimeServer) dispatchProtection(ctx context.Context, req runtimeRequest) (json.RawMessage, bool, error) {
	switch req.Operation {
	case "protection_capabilities", "protection_health", "protection_stats", "protection_events":
	default:
		return nil, false, nil
	}
	service, ok := s.Service.(ProtectionRuntimeService)
	if !ok {
		return nil, true, domain.ErrProtectionUnsupported
	}
	if err := ctx.Err(); err != nil {
		return nil, true, err
	}
	var value any
	var err error
	if req.Operation == "protection_events" {
		var q domain.ProtectionEventQuery
		d := json.NewDecoder(bytes.NewReader(req.Payload))
		d.DisallowUnknownFields()
		if err := d.Decode(&q); err != nil {
			return nil, true, domain.ErrProtectionQuery
		}
		if err := d.Decode(new(any)); err != io.EOF {
			return nil, true, domain.ErrProtectionQuery
		}
		if err := q.Validate(); err != nil {
			return nil, true, err
		}
		value, err = service.ProtectionEvents(ctx, q)
	} else {
		p := string(bytes.TrimSpace(req.Payload))
		if p != "" && p != "null" && p != "{}" {
			return nil, true, domain.ErrProtectionQuery
		}
		switch req.Operation {
		case "protection_capabilities":
			value, err = service.ProtectionCapabilities(ctx)
		case "protection_health":
			value, err = service.ProtectionHealth(ctx)
		case "protection_stats":
			value, err = service.ProtectionStats(ctx)
		}
	}
	if err != nil {
		return nil, true, err
	}
	encoded, err := json.Marshal(value)
	return encoded, true, err
}

func protectionUnsupported(err error) bool {
	var remote *RemoteError
	return errors.Is(err, domain.ErrProtectionUnsupported) || errors.As(err, &remote) && (remote.Code == string(domain.ErrProtectionUnsupported) || remote.Code == "RUNTIME_ERROR" && remote.Message == `unsupported runtime operation "protection_capabilities"`)
}

// A distinct mutation opcode makes downgrade races fail before mutation, even
// if the socket is replaced by a legacy engine after capability negotiation.
func (c *RuntimeClient) protectionMutation(ctx context.Context, cfg domain.Config) (string, string, error) {
	caps, err := c.ProtectionCapabilities(ctx)
	if err != nil {
		if protectionUnsupported(err) && !domain.HasProtectionExtension(cfg) {
			return "commit_config", "", nil
		}
		return "", "", err
	}
	return "commit_protection_config", caps.RuntimeEpoch, nil
}

func (s *RuntimeServer) validateProtectionMutation(ctx context.Context, operation, epoch string, next domain.Config) error {
	if operation == "commit_protection_config" {
		service, ok := s.Service.(ProtectionRuntimeService)
		if !ok {
			return domain.ErrProtectionUnsupported
		}
		caps, err := service.ProtectionCapabilities(ctx)
		if err != nil {
			return err
		}
		if caps.SchemaVersion != 1 || epoch == "" || epoch != caps.RuntimeEpoch {
			return domain.ErrProtectionUnsupported
		}
		return nil
	}
	current, _, err := s.Service.GetRunningConfig(ctx)
	if err != nil {
		return err
	}
	if domain.HasProtectionExtension(next) || domain.HasProtectionExtension(current) {
		return domain.ErrProtectionUnsupported
	}
	return nil
}
