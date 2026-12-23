package engineipc

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/kltngfw/ngfw/internal/domain"
)

type WebRuntimeService interface {
	WebMutationCapabilities(context.Context) (domain.WebMutationCapabilities, error)
}

func (c *RuntimeClient) WebMutationCapabilities(ctx context.Context) (domain.WebMutationCapabilities, error) {
	var caps domain.WebMutationCapabilities
	err := c.call(ctx, "web_mutation_capabilities", nil, &caps, false)
	if err == nil && (caps.SchemaVersion != 1 || !caps.ConfigWrite || caps.RuntimeEpoch == "") {
		err = domain.ErrWebUnsupported
	}
	return caps, err
}

func webUnsupported(err error) bool {
	var r *RemoteError
	return errors.Is(err, domain.ErrWebUnsupported) || errors.As(err, &r) && (r.Code == string(domain.ErrWebUnsupported) || r.Code == "RUNTIME_ERROR" && r.Message == `unsupported runtime operation "web_mutation_capabilities"`)
}

// A separate opcode prevents downgrade between negotiation and mutation from
// silently decoding a new Config with an old schema and dropping WAF fields.
func (c *RuntimeClient) negotiateWebMutation(ctx context.Context, next domain.Config, operation string) (string, string, error) {
	caps, err := c.WebMutationCapabilities(ctx)
	if err != nil {
		if webUnsupported(err) && !domain.HasWebExtension(next) {
			return operation, "", nil
		}
		return "", "", err
	}
	if !caps.HasExtension && !domain.HasWebExtension(next) {
		return operation, "", nil
	}
	return "commit_web_config", caps.RuntimeEpoch, nil
}

func (s *RuntimeServer) webCapabilities(ctx context.Context) (json.RawMessage, error) {
	service, ok := s.Service.(WebRuntimeService)
	if !ok {
		return nil, domain.ErrWebUnsupported
	}
	caps, err := service.WebMutationCapabilities(ctx)
	if err != nil {
		return nil, err
	}
	if caps.SchemaVersion != 1 || !caps.ConfigWrite || caps.RuntimeEpoch == "" {
		return nil, domain.ErrWebUnsupported
	}
	return json.Marshal(caps)
}

func (s *RuntimeServer) validateWebMutation(ctx context.Context, operation, epoch string, next domain.Config) error {
	if operation == "commit_web_config" {
		service, ok := s.Service.(WebRuntimeService)
		if !ok {
			return domain.ErrWebUnsupported
		}
		caps, err := service.WebMutationCapabilities(ctx)
		if err != nil {
			return err
		}
		if caps.SchemaVersion != 1 || !caps.ConfigWrite || epoch == "" || epoch != caps.RuntimeEpoch {
			return domain.ErrWebUnsupported
		}
		return nil
	}
	current, _, err := s.Service.GetRunningConfig(ctx)
	if err != nil {
		return err
	}
	if domain.HasWebExtension(next) || domain.HasWebExtension(current) {
		return domain.ErrWebUnsupported
	}
	return nil
}
