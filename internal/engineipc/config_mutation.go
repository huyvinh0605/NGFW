package engineipc

import (
	"context"
	"errors"
	"os"
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
)

type configPolicyKey struct{}
type configPolicy struct {
	capabilities domain.NetworkServicesCapabilities
	path         string
	file         os.FileInfo
}

func isConfigMutation(op string) bool {
	return op == "commit_config" || op == "commit_protection_config" || op == "commit_web_config" || op == "rollback_config"
}

func unsupportedCapability(err error) bool {
	var coded interface{ ErrorCode() string }
	return errors.As(err, &coded) && coded.ErrorCode() == string(domain.ErrNetworkServicesUnsupported)
}

func (c *RuntimeClient) negotiateConfigMutation(ctx context.Context, n *domain.NetworkServicesConfig, operationID string) (context.Context, error) {
	caps, err := c.NetworkServicesCapabilities(ctx)
	if err != nil {
		if n != nil {
			if ctx.Err() != nil {
				return ctx, ctx.Err()
			}
			return ctx, domain.ErrNetworkServicesUnsupported
		}
		if unsupportedCapability(err) {
			return ctx, nil
		}
		return ctx, err
	}
	if !domain.NetworkServicesMutationSupported(caps, n) {
		if n != nil {
			return ctx, domain.ErrNetworkServicesUnsupported
		}
		return ctx, nil
	}
	if operationID == "" || len(operationID) > 256 {
		return ctx, domain.ErrNetworkStatusQuery
	}
	c.networkMu.Lock()
	cache := c.networkCaps
	var policy configPolicy
	if cache != nil && cache.path == c.SocketPath && domain.NetworkServicesMutationSupported(cache.value, n) {
		policy = configPolicy{capabilities: cloneNetworkCapabilities(caps), path: cache.path, file: cache.file}
	}
	c.networkMu.Unlock()
	if policy.file == nil {
		return ctx, domain.ErrNetworkServicesUnsupported
	}
	return context.WithValue(ctx, configPolicyKey{}, policy), nil
}

// Endpoint identity is checked around dialing, before any mutation bytes. A
// cached success may never authorize sending M5 to a replacement legacy socket.
func (c *RuntimeClient) verifyConfigEndpoint(policy configPolicy) error {
	file, err := os.Stat(c.SocketPath)
	if err != nil || c.SocketPath != policy.path || !os.SameFile(file, policy.file) {
		c.invalidateNetworkCapabilities()
		return domain.ErrNetworkServicesUnsupported
	}
	return nil
}

func (s *RuntimeServer) configMutationCapabilities(ctx context.Context) (domain.NetworkServicesCapabilities, error) {
	service, ok := s.Service.(NetworkServicesRuntimeService)
	if !ok {
		return domain.NetworkServicesCapabilities{}, nil
	}
	queryCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	caps, err := service.NetworkServicesCapabilities(queryCtx)
	if err != nil {
		if unsupportedCapability(err) {
			return domain.NetworkServicesCapabilities{}, nil
		}
		return domain.NetworkServicesCapabilities{}, publicNetworkReadError(err)
	}
	if err = domain.ValidateNetworkServicesCapabilities(caps); err != nil {
		return domain.NetworkServicesCapabilities{}, err
	}
	return caps, nil
}

func (s *RuntimeServer) requestPolicy(ctx context.Context, operation string) (context.Context, time.Duration, error) {
	timeout := s.QueryTimeout
	if isMutation(operation) {
		timeout = s.MutationTimeout
	}
	if timeout <= 0 {
		if isMutation(operation) {
			timeout = 60 * time.Second
		} else {
			timeout = 2 * time.Second
		}
	}
	if !isConfigMutation(operation) {
		return ctx, timeout, nil
	}
	caps, err := s.configMutationCapabilities(ctx)
	if err != nil {
		return ctx, 0, err
	}
	if domain.NetworkServicesMutationSupported(caps, nil) {
		timeout = time.Duration(domain.NetworkConfigMutationTimeoutMS) * time.Millisecond
	}
	return context.WithValue(ctx, configPolicyKey{}, configPolicy{capabilities: caps}), timeout, nil
}

func (s *RuntimeServer) validateConfigMutation(ctx context.Context, n *domain.NetworkServicesConfig, operationID string) error {
	policy, ok := ctx.Value(configPolicyKey{}).(configPolicy)
	if !ok {
		caps, err := s.configMutationCapabilities(ctx)
		if err != nil {
			return err
		}
		policy.capabilities = caps
	}
	if n != nil && !domain.NetworkServicesMutationSupported(policy.capabilities, n) {
		return domain.ErrNetworkServicesUnsupported
	}
	if domain.NetworkServicesMutationSupported(policy.capabilities, nil) && (operationID == "" || len(operationID) > 256) {
		return domain.ErrNetworkStatusQuery
	}
	return nil
}
