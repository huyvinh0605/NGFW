package engineipc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
)

// NetworkServicesRuntimeService extends v3 without changing the mandatory
// RuntimeService interface or any legacy operation payload.
type NetworkServicesRuntimeService interface {
	NetworkServicesStatus(context.Context, domain.NetworkStatusQuery) (domain.NetworkStatusPage, error)
	NetworkServicesCapabilities(context.Context) (domain.NetworkServicesCapabilities, error)
}

const capabilityCacheTTL = 2 * time.Second

type networkCapabilityCache struct {
	value domain.NetworkServicesCapabilities
	path  string
	file  os.FileInfo
	until time.Time
}

func cloneNetworkCapabilities(v domain.NetworkServicesCapabilities) domain.NetworkServicesCapabilities {
	raw, _ := json.Marshal(v)
	var out domain.NetworkServicesCapabilities
	_ = json.Unmarshal(raw, &out)
	return out
}

// Cache only successful, bounded schema responses. Socket inode replacement,
// expiry and IPC failures invalidate it. An old engine is explicit unsupported;
// transport failure never becomes a successful empty capability response.
func (c *RuntimeClient) NetworkServicesCapabilities(ctx context.Context) (domain.NetworkServicesCapabilities, error) {
	if c == nil {
		return domain.NetworkServicesCapabilities{}, domain.ErrNetworkServicesUnsupported
	}
	if err := ctx.Err(); err != nil {
		return domain.NetworkServicesCapabilities{}, err
	}
	file, err := os.Stat(c.SocketPath)
	if err != nil {
		c.invalidateNetworkCapabilities()
		return domain.NetworkServicesCapabilities{}, domain.ErrNetworkStatusUnavailable
	}
	c.networkMu.Lock()
	cached := c.networkCaps
	if cached != nil && cached.path == c.SocketPath && time.Now().Before(cached.until) && os.SameFile(file, cached.file) {
		value := cloneNetworkCapabilities(cached.value)
		c.networkMu.Unlock()
		return value, nil
	}
	c.networkMu.Unlock()
	var value domain.NetworkServicesCapabilities
	if err = c.call(ctx, "network_services.capabilities", nil, &value, false); err != nil {
		c.invalidateNetworkCapabilities()
		var remote *RemoteError
		if errors.As(err, &remote) && remote.Code == "RUNTIME_ERROR" && strings.HasPrefix(remote.Message, `unsupported runtime operation "network_services.capabilities"`) {
			return domain.NetworkServicesCapabilities{}, domain.ErrNetworkServicesUnsupported
		}
		return domain.NetworkServicesCapabilities{}, err
	}
	if err = domain.ValidateNetworkServicesCapabilities(value); err != nil {
		c.invalidateNetworkCapabilities()
		return domain.NetworkServicesCapabilities{}, domain.ErrNetworkServicesUnsupported
	}
	raw, err := json.Marshal(value)
	if err != nil || len(raw) > 16<<10 {
		c.invalidateNetworkCapabilities()
		return domain.NetworkServicesCapabilities{}, domain.ErrNetworkServicesUnsupported
	}
	after, statErr := os.Stat(c.SocketPath)
	if statErr != nil || !os.SameFile(file, after) {
		c.invalidateNetworkCapabilities()
		return domain.NetworkServicesCapabilities{}, domain.ErrNetworkServicesUnsupported
	}
	c.networkMu.Lock()
	c.networkCaps = &networkCapabilityCache{value: cloneNetworkCapabilities(value), path: c.SocketPath, file: after, until: time.Now().Add(capabilityCacheTTL)}
	c.networkMu.Unlock()
	return value, nil
}

func (c *RuntimeClient) invalidateNetworkCapabilities() {
	c.networkMu.Lock()
	c.networkCaps = nil
	c.networkMu.Unlock()
}

func (c *RuntimeClient) NetworkServicesStatus(ctx context.Context, q domain.NetworkStatusQuery) (domain.NetworkStatusPage, error) {
	q, err := domain.NormalizeNetworkStatusQuery(q)
	if err != nil {
		return domain.NetworkStatusPage{}, err
	}
	var out domain.NetworkStatusPage
	if err = c.call(ctx, "network_services.status", q, &out, false); err != nil {
		if c != nil {
			c.invalidateNetworkCapabilities()
		}
		return out, err
	}
	if err = domain.ValidateNetworkStatusPage(q, out); err != nil {
		return domain.NetworkStatusPage{}, err
	}
	return out, nil
}

func decodeNetworkQuery(raw json.RawMessage) (domain.NetworkStatusQuery, error) {
	var q domain.NetworkStatusQuery
	// encoding/json alone accepts duplicate and case-insensitive field names.
	// Require the same unambiguous five-field contract as the HTTP query parser.
	keys := json.NewDecoder(bytes.NewReader(raw))
	first, err := keys.Token()
	if err != nil || first != json.Delim('{') {
		return q, domain.ErrNetworkStatusQuery
	}
	seen := map[string]bool{}
	for keys.More() {
		token, err := keys.Token()
		key, ok := token.(string)
		if err != nil || !ok || seen[key] {
			return q, domain.ErrNetworkStatusQuery
		}
		switch key {
		case "subsystem", "view", "filter", "cursor", "limit":
		default:
			return q, domain.ErrNetworkStatusQuery
		}
		seen[key] = true
		var value json.RawMessage
		if keys.Decode(&value) != nil || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return q, domain.ErrNetworkStatusQuery
		}
	}
	if _, err = keys.Token(); err != nil {
		return q, domain.ErrNetworkStatusQuery
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&q) != nil {
		return q, domain.ErrNetworkStatusQuery
	}
	if d.Decode(new(any)) != io.EOF {
		return q, domain.ErrNetworkStatusQuery
	}
	return domain.NormalizeNetworkStatusQuery(q)
}

func publicNetworkReadError(err error) error {
	if errors.Is(err, context.DeadlineExceeded) {
		return context.DeadlineExceeded
	}
	if errors.Is(err, context.Canceled) {
		return context.Canceled
	}
	var code domain.NetworkServicesReadError
	if errors.As(err, &code) {
		switch code {
		case domain.ErrNetworkServicesUnsupported, domain.ErrNetworkStatusQuery, domain.ErrNetworkStatusUnavailable, domain.ErrNetworkCursorExpired, domain.ErrNetworkStatusCapacity:
			return code
		}
	}
	return domain.ErrNetworkStatusUnavailable
}

func (s *RuntimeServer) dispatchNetworkServices(ctx context.Context, request runtimeRequest) (json.RawMessage, error) {
	service, ok := s.Service.(NetworkServicesRuntimeService)
	if !ok {
		return nil, domain.ErrNetworkServicesUnsupported
	}
	if request.Operation == "network_services.capabilities" {
		if len(request.Payload) != 0 && string(request.Payload) != "null" && string(request.Payload) != "{}" {
			return nil, domain.ErrNetworkStatusQuery
		}
		value, err := service.NetworkServicesCapabilities(ctx)
		if err != nil {
			return nil, publicNetworkReadError(err)
		}
		if err = domain.ValidateNetworkServicesCapabilities(value); err != nil {
			return nil, err
		}
		return json.Marshal(value)
	}
	q, err := decodeNetworkQuery(request.Payload)
	if err != nil {
		return nil, err
	}
	value, err := service.NetworkServicesStatus(ctx, q)
	if err != nil {
		return nil, publicNetworkReadError(err)
	}
	if err = domain.ValidateNetworkStatusPage(q, value); err != nil {
		return nil, err
	}
	return json.Marshal(value)
}
