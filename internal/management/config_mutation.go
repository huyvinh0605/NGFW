package management

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
)

// Extend only negotiated config responses. Failure to set the write deadline
// must be reported before invoking any privileged mutation.
func (a *API) prepareConfigMutation(w http.ResponseWriter, r *http.Request, n *domain.NetworkServicesConfig) error {
	client, ok := a.Runtime.(NetworkServicesRuntimeClient)
	if !ok {
		if n != nil {
			return domain.ErrNetworkServicesUnsupported
		}
		return nil
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	caps, err := client.NetworkServicesCapabilities(ctx)
	if err != nil {
		var coded interface{ ErrorCode() string }
		if n == nil && errors.As(err, &coded) && coded.ErrorCode() == string(domain.ErrNetworkServicesUnsupported) {
			return nil
		}
		return err
	}
	if err = domain.ValidateNetworkServicesCapabilities(caps); err != nil {
		return err
	}
	if !domain.NetworkServicesMutationSupported(caps, n) {
		if n != nil {
			return domain.ErrNetworkServicesUnsupported
		}
		return nil
	}
	if err = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(200 * time.Second)); err != nil {
		return domain.NetworkServicesReadError("M5_HTTP_DEADLINE_UNSUPPORTED")
	}
	return nil
}

func writeConfigNegotiationError(w http.ResponseWriter, err error) {
	var code interface{ ErrorCode() string }
	if errors.As(err, &code) && code.ErrorCode() == "M5_HTTP_DEADLINE_UNSUPPORTED" {
		writeError(w, http.StatusServiceUnavailable, code.ErrorCode(), code.ErrorCode())
		return
	}
	writeNetworkServicesReadError(w, err)
}
