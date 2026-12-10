package requestpcap

import "github.com/kltngfw/ngfw/internal/inspection"

// HTTPSize validates the inspection view without constructing packets or copying
// its body. Shared by the experimental TCP transport and the existing builder.
func HTTPSize(request inspection.GateHTTPRequest) (int, error) {
	layout, err := measureRequest(request)
	return layout.payloadBytes, err
}

// HTTPBytes serializes exactly the HTTP view used in Build, without a PCAP.
// The caller must reserve memory using HTTPSize before calling this function.
func HTTPBytes(request inspection.GateHTTPRequest) ([]byte, error) {
	return semanticRequest(request)
}
