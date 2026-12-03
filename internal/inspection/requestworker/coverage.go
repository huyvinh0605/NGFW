package requestworker

import (
	"context"
	"errors"
	"io"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

var ErrInsufficientCoverage = errors.New("SURICATA_HTTP_COVERAGE_INSUFFICIENT")

// ValidateHTTPCoverage asks Suricata to resolve its own configuration, including
// includes and defaults. A generation must not promise COMPLETE for bodies
// beyond the sensor's effective inspection window.
func ValidateHTTPCoverage(ctx context.Context, binary, path string, bodyBytes, requestBytes int) error {
	if ctx == nil || binary == "" || bodyBytes < 1 || requestBytes < bodyBytes {
		return ErrInvalidConfig
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var output boundedConfigOutput
	command := exec.CommandContext(ctx, binary, "-c", path, "--dump-config")
	command.Stdout, command.Stderr = &output, io.Discard
	if err := command.Run(); err != nil {
		return errors.Join(ErrInsufficientCoverage, err)
	}
	return validateHTTPCoverage(output.data, bodyBytes, requestBytes)
}

type boundedConfigOutput struct{ data []byte }

func (out *boundedConfigOutput) Write(data []byte) (int, error) {
	if len(data) > (1<<20)-len(out.data) {
		return 0, ErrInsufficientCoverage
	}
	out.data = append(out.data, data...)
	return len(data), nil
}

func validateHTTPCoverage(output []byte, bodyBytes, requestBytes int) error {
	values := make(map[string]string)
	for _, line := range strings.Split(string(output), "\n") {
		key, value, ok := strings.Cut(line, " = ")
		if !ok {
			continue
		}
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		// A private request worker uses one uniform HTTP personality. Reject
		// host-specific overrides rather than silently promising wider coverage.
		if strings.HasPrefix(key, "app-layer.protocols.http.libhtp.server-config.") {
			return ErrInsufficientCoverage
		}
		values[key] = value
	}
	const http = "app-layer.protocols.http."
	const defaults = http + "libhtp.default-config."
	if values[http+"enabled"] != "yes" && values[http+"enabled"] != "true" {
		return ErrInsufficientCoverage
	}
	if values[defaults+"randomize-inspection-sizes"] != "no" && values[defaults+"randomize-inspection-sizes"] != "false" {
		return ErrInsufficientCoverage
	}
	for key, minimum := range map[string]int{
		"stream.reassembly.depth":                      requestBytes,
		defaults + "request-body-limit":                bodyBytes,
		defaults + "request-body-minimal-inspect-size": bodyBytes,
		defaults + "request-body-inspect-window":       bodyBytes,
	} {
		size, ok := sensorSize(values[key])
		unlimited := size == 0 && (key == "stream.reassembly.depth" || key == defaults+"request-body-limit")
		if !ok || !unlimited && size < uint64(minimum) {
			return ErrInsufficientCoverage
		}
	}
	return nil
}

func sensorSize(value string) (uint64, bool) {
	value = strings.ToLower(strings.TrimSpace(value))
	multiplier := uint64(1)
	for _, suffix := range []struct {
		name       string
		multiplier uint64
	}{{"gb", 1 << 30}, {"mb", 1 << 20}, {"kb", 1 << 10}} {
		if strings.HasSuffix(value, suffix.name) {
			value, multiplier = strings.TrimSpace(strings.TrimSuffix(value, suffix.name)), suffix.multiplier
			break
		}
	}
	number, err := strconv.ParseUint(value, 10, 64)
	if err != nil || number > ^uint64(0)/multiplier {
		return 0, false
	}
	return number * multiplier, true
}
