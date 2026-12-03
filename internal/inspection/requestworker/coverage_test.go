package requestworker

import (
	"errors"
	"strings"
	"testing"
)

func TestSensorCoverageRejectsIncompleteEffectiveConfiguration(t *testing.T) {
	complete := "stream.reassembly.depth = 8mb\napp-layer.protocols.http.enabled = yes\n" +
		"app-layer.protocols.http.libhtp.default-config.request-body-limit = 4mb\n" +
		"app-layer.protocols.http.libhtp.default-config.request-body-minimal-inspect-size = 4mb\n" +
		"app-layer.protocols.http.libhtp.default-config.request-body-inspect-window = 4mb\n" +
		"app-layer.protocols.http.libhtp.default-config.randomize-inspection-sizes = no\n"
	for _, tc := range []struct {
		name, dump string
		valid      bool
	}{
		{"complete", complete, true},
		{"stream-too-short", strings.Replace(complete, "depth = 8mb", "depth = 1kb", 1), false},
		{"body-too-short", strings.Replace(complete, "limit = 4mb", "limit = 1kb", 1), false},
		{"window-too-short", strings.Replace(complete, "window = 4mb", "window = 4kb", 1), false},
		{"minimal-too-short", strings.Replace(complete, "size = 4mb", "size = 4kb", 1), false},
		{"http-disabled", strings.Replace(complete, "enabled = yes", "enabled = no", 1), false},
		{"randomized", strings.Replace(complete, "sizes = no", "sizes = yes", 1), false},
		{"missing", "", false},
		{"host-override", complete + "app-layer.protocols.http.libhtp.server-config.0.test.address = 10.0.0.0/8\n", false},
		{"unlimited-stream-and-body", strings.Replace(strings.Replace(complete, "depth = 8mb", "depth = 0", 1), "limit = 4mb", "limit = 0", 1), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := validateHTTPCoverage([]byte(tc.dump), 4<<20, 4<<20+64<<10)
			if tc.valid && err != nil || !tc.valid && !errors.Is(err, ErrInsufficientCoverage) {
				t.Fatalf("valid=%v err=%v", tc.valid, err)
			}
		})
	}
}

func TestSensorSizeRejectsInvalidOrOverflowingValues(t *testing.T) {
	for _, value := range []string{"", "-1", "1xb", "18446744073709551615gb"} {
		if _, ok := sensorSize(value); ok {
			t.Fatalf("accepted %q", value)
		}
	}
}
