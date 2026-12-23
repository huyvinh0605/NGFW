//go:build !linux

package networkservices

import "time"

// Other platforms support pure adapter tests only, never privileged activation.
type SystemClock struct{}

var processEpoch = time.Now()

func (SystemClock) Now() time.Time    { return time.Now().UTC() }
func (SystemClock) BoottimeNS() int64 { return time.Since(processEpoch).Nanoseconds() }
