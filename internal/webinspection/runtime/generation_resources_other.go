//go:build !linux

package runtime

import "github.com/kltngfw/ngfw/internal/inspection/completion"

type GenerationResources struct{}

func ReserveGeneration(string, *WorkerCapacity, ProcessLimits, []ProcessLimits) (*GenerationResources, error) {
	return nil, ErrResource
}
func (*GenerationResources) Path() string { return "" }
func (*GenerationResources) Close() error { return ErrResource }

func (*GenerationResources) ParentIdentity() (uint64, uint64, error) { return 0, 0, ErrResource }
func VerifyGenerationGone(string, string, uint64, uint64, completion.PeerIdentity) error {
	return ErrResource
}

func VerifyWebSubtreesIdle(string) error { return ErrResource }
