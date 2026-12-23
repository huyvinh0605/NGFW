//go:build !linux

package runtime

import "context"

type SquidPreparation struct{}

func PrepareSquidHTTP(context.Context, SquidPreparationConfig) (*SquidPreparation, error) {
	return nil, ErrResource
}
func (*SquidPreparation) Verify(context.Context) (SquidParseReceipt, error) {
	return SquidParseReceipt{}, ErrResource
}
func (*SquidPreparation) Close(context.Context) error { return ErrResource }
func (*SquidPreparation) Start(context.Context, SquidStartConfig) (SquidChildReceipt, error) {
	return SquidChildReceipt{}, ErrResource
}
func (*SquidPreparation) Probe(context.Context) (SquidChildReceipt, error) {
	return SquidChildReceipt{}, ErrResource
}
