//go:build !linux

package runtime

import "os/exec"

type ResourceGroup struct{}

func NewResourceGroup(string, string, ProcessLimits) (*ResourceGroup, error) { return nil, ErrResource }
func (*ResourceGroup) Start(*exec.Cmd) error                                 { return ErrResource }
func (*ResourceGroup) Usage() (ProcessUsage, error)                          { return ProcessUsage{}, ErrResource }
func (*ResourceGroup) Kill() error                                           { return ErrResource }
func (*ResourceGroup) Close() error                                          { return ErrResource }
