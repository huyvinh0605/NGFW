//go:build !linux

package main

import (
	"context"
	webruntime "github.com/kltngfw/ngfw/internal/webinspection/runtime"
)

func run(context.Context) error { return webruntime.ErrResource }
