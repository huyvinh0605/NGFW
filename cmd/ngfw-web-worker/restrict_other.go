//go:build !linux || !amd64

package main

import "github.com/kltngfw/ngfw/internal/webinspection/waf"

func restrictWorker() error { return waf.ErrUnavailable }
