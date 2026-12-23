package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"
)

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := run(ctx); err != nil {
		// No bootstrap data, paths, request content or credentials in stderr.
		fmt.Fprintln(os.Stderr, "WEB_SUPERVISOR_STOPPED")
		os.Exit(1)
	}
}
