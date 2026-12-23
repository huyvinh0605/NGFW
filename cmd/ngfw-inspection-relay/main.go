// Experimental inspection sink. It has no upstream dialing or routing code.
package main

import (
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"time"

	"github.com/kltngfw/ngfw/internal/inspection/receiver"
)

func main() {
	endpoint := flag.String("listen", "127.77.0.1:19081", "loopback inspection sink")
	flag.Parse()
	addr, err := netip.ParseAddrPort(*endpoint)
	if err != nil || !addr.Addr().IsLoopback() || addr.Port() == 0 {
		fmt.Fprintln(os.Stderr, "loopback endpoint required")
		os.Exit(2)
	}
	listener, err := net.Listen("tcp", *endpoint)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	config := receiver.Config{MaxConnections: 32, MaxBodyBytes: 4 << 20, Timeout: 5 * time.Second}
	server, err := receiver.New(config)
	if err != nil {
		listener.Close()
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	limited, err := receiver.LimitListener(listener, config.MaxConnections)
	if err != nil {
		listener.Close()
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err = server.Serve(limited); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
