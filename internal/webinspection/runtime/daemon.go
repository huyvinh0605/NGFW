package runtime

import "net"

// DaemonLaunchConfig is local deployment input, never management JSON. The
// capacity is the Engine's shared active+staged budget for daemon processes;
// reservation of Squid/native ceilings remains the activation owner's job.
// Listener ownership remains with the caller, including inode/path cleanup.
type DaemonLaunchConfig struct {
	Binary, SHA256, CgroupParent string
	Resources                    ProcessLimits
	Capacity                     *WorkerCapacity
	Bridge                       *net.UnixListener
	ICAP                         *net.TCPListener
}

type DaemonExit struct {
	ExitCode int
	Forced   bool
}
