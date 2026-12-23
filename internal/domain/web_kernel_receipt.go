package domain

import "net/netip"

type WebKernelReceipt struct {
	EngineInstanceID, RuntimeEpoch, PreparationID, DescriptorDigest, BundleDigest string
	Generation, NamespaceInode                                                    uint64
	HTTPListener, HTTPSListener                                                   netip.AddrPort
}
