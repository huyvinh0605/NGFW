package domain

// Conntrack label bit 127 is reserved for managed proxy upstream transports.
// Labels are separate from M2 cache marks. This metadata never grants access.
const ProxyUpstreamLabel = "127"
