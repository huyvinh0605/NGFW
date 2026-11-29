package domain

const (
	NetworkConfigMutationTimeoutMS uint32 = 190000
	NetworkLimitWANFailoverOnly           = "wan_failover_only"
)

// NetworkServicesMutationSupported describes compiled transaction support, not
// installed daemon availability. Preflight still owns availability verification.
func NetworkServicesMutationSupported(c NetworkServicesCapabilities, n *NetworkServicesConfig) bool {
	if ValidateNetworkServicesCapabilities(c) != nil || len(c.Supported) == 0 || c.ConfigMutationTimeoutMS != NetworkConfigMutationTimeoutMS {
		return false
	}
	return NetworkServicesConfigSupported(c, n)
}

// NetworkServicesConfigSupported is also checked by the owning engine before
// applying or recovering a configuration.
func NetworkServicesConfigSupported(c NetworkServicesCapabilities, n *NetworkServicesConfig) bool {
	if n == nil {
		return true
	}
	if n.Schema != NetworkServicesSchema {
		return false
	}
	supported := map[string]bool{}
	for _, feature := range c.Supported {
		supported[feature] = true
	}
	failoverOnly := c.Limits[NetworkLimitWANFailoverOnly] == 1
	wanSupported := n.WAN == nil || (supported["wan"] && (!failoverOnly || n.WAN.Mode == "" || n.WAN.Mode == "FRR_FAILOVER"))
	return (n.Routing == nil || supported["routing"]) && wanSupported && (n.LoadBalancer == nil || supported["load-balancer"]) && (n.HA == nil || supported["ha"])
}
