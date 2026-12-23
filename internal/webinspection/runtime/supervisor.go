package runtime

// SupervisorConfig is local bootstrap metadata. Native/authorization fields in
// Services are supplied by the owner, never an incoming control or HTTP frame.
// This initial composition owns one Squid peer; native workers remain pooled.
type SupervisorConfig struct {
	Control                ControlPreparation
	Squid                  SquidPreparationConfig
	Start                  SquidStartConfig
	Native                 []WorkerLaunchConfig
	NativeWorkers, Pending int
	Services               RequestServicesConfig
}
