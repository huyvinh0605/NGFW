package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"sync"
	"syscall"
	"time"

	"github.com/kltngfw/ngfw/internal/config"
	"github.com/kltngfw/ngfw/internal/connectivity"
	"github.com/kltngfw/ngfw/internal/conntrack"
	"github.com/kltngfw/ngfw/internal/dataplane"
	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/engine"
	"github.com/kltngfw/ngfw/internal/engineipc"
	"github.com/kltngfw/ngfw/internal/flow"
	"github.com/kltngfw/ngfw/internal/gateipc"
	"github.com/kltngfw/ngfw/internal/inspection"
	"github.com/kltngfw/ngfw/internal/inspection/eve"
	sensorpkg "github.com/kltngfw/ngfw/internal/inspection/sensor"
	"github.com/kltngfw/ngfw/internal/runtimemetrics"
	"github.com/kltngfw/ngfw/internal/session"
)

// The engine binary is the privileged owner of all Linux M1 dataplane state.
func main() {
	if len(os.Args) > 1 {
		os.Exit(runCommand(os.Args[1:], os.Stdout))
	}
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if runtime.GOOS != "linux" {
		logger.Error("ngfw-engine M1 dataplane requires Linux")
		os.Exit(1)
	}
	stateDir := os.Getenv("NGFW_STATE_DIR")
	if stateDir == "" {
		stateDir = filepath.Join(".", "state")
	}
	initial := config.Defaults()
	if path := os.Getenv("NGFW_CONFIG"); path != "" {
		loaded, loadErr := config.LoadFile(path)
		if loadErr != nil {
			logger.Error("configuration file failed", "error", loadErr)
			os.Exit(1)
		}
		initial = loaded
	}
	m, err := config.NewManager(stateDir, initial)
	if err != nil {
		logger.Error("configuration manager failed", "error", err)
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	stopMetrics, metricsErr := runtimemetrics.Start(ctx, os.Getenv("NGFW_RUNTIME_METRICS_PATH"), func(err error) {
		logger.Warn("runtime metrics export failed", "error", err)
	})
	if metricsErr != nil {
		logger.Error("runtime metrics configuration failed", "error", metricsErr)
		os.Exit(1)
	}
	defer stopMetrics()

	network := dataplane.NewNetworkReconciler(dataplane.NewExecIPCommandRunner(os.Getenv("NGFW_IP_BINARY")))
	nftables := dataplane.NewNftRunner(os.Getenv("NGFW_NFT_BINARY"))
	if err := registerAdmissionDeployment(ctx, nftables, os.Getenv("NGFW_ADMISSION_MANIFEST")); err != nil {
		logger.Error("Admission deployment validation failed", "error", err)
		os.Exit(1)
	}
	forwarding := dataplane.NewSysctlForwarding()
	if err := nftables.ConfigureAdmissionContinuity(filepath.Join(stateDir, "admission-continuity.json")); err != nil {
		logger.Error("Admission continuity initialization failed", "error", err)
		os.Exit(1)
	}
	if err := registerComposedAdmissionDeployment(ctx, nftables, os.Getenv("NGFW_ADMISSION_COMPOSED_MANIFEST"), filepath.Join(stateDir, "dataplane-applied.json")); err != nil {
		logger.Error("composed Admission deployment validation failed", "error", err)
		os.Exit(1)
	}
	controller, err := dataplane.NewController(network, nftables, forwarding, filepath.Join(stateDir, "dataplane-applied.json"))
	if err != nil {
		logger.Error("dataplane controller failed", "error", err)
		os.Exit(1)
	}
	recoveringActivation := controller.RecoveryPending()
	epochAllocator, epochErr := dataplane.NewEpochAllocator(filepath.Join(stateDir, "runtime-epoch.json"))
	if epochErr != nil {
		logger.Error("kernel cache epoch unavailable; M2 will run in safe no-cache mode", "error", epochErr)
	}
	compileOptions := func(desired domain.Config) dataplane.M2CompileOptions {
		zoneSlots := makeZoneSlots(desired)
		epoch := uint16(0)
		if epochAllocator != nil {
			allocated, allocateErr := epochAllocator.Allocate()
			if allocateErr != nil {
				logger.Error("kernel cache epoch exhausted; using full policy path", "error", allocateErr)
			} else {
				epoch = allocated
			}
		}
		return dataplane.M2CompileOptions{Epoch: epoch, ZoneSlots: zoneSlots, CacheEnabled: epoch > 0 && len(zoneSlots) > 0 && len(zoneSlots) <= dataplane.MaxZoneSlots}
	}
	validateInspectionArtifacts := func(desired domain.Config) error {
		if !domain.UsesM3(desired) {
			return nil
		}
		manifestPath, managedRoot := inspectionManifestPaths()
		_, validateErr := sensorpkg.ValidateActivationArtifacts(
			manifestPath,
			managedRoot,
			requestedInspectionModes(desired),
			map[string]struct{}{config.BuiltinM3RulesetID: {}},
		)
		return validateErr
	}
	applyDataplane := func(applyContext context.Context, desired domain.Config, targetGeneration uint64) error {
		options := compileOptions(desired)
		return controller.ApplyRuntimePrepared(applyContext, desired, options, targetGeneration)
	}
	generation := m.Version().Version
	program, programErr := compileStartupProgram(nftables, m.Running(), generation, connectivity.Capabilities{Inspection: true, RequestGate: true, NetworkServices: routingOptIn()})
	if programErr != nil {
		logger.Error("M2 connectivity program failed", "error", programErr)
		os.Exit(1)
	}
	var source conntrack.Source
	ctSource, sourceErr := conntrack.NewLinuxSource(os.Getenv("NGFW_NETWORK_NAMESPACE"))
	if sourceErr != nil {
		logger.Error("conntrack source unavailable; forwarding remains active with degraded session tracking", "error", sourceErr)
	} else {
		source = ctSource
	}
	runtimeLimits := session.DefaultRuntimeLimits()
	if m.Running().MaxSessions > 0 {
		runtimeLimits.MaxSessions = m.Running().MaxSessions
	}
	if m.Running().MaxEventsQueue > 0 {
		runtimeLimits.MaxEventQueue = m.Running().MaxEventsQueue
	}
	runtimeEngine := engine.NewRuntime(source, program, m.Version().Version, runtimeLimits)
	if os.Getenv("NGFW_NETWORK_NAMESPACE") == "" {
		runtimeEngine.SetHostAddressSource(engine.SystemHostAddresses)
	}
	gateService := &engine.GateService{Runtime: runtimeEngine, Scope: flow.Scope{NetworkNamespace: os.Getenv("NGFW_NETWORK_NAMESPACE")}}
	if os.Getenv("NGFW_WEB_AUDIT") == "1" {
		gateService.WebAudit = engine.StartWebAuditLog()
		defer gateService.WebAudit.Close()
	}
	gateService.RunningConfig = func() (domain.Config, uint64) {
		before := m.Version().Version
		value := m.Running()
		if m.Version().Version != before {
			return domain.Config{}, 0
		}
		return value, before
	}
	gateService.InterceptionReady = controller.M4InterceptionReady
	gateService.ActivationArtifacts = controller.M4Artifacts
	controller.ProxyRouting = dataplane.TPROXYRouting{IP: dataplane.NewExecIPCommandRunner(os.Getenv("NGFW_IP_BINARY"))}
	controller.PrepareProxy = gateService.PrepareGateRuntime
	controller.PrepareWeb = gateService.PreparedWebSelector
	gateService.RefreshWebKernel = controller.RefreshM4Readiness
	gateService.WebKernelAcceptance = controller.WebKernelAcceptance
	go controller.MonitorM4Readiness(ctx)
	gateSocket := os.Getenv("NGFW_REQUEST_GATE_SOCKET")
	if gateSocket == "" {
		gateSocket = gateipc.DefaultSocketPath
	}
	gateErrors := make(chan error, 1)
	gateServer := gateipc.NewServer(gateService)
	gateServer.SocketGroup = "ngfw-proxy"
	webGateErrors, webGateErr := startWebGateTransport(ctx, gateService, os.Getenv("NGFW_WEB_GATE_SOCKET"), gateSocket)
	if webGateErr != nil {
		logger.Error("web-gate v2 transport configuration rejected", "error", webGateErr)
	}
	go func() { gateErrors <- gateServer.ServeUnix(ctx, gateSocket) }()
	finalizeActivation := func(finalizeContext context.Context, value domain.Config, generation uint64) error {
		if domain.RequiresWebRuntime(value) {
			return controller.FinalizeActivation(finalizeContext, value, generation)
		}
		if domain.UsesM4(value) && domain.EffectiveWebBackend(value) == domain.WebBackendLegacy {
			if err := gateService.ConfirmGatePreparation(generation); err != nil {
				return err
			}
		}
		if err := controller.FinalizeActivation(finalizeContext, value, generation); err != nil {
			return err
		}
		gateService.CompleteGatePreparation()
		return nil
	}
	service := engine.NewRuntimeServiceAdapter(runtimeEngine, m, nil)
	service.Gate = gateService
	webOwner, webInstallErr := installWebActivation(os.Getenv("NGFW_WEB_DEPLOYMENT_MANIFEST"), stateDir, os.Getenv("NGFW_WEB_GATE_SOCKET"), service)
	if webInstallErr != nil {
		logger.Error("web inspection deployment unavailable", "error", webInstallErr)
	}
	if webOwner != nil {
		defer func() {
			if err := shutdownWebActivation(webOwner); err != nil {
				logger.Error("web inspection cleanup incomplete", "error", err)
			}
		}()
	}

	startupBudget := 60 * time.Second
	if routingOptIn() {
		startupBudget = 180 * time.Second
	}
	startupContext, cancelStartup := context.WithTimeout(ctx, startupBudget)
	routingServices, routingErr := newRoutingServices(startupContext, routingOptIn(), stateDir, m, network, controller, compileOptions, applyDataplane, finalizeActivation)
	if routingErr != nil {
		cancelStartup()
		logger.Error("routing assembly unavailable; owned state was not changed", "error", routingErr)
		os.Exit(1)
	}
	webRecoveredByRouting := false
	rebindWeb := func(ctx context.Context, snap dataplane.ActivationSnapshot) (dataplane.ActivationSnapshot, error) {
		if webOwner == nil || snap.WebArtifacts == nil || snap.Generation != program.Generation {
			return dataplane.ActivationSnapshot{}, domain.ErrWebUnavailable
		}
		if _, err := dataplane.CompileActivationSnapshot(snap); err != nil {
			return dataplane.ActivationSnapshot{}, err
		}
		if err := webOwner.Recover(ctx, m.Running(), program, *snap.WebArtifacts); err != nil {
			return dataplane.ActivationSnapshot{}, err
		}
		fresh, err := controller.RebindWebSnapshot(ctx, snap)
		webRecoveredByRouting = err == nil
		return fresh, err
	}
	if routingServices != nil {
		if routingServices.ha != nil {
			go routingServices.ha.Run(ctx)
			go func() {
				if err := routingServices.ha.monitor.Run(ctx); err != nil && ctx.Err() == nil {
					logger.Error("M5 VRRP observer stopped", "error", err)
				}
			}()
		}
		if err := validateInspectionArtifacts(m.Running()); err != nil {
			cancelStartup()
			logger.Error("M3 artifacts failed before routing recovery", "error", err)
			os.Exit(1)
		}
		if err := routingServices.coordinator.RecoverWithWeb(startupContext, m.Running(), m.Version().Version, rebindWeb); err != nil {
			cancelStartup()
			logger.Error("routing startup recovery required", "error", err)
			for cause, depth := errors.Unwrap(err), 0; cause != nil && depth < 8; cause, depth = errors.Unwrap(cause), depth+1 {
				logger.Error("routing startup recovery cause", "depth", depth, "error", cause)
			}
			os.Exit(1)
		}
	}
	startupGeneration := m.Version().Version
	if err := validateInspectionArtifacts(m.Running()); err != nil {
		cancelStartup()
		logger.Error("running M3 configuration references unavailable or modified inspection artifacts", "error", err)
		os.Exit(1)
	}
	startupApply := applyDataplane
	if routingServices != nil {
		startupApply = routingServices.coordinator.Apply
	}
	// Effective M5 is already reconciled from the exact persisted activation
	// snapshot by outer recovery. Do not replace its epoch with a fresh compile.
	if err := func() error {
		if domain.RequiresWebRuntime(m.Running()) {
			if webRecoveredByRouting {
				return nil
			}
			if webOwner == nil || domain.UsesNetworkServices(m.Running()) {
				return errors.New("web restoration requires the matching routing publication")
			}
			for _, previous := range controller.WebRecoveryCandidates(startupGeneration) {
				if _, e := dataplane.CompileActivationSnapshot(previous); e != nil {
					return e
				}
				if !webOwner.MatchesAccepted(m.Running(), *previous.WebArtifacts) {
					continue
				}
				if e := webOwner.Recover(startupContext, m.Running(), program, *previous.WebArtifacts); e != nil {
					return e
				}
				return controller.RestoreAcceptedWeb(startupContext, previous)
			}
			return domain.ErrWebConflict
		}
		if routingServices != nil && domain.UsesNetworkServices(m.Running()) {
			return nil
		}
		return startupApply(startupContext, m.Running(), startupGeneration)
	}(); err != nil {
		cancelStartup()
		logger.Error("startup dataplane reconciliation failed", "error", err)
		os.Exit(1)
	}
	cancelStartup()
	logger.Info("running configuration reconciled to Linux dataplane", "version", m.Version().Version, "recovered_interrupted_activation", recoveringActivation)
	if err := forwarding.EnsureConntrack(ctx); err != nil {
		logger.Warn("conntrack accounting/events/timestamps unavailable; session metadata may be partial", "error", err)
	}

	// A revoked conntrack set contains kernel IDs whose namespace/boot/start
	// provenance is not encoded in nft's integer set. Clear it once per engine
	// start so an ID reused after restart cannot inherit a stale DROP fence.
	if err := nftables.ClearRevokedSessions(ctx); err != nil {
		logger.Warn("could not clear stale conntrack revoke fences; session revoke safety is degraded", "error", err)
	}
	runtimeEngine.SetGuardEnforcer(dataplane.NewRuntimeGuardManager(nftables))
	if source != nil {
		if err := runtimeEngine.Start(ctx); err != nil {
			logger.Error("conntrack resync failed; forwarding remains active with degraded session tracking", "error", err)
		}
	}
	if domain.UsesM3(m.Running()) || recoveringActivation {
		if err := nftables.ClearInspectionRuntimeState(ctx); err != nil {
			logger.Warn("could not clear stale M3 guards/leases", "error", err)
		}
	}
	var inspectionMu sync.Mutex
	var leaseCancel context.CancelFunc
	var leaseDone chan struct{}
	var activeInspectionLimits domain.InspectionLimits
	var activeInspectionModes uint8
	var inspectionStatusMu sync.RWMutex
	var activeIPSRuntime *engine.InspectionRuntime
	var activeIPSLease *dataplane.IPSLeaseManager
	var ipsRequested bool
	configureInspection := func(value domain.Config) error {
		inspectionMu.Lock()
		defer inspectionMu.Unlock()
		targetIPS := runningUsesIPS(value)
		inspectionStatusMu.Lock()
		ipsRequested = targetIPS
		activeIPSRuntime = nil
		activeIPSLease = nil
		inspectionStatusMu.Unlock()
		if leaseCancel != nil {
			leaseCancel()
			leaseCancel = nil
			if leaseDone != nil {
				select {
				case <-leaseDone:
				case <-time.After(3 * time.Second):
					return errors.New("timed out stopping previous IPS lease manager")
				}
			}
			leaseDone = nil
		}
		current := runtimeEngine.InspectionRuntime()
		if domain.UsesM3(value) || current != nil {
			leaseCtx, cancelLeaseStop := context.WithTimeout(context.Background(), 2*time.Second)
			_ = dataplane.StopIPSLease(leaseCtx, nftables)
			cancelLeaseStop()
		}
		if !domain.UsesM3(value) {
			if current != nil {
				current.Stop()
				runtimeEngine.SetInspectionRuntime(nil)
			}
			return nil
		}
		limits := domain.EffectiveInspectionConfig(value).Limits
		requestedModes := requestedInspectionModes(value)
		modeMask := inspectionModeMask(requestedModes)
		if domain.FlowMLEnabled(value) {
			modeMask |= 4
		}
		if current != nil && (limits != activeInspectionLimits || modeMask != activeInspectionModes) {
			current.Stop()
			runtimeEngine.SetInspectionRuntime(nil)
			// The replacement reducer will re-evaluate current sessions. Retire
			// the previous executor's timeout sets/chains before creating a new
			// owner, so repeated M3/M4 configuration changes cannot leak groups.
			cleanupCtx, cancelCleanup := context.WithTimeout(context.Background(), 10*time.Second)
			cleanupErr := nftables.ClearInspectionRuntimeState(cleanupCtx)
			cancelCleanup()
			if cleanupErr != nil {
				return fmt.Errorf("clear previous inspection runtime guards: %w", cleanupErr)
			}
			current = nil
		}
		if current == nil {
			inspectionSources := loadInspectionSources(logger, stateDir, limits, value)
			current = engine.NewInspectionRuntimeWithScope(runtimeEngine, limits, inspectionSources, flow.Scope{NetworkNamespace: os.Getenv("NGFW_NETWORK_NAMESPACE")})
			current.SetExecutor(dataplane.NewInspectionGuardManager(nftables, 10000))
			runtimeEngine.SetInspectionRuntime(current)
			if err := current.Start(ctx); err != nil {
				logger.Warn("M3 inspection runtime degraded", "error", err)
			}
			for _, active := range runtimeEngine.Store.List() {
				current.OnSessionChanged(active)
			}
			activeInspectionLimits = limits
			activeInspectionModes = modeMask
		}
		if targetIPS {
			var leaseCtx context.Context
			leaseCtx, leaseCancel = context.WithCancel(ctx)
			leaseDone = make(chan struct{})
			lease := dataplane.NewIPSLeaseManager(nftables)
			inspectionStatusMu.Lock()
			activeIPSRuntime = current
			activeIPSLease = lease
			inspectionStatusMu.Unlock()
			go func(active *engine.InspectionRuntime, done chan struct{}) {
				defer close(done)
				lease.Run(leaseCtx, func() bool {
					return active.CaptureLive("ips", time.Now().UTC())
				})
			}(current, leaseDone)
		}
		return nil
	}
	afterInspectionActivation := func(hookCtx context.Context, value domain.Config, generation uint64) error {
		if err := configureInspection(value); err != nil {
			return err
		}
		if domain.RequiresWebRuntime(value) {
			controller.RefreshM4Readiness(hookCtx)
		}
		return gateService.AfterActivateWeb(hookCtx, value, generation)
	}
	startupInspectionErr := afterInspectionActivation(ctx, m.Running(), m.Version().Version)
	if startupInspectionErr != nil {
		logger.Warn("inspection runtime configuration failed", "error", startupInspectionErr)
		if routingServices != nil && domain.UsesNetworkServices(m.Running()) {
			fenceCtx, cancelFence := context.WithTimeout(context.Background(), 10*time.Second)
			fenceErr := routingServices.coordinator.FencePublished(fenceCtx)
			cancelFence()
			logger.Error("routing startup remains fenced until inspection lifecycle recovers", "error", fenceErr)
			os.Exit(1)
		}
	} else {
		finalizeContext, finalizeCancel := context.WithTimeout(context.Background(), 10*time.Second)
		startupFinalize := finalizeActivation
		if routingServices != nil {
			startupFinalize = routingServices.coordinator.Finalize
		}
		if domain.RequiresWebRuntime(m.Running()) && webOwner != nil {
			outer := startupFinalize
			startupFinalize = func(ctx context.Context, c domain.Config, g uint64) error {
				if e := gateService.FinalizeWebGeneration(ctx, c, g, stateDir, outer); e != nil {
					return e
				}
				return webOwner.Finish(c, g)
			}
		}
		if finalizeErr := startupFinalize(finalizeContext, m.Running(), m.Version().Version); finalizeErr != nil {
			logger.Warn("startup activation journal remains pending", "error", finalizeErr)
		}
		finalizeCancel()
	}
	defer func() {
		inspectionMu.Lock()
		if leaseCancel != nil {
			leaseCancel()
			if leaseDone != nil {
				select {
				case <-leaseDone:
				case <-time.After(3 * time.Second):
					logger.Warn("timed out stopping IPS lease manager")
				}
			}
		}
		if current := runtimeEngine.InspectionRuntime(); current != nil {
			current.Stop()
		}
		inspectionMu.Unlock()
	}()

	if _, registered := nftables.AdmissionReservation(); registered {
		if err := service.InstallAdmissionRuntime(controller, nftables); err != nil {
			logger.Error("Admission runtime installation failed", "error", err)
			os.Exit(1)
		}
		go service.RunAdmission(ctx)
	}

	service.CacheOptions = controller.CurrentM2CacheOptions
	service.ApplyGeneration = func(ctx context.Context, desired domain.Config, generation uint64) error {
		err := applyDataplane(ctx, desired, generation)
		if err != nil {
			gateService.CompleteGatePreparation()
		}
		return err
	}
	service.FinalizeActivation = finalizeActivation
	service.BeforeActivate = func(_ context.Context, desired domain.Config, _ uint64) error {
		return validateInspectionArtifacts(desired)
	}
	service.InspectionQueueStatus = func() domain.InspectionQueueStatus {
		inspectionStatusMu.RLock()
		requested, active, lease := ipsRequested, activeIPSRuntime, activeIPSLease
		inspectionStatusMu.RUnlock()
		result := domain.InspectionQueueStatus{Requested: requested}
		if active != nil {
			result.Configured = active.HasSource("ips")
			result.CaptureLive = active.CaptureLive("ips", time.Now().UTC())
		}
		if lease != nil {
			state := lease.State()
			result.LeaseActive = state.Active
			result.LastRenewal = state.LastRenewal
			result.LastError = state.LastError
		}
		return result
	}
	service.AfterActivate = afterInspectionActivation
	if routingServices != nil {
		service.NetworkServices = routingServices.reads
		if err := service.InstallRoutingCoordinator(routingServices.coordinator); err != nil {
			logger.Error("routing service installation failed", "error", err)
			os.Exit(1)
		}
		go routingServices.coordinator.RunRoutingStatus(ctx, routingServices.reads.Cache)
		go routingServices.coordinator.RunRoutingReconcile(ctx)
		go monitorNetwork(ctx, controller, logger, func(ctx context.Context) (bool, error) {
			return routingServices.coordinator.MaintainNetwork(ctx, controller.MaintainNetwork)
		})
	} else {
		go monitorNetwork(ctx, controller, logger)
	}
	ipcServer := engineipc.NewRuntimeServer(engineipc.DefaultSocketPath(stateDir), service)
	ipcErrors := make(chan error, 1)
	go func() { ipcErrors <- ipcServer.Serve(ctx) }()
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	logger.Info("ngfw engine started", "ipc_socket", ipcServer.SocketPath)
	for {
		select {
		case <-ctx.Done():
			logger.Info("ngfw engine stopped")
			return
		case serveErr := <-ipcErrors:
			if serveErr != nil {
				logger.Error("engine IPC server stopped", "error", serveErr)
				os.Exit(1)
			}
			return
		case gateErr := <-gateErrors:
			if gateErr != nil {
				logger.Error("request-gate IPC degraded; M1/M2 forwarding remains active", "error", gateErr)
			} else if ctx.Err() == nil {
				logger.Error("request-gate IPC stopped unexpectedly; M1/M2 forwarding remains active")
			}
			gateErrors = nil
		case webErr := <-webGateErrors:
			if ctx.Err() == nil {
				logger.Error("web-gate v2 transport unavailable", "error", webErr)
			}
			webGateErrors = nil
		case now := <-ticker.C:
			runtimeEngine.SweepBlocks(now)
		}
	}
}

func inspectionModeMask(modes map[domain.InspectionMode]bool) uint8 {
	var result uint8
	if modes[domain.InspectionModeIDS] {
		result |= 1
	}
	if modes[domain.InspectionModeIPS] {
		result |= 2
	}
	return result
}

func runningUsesIPS(value domain.Config) bool {
	return requestedInspectionModes(value)[domain.InspectionModeIPS]
}

func requestedInspectionModes(value domain.Config) map[domain.InspectionMode]bool {
	result := map[domain.InspectionMode]bool{}
	if !domain.UsesM3(value) {
		return result
	}
	profiles := make(map[string]domain.InspectionMode, len(value.Profiles))
	for _, profile := range value.Profiles {
		if profile.Inspection != nil {
			profiles[profile.ID] = profile.Inspection.Mode
		}
	}
	for _, policy := range value.Policies {
		if !policy.Enabled {
			continue
		}
		if mode := profiles[policy.SecurityProfileID]; mode == domain.InspectionModeIDS || mode == domain.InspectionModeIPS {
			result[mode] = true
		}
	}
	return result
}

func loadInspectionSources(logger *slog.Logger, stateDir string, limits domain.InspectionLimits, running domain.Config) []inspection.EventSource {
	manifestPath, root := inspectionManifestPaths()
	manifest, err := sensorpkg.LoadManifest(manifestPath, root)
	if err != nil {
		logger.Warn("inspection manifest unavailable; M3 metadata is degraded", "path", manifestPath, "error", err)
		return nil
	}
	sources := make([]inspection.EventSource, 0, len(manifest.Sensors))
	requestedModes := requestedInspectionModes(running)
	for _, definition := range manifest.Sensors {
		if !requestedModes[definition.Mode] {
			continue
		}
		position := inspection.SourcePosition{SensorID: definition.ID, SensorEpoch: definition.Epoch, SensorConfigHash: definition.ConfigHash, RulesetID: definition.RulesetID, Mode: definition.Mode}
		checkpoint := eve.FileCheckpointStore{Path: filepath.Join(stateDir, "inspection-"+definition.ID+".checkpoint.json")}
		reader := eve.NewReader(definition.EVEPath, position, checkpoint)
		reader.LineBytes = limits.WithDefaults().EVELineBytes
		reader.NormalizedBytes = limits.WithDefaults().NormalizedEventBytes
		reader.EpochPath = definition.EpochPath
		reader.DiscoverySIDs = map[uint32]struct{}{}
		for _, sid := range definition.DiscoverySIDs {
			reader.DiscoverySIDs[sid] = struct{}{}
		}
		sources = append(sources, sensorpkg.NewMonitoredSource(definition.ID, reader, definition.ControlSocket))
	}
	if domain.FlowMLEnabled(running) {
		checkpoint := eve.FileCheckpointStore{Path: filepath.Join(stateDir, "inspection-ml.checkpoint.json")}
		sources = append(sources, sensorpkg.NewFlowMLSource(filepath.Join(root, "ml", "events.json"), checkpoint))
	}
	return sources
}

func inspectionManifestPaths() (string, string) {
	manifestPath := os.Getenv("NGFW_INSPECTION_MANIFEST")
	if manifestPath == "" {
		manifestPath = "/etc/ngfw/inspection/manifest.json"
	}
	root := os.Getenv("NGFW_INSPECTION_ROOT")
	if root == "" {
		root = "/var/lib/ngfw/inspection"
	}
	return manifestPath, root
}

func makeZoneSlots(config domain.Config) map[string]uint8 {
	ids := make([]string, 0, len(config.Zones))
	for _, zone := range config.Zones {
		ids = append(ids, zone.ID)
	}
	sort.Strings(ids)
	slots := make(map[string]uint8, len(ids))
	for index, id := range ids {
		if index >= dataplane.MaxZoneSlots {
			break
		}
		slots[id] = uint8(index + 1)
	}
	return slots
}
