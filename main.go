package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"
	"time"

	"veth-manager/internal/firewall"
	"veth-manager/internal/flow"
)

func writeSnapshot(path string, result snapshot) error {
	return writeJSONAtomic(path, result, 0644)
}

func writeJSONAtomic(path string, result interface{}, mode os.FileMode) error {
	data, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	f, err := os.CreateTemp(filepath.Dir(path), ".veth-manager-*")
	if err != nil {
		return err
	}
	name := f.Name()
	defer os.Remove(name)
	if err := f.Chmod(mode); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	if err := run(log); err != nil {
		log.Error("veth-manager stopped", "error", err)
		os.Exit(1)
	}
}

func logEndpoints(log *slog.Logger, mappings []mapping, previousSkipped map[mapping]struct{}) map[mapping]struct{} {
	skipped := make(map[mapping]struct{})
	for _, m := range mappings {
		if m.Status == "skipped" || m.Status == "monitored" {
			skipped[m] = struct{}{}
			if _, seen := previousSkipped[m]; seen {
				continue
			}
		}
		if m.Status == "applied" || m.Status == "would-change" || m.Status == "skipped" || m.Status == "monitored" || m.VNStatStatus == "applied" || m.VNStatStatus == "would-change" {
			log.Info("endpoint", "container", m.Container, "network", m.Network, "interface", m.Interface,
				"namespace", m.Namespace, "requested_name", m.RequestedName, "status", m.Status, "detail", m.Error,
				"naming_warning", m.NamingWarning, "vnstat_status", m.VNStatStatus, "vnstat_error", m.VNStatError)
		}
	}
	return skipped
}

func logScanError(log *slog.Logger, err, previous error) error {
	if err != nil && (previous == nil || err.Error() != previous.Error()) {
		log.Error("scan failed; daemon will retry", "error", err)
	}
	return err
}

func logCleanupScan(log *slog.Logger, result cleanupResult, dryRun bool) {
	if result.Candidates == 0 && result.Eligible == 0 && len(result.Deleted) == 0 && len(result.Planned) == 0 {
		return
	}
	log.Info("orphan DHCP cleanup scan", "candidates", result.Candidates,
		"eligible", result.Eligible, "deleted", len(result.Deleted), "dry_run", dryRun)
}

func logCleanupError(log *slog.Logger, err, previous error) error {
	if err != nil && (previous == nil || err.Error() != previous.Error()) {
		if errors.Is(err, errCleanupDiscoveryChanged) {
			log.Info("orphan DHCP cleanup deferred; Docker inventory changed and observations reset")
		} else {
			log.Error("orphan DHCP cleanup failed; observations reset and daemon will retry", "error", err)
		}
	}
	return err
}

func monitoredInterfaces(mappings []mapping) []flow.Interface {
	var interfaces []flow.Interface
	for _, m := range mappings {
		if m.Namespace != "host" || m.IfIndex <= 0 ||
			(m.Status != "applied" && m.Status != "unchanged" && m.Status != "monitored") {
			continue
		}
		interfaces = append(interfaces, flow.Interface{Index: m.IfIndex, Name: m.Interface,
			Identity: m.ContainerID + "/" + m.NetworkID, IPv4: m.IPv4, IPv6: m.IPv6})
	}
	return interfaces
}

func run(log *slog.Logger) (runErr error) {
	if len(os.Args) != 1 {
		return fmt.Errorf("command-line arguments are no longer supported; configure manager.yaml and its sibling YAML files")
	}
	managerPath, explicit := os.LookupEnv("VETH_MANAGER_CONFIG")
	if !explicit {
		managerPath = defaultManagerConfig
	}
	settings, err := loadManagerConfig(managerPath, explicit)
	if err != nil {
		return err
	}
	configDir := filepath.Dir(managerPath)
	once := settings.Operation == "once"
	dryRun := settings.DryRun
	mode := settings.Renaming.Mode
	firewallPath := filepath.Join(configDir, "firewall.yaml")
	var firewallSettings firewall.Config
	if _, err := os.Stat(firewallPath); !errors.Is(err, os.ErrNotExist) {
		firewallSettings, err = firewall.LoadConfig(firewallPath)
		if err != nil {
			return err
		}
	}
	if settings.Operation == "propose-rules" {
		path := settings.RuleAnalysis.Log
		if path == "" {
			path = firewallSettings.DropLog
		}
		if path == "" {
			return fmt.Errorf("propose-rules requires rule_analysis.log or firewall.yaml drop_log")
		}
		return proposeRules(os.Stdout, path, settings.RuleAnalysis.Since, settings.RuleAnalysis.Sort, time.Now())
	}
	if settings.Operation == "sando-sync" || settings.Operation == "sando-dump" {
		var data []byte
		var err error
		if settings.Operation == "sando-sync" {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			data, err = firewall.Sync(ctx, firewallSettings, &http.Client{Timeout: 30 * time.Second,
				CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }})
		} else {
			if firewallSettings.SandoRules == "" {
				return fmt.Errorf("sando_rules is required for dump")
			}
			data, err = os.ReadFile(firewallSettings.SandoRules)
		}
		if err != nil {
			return err
		}
		_, err = os.Stdout.Write(data)
		return err
	}
	if settings.OrphanCleanup.Enabled && once {
		return fmt.Errorf("orphan_cleanup requires daemon mode for repeated observation; cannot use once")
	}
	dockerPath := filepath.Join(configDir, "docker.yaml")
	dockerSettings, err := loadDockerConfig(dockerPath, false)
	if err != nil {
		return err
	}
	if dockerSettings.ControlContainerStartOrder && once {
		return fmt.Errorf("control_container_start_order requires daemon mode; cannot use once")
	}
	docker, err := newDockerEndpoint(dockerSettings.Endpoint)
	if err != nil {
		return err
	}
	githubSettings, err := loadGitHubConfig(filepath.Join(configDir, "github.yaml"), false)
	if err != nil {
		return err
	}
	if githubSettings.Enabled && once {
		return fmt.Errorf("GitHub redeployment requires daemon mode; cannot use once")
	}
	var monitoringConfig flow.Config
	ipfixPath := filepath.Join(configDir, "ipfix.yaml")
	if _, err := os.Stat(ipfixPath); !errors.Is(err, os.ErrNotExist) {
		monitoringConfig, err = flow.LoadConfig(ipfixPath)
		if err != nil {
			return err
		}
	}
	if monitoringConfig.Enabled && (once || dryRun) {
		return fmt.Errorf("enabled IPFIX requires daemon operation without dry_run")
	}
	var firewallPolicy *firewall.Policy
	if firewallSettings.Enabled {
		if !monitoringConfig.Enabled || once || dryRun {
			return fmt.Errorf("enabled firewall requires enabled IPFIX in daemon mode")
		}
		var err error
		firewallPolicy, err = firewall.LoadPolicy(firewallSettings)
		if err != nil {
			return err
		}
	}
	if runtime.GOOS != "linux" {
		return fmt.Errorf("this daemon must run directly on a Linux Docker host")
	}
	if !dryRun {
		lock, err := net.Listen("unix", "@veth-manager-interface-owner")
		if err != nil {
			return fmt.Errorf("another interface manager instance may be running: %w", err)
		}
		defer lock.Close()
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	var monitoring *flow.Service
	var flowTicks <-chan time.Time
	if monitoringConfig.Enabled {
		var err error
		monitoring, err = flow.New(ctx, monitoringConfig, log)
		if err != nil {
			return err
		}
		defer func() { runErr = errors.Join(runErr, monitoring.Close()) }()
		if firewallPolicy != nil {
			if err := monitoring.EnableFirewall(firewallPolicy); err != nil {
				return err
			}
			log.Info("eBPF firewall enabled", "rules", len(firewallPolicy.Rules),
				"audit_mode", firewallSettings.AuditMode,
				"enforcement_direction", firewallSettings.EnforcementDirection,
				"sando_assignment", firewallSettings.SandoAssignment,
				"permit_all_icmp", firewallSettings.PermitAllICMP, "drop_log", firewallSettings.DropLog,
				"drop_http_url", firewallSettings.DropHTTPURL)
		}
		ticker := time.NewTicker(monitoring.PollInterval())
		defer ticker.Stop()
		flowTicks = ticker.C
		log.Info("eBPF IPFIX monitoring enabled", "collector", monitoringConfig.Collector,
			"observation_domain_id", monitoringConfig.ObservationDomainID,
			"sampling_rate", monitoringConfig.SamplingRate, "capture_filter", monitoringConfig.CaptureFilter)
	}
	log.Info("manager settings", "config", managerPath, "renaming_enabled", settings.Renaming.Enabled,
		"static_fdb_enabled", settings.StaticFDB.Enabled, "orphan_cleanup_enabled", settings.OrphanCleanup.Enabled)
	if settings.Renaming.Enabled && mode == "primary-repair" && !dryRun {
		log.Warn("controlled primary repair enabled; verified managed host veths may be briefly taken DOWN and restored UP")
	}
	log.Info("Docker settings", "config", dockerPath, "endpoint", dockerSettings.Endpoint,
		"control_container_start_order", dockerSettings.ControlContainerStartOrder,
		"restart_stopped_containers", dockerSettings.RestartStoppedContainers,
		"restart_grace_period", dockerSettings.RestartGracePeriod, "maintenance_hold", defaultDockerMaintenance,
		"start_order", dockerSettings.order, "dry_run", dryRun)
	links := nativeLinks{}
	r := reconciler{docker: docker, links: links, mode: mode, dryRun: dryRun, disableRenaming: !settings.Renaming.Enabled,
		staticFDB: settings.StaticFDB.Enabled, fdb: &staticFDBManager{backend: links, path: defaultFDBState, bootID: staticFDBBootID}}
	if settings.VNStat.Enabled {
		program := settings.VNStat.Executable
		if program == "auto" {
			program = "vnstat"
		}
		path, err := exec.LookPath(program)
		if err != nil && settings.VNStat.Executable != "auto" {
			return fmt.Errorf("vnStat executable is required: %w", err)
		}
		if err == nil {
			r.vnstat = &vnstatClient{path: path, exec: command}
			log.Info("vnStat reconciliation enabled", "executable", path)
		} else {
			log.Info("vnStat not installed; monitoring reconciliation disabled")
		}
	}
	var skipped map[mapping]struct{}
	reconcile := func() error {
		result, scanErr := r.run(ctx)
		// A top-level discovery failure must not overwrite the last useful snapshot.
		if scanErr != nil && len(result.Mappings) == 0 {
			return scanErr
		}
		skipped = logEndpoints(log, result.Mappings, skipped)
		var outputErr error
		if monitoring != nil {
			outputErr = monitoring.Sync(monitoredInterfaces(result.Mappings))
		}
		if settings.MappingFile != "" {
			outputErr = errors.Join(outputErr, writeSnapshot(settings.MappingFile, result))
		}
		if once {
			outputErr = errors.Join(outputErr, json.NewEncoder(os.Stdout).Encode(result))
		}
		return errors.Join(scanErr, outputErr)
	}
	if once {
		return reconcile()
	}
	changes := make(chan struct{}, 1)
	session, err := newDockerSession()
	if err != nil {
		return err
	}
	starter := containerStarter{statePath: defaultDockerStartupState, invocation: session.current}
	recovery := containerRecovery{maintenancePath: defaultDockerMaintenance}
	docker.session = session
	go docker.watch(ctx, changes, log)
	var cleaner *orphanCleaner
	var cleanupTicks <-chan time.Time
	var previousCleanupError error
	revalidateCleanup := func() {
		previousCleanupError = logCleanupError(log, cleaner.revalidate(ctx), previousCleanupError)
	}
	cleanup := func() {
		result, err := cleaner.run(ctx, time.Now(), func(pair dhcpPair) {
			log.Info("deleted orphan DHCP veth pair", "interface", pair.BridgeEnd.Name,
				"peer", pair.Peer.Name, "bridge", pair.BridgeEnd.Master, "network_id", pair.NetworkID,
				"ifindex", pair.BridgeEnd.Index, "peer_ifindex", pair.Peer.Index)
		})
		if err == nil {
			for _, pair := range result.Planned {
				log.Info("would delete orphan DHCP veth pair", "interface", pair.BridgeEnd.Name,
					"peer", pair.Peer.Name, "bridge", pair.BridgeEnd.Master, "network_id", pair.NetworkID)
			}
			logCleanupScan(log, result, dryRun)
		}
		previousCleanupError = logCleanupError(log, err, previousCleanupError)
	}
	if settings.OrphanCleanup.Enabled {
		cleaner = &orphanCleaner{docker: docker, links: links, minAge: settings.OrphanCleanup.minAge, dryRun: dryRun}
		cleanupTicker := time.NewTicker(settings.OrphanCleanup.interval)
		defer cleanupTicker.Stop()
		cleanupTicks = cleanupTicker.C
		log.Info("automatic orphan DHCP cleanup enabled", "interval", settings.OrphanCleanup.Interval,
			"min_age", settings.OrphanCleanup.MinAge)
		cleanup()
	}
	var previousError error
	var previousStartupError error
	var previousRecoveryError error
	var lifecycle sync.Mutex
	scan := func() {
		if lifecycle.TryLock() {
			var startupErr error
			if dockerSettings.ControlContainerStartOrder {
				err := starter.run(ctx, docker, dockerSettings, dryRun, log)
				startupErr = err
				if err != nil && (previousStartupError == nil || err.Error() != previousStartupError.Error()) {
					log.Error("container startup sequence failed; later starts skipped and daemon will retry", "error", err)
				}
				previousStartupError = err
			}
			if startupErr == nil {
				err := recovery.run(ctx, docker, dockerSettings, time.Now(), dryRun, log)
				if err != nil && (previousRecoveryError == nil || err.Error() != previousRecoveryError.Error()) {
					log.Error("container recovery deferred; daemon will retry", "error", err)
				}
				previousRecoveryError = err
			} else {
				recovery.stopped = nil
			}
			lifecycle.Unlock()
		}
		previousError = logScanError(log, reconcile(), previousError)
	}
	scan()
	if githubSettings.Enabled {
		deployer, err := newGitHubDeployer(githubSettings, dockerSettings.Endpoint, log)
		if err != nil {
			return err
		}
		githubCtx, stop := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() {
			defer close(done)
			ticker := time.NewTicker(githubSettings.interval)
			defer ticker.Stop()
			for {
				lifecycle.Lock()
				err := checkDockerMaintenance(defaultDockerMaintenance)
				if err == nil {
					err = deployer.run(githubCtx, dryRun)
				}
				lifecycle.Unlock()
				if githubCtx.Err() != nil {
					return
				}
				if err != nil {
					log.Error("GitHub Compose check failed; deployment remains pending for retry", "error", err)
				}
				select {
				case <-githubCtx.Done():
					return
				case <-ticker.C:
				}
			}
		}()
		defer func() {
			stop()
			<-done
		}()
		log.Info("GitHub Compose redeployment enabled", "check_interval", githubSettings.interval.String())
	}
	ticker := time.NewTicker(settings.interval)
	defer ticker.Stop()
	var sandoResults <-chan sandoResult
	if firewallSettings.SandoPoll {
		pollInterval, err := time.ParseDuration(firewallSettings.SandoPollInterval)
		if err != nil {
			return err
		}
		var stop func()
		sandoResults, stop = startSandoPolling(ctx, firewallSettings, &http.Client{Timeout: 30 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, pollInterval)
		defer stop()
		log.Info("Sando policy polling enabled", "interval", pollInterval.String())
	}
	var previousFlowError error
	var previousSandoError error
	for {
		select {
		case <-ctx.Done():
			return nil
		case result := <-sandoResults:
			err := result.err
			if err == nil {
				var updated int
				updated, err = monitoring.ReloadFirewall(result.update.Policy, result.update.Save)
				if updated > 0 {
					log.Info("Sando policy applied", "updated_veths", updated)
				}
			}
			if err != nil && (previousSandoError == nil || err.Error() != previousSandoError.Error()) {
				log.Error("Sando policy update failed; daemon will retry", "error", err)
			} else if err == nil && previousSandoError != nil {
				log.Info("Sando policy polling recovered")
			}
			previousSandoError = err
			continue
		case <-flowTicks:
			err := monitoring.Poll()
			if err != nil && (previousFlowError == nil || err.Error() != previousFlowError.Error()) {
				log.Error("IPFIX/firewall monitoring reported an error", "error", err)
			}
			previousFlowError = err
			continue
		case <-cleanupTicks:
			if len(changes) > 0 {
				revalidateCleanup()
			}
			cleanup()
			continue
		case <-ticker.C:
		case <-changes:
			if cleaner != nil {
				revalidateCleanup()
			}
			// Coalesce bursts from starts and network attachments.
			timer := time.NewTimer(300 * time.Millisecond)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil
			case <-timer.C:
			}
		}
		scan()
	}
}
