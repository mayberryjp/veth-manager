package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"
)

const defaultDockerMaintenance = "/var/lib/veth-manager/docker-maintenance"
const restartLabel = "veth-manager.restart"

func checkDockerMaintenance(path string) error {
	_, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("check Docker maintenance hold: %w", err)
	}
	return fmt.Errorf("Docker maintenance hold active at %s; container starts deferred", path)
}

type stoppedObservation struct {
	name       string
	finishedAt string
	since      time.Time
	nextTry    time.Time
	backoff    time.Duration
}

type containerRecovery struct {
	maintenancePath string
	stopped         map[string]stoppedObservation
}

func recoveryEligible(c container) bool {
	return !c.State.Running && !c.State.Restarting && !c.State.Dead &&
		c.State.Status == "exited" && c.Config.Labels[restartLabel] != "false"
}

func (r *containerRecovery) run(ctx context.Context, docker dockerStartupAPI, settings dockerConfig, now time.Time, dryRun bool, log *slog.Logger) error {
	if !settings.RestartStoppedContainers || len(settings.order) == 0 {
		return nil
	}
	if err := checkDockerMaintenance(r.maintenancePath); err != nil {
		r.stopped = nil
		return err
	}
	plan, err := planContainerStartup(ctx, docker, settings.order)
	if err != nil {
		return fmt.Errorf("recovery inventory: %w", err)
	}
	if r.stopped == nil {
		r.stopped = make(map[string]stoppedObservation)
	}
	present := make(map[string]bool, len(plan))
	var problems []error
	for _, target := range plan {
		present[target.ID] = true
		current, err := docker.inspect(ctx, target.ID)
		if err != nil {
			delete(r.stopped, target.ID)
			problems = append(problems, fmt.Errorf("recovery inspect %s: %w", target.Name, err))
			continue
		}
		if current.ID != target.ID || strings.TrimPrefix(current.Name, "/") != target.Name || !recoveryEligible(current) {
			delete(r.stopped, target.ID)
			continue
		}
		observation, known := r.stopped[target.ID]
		if !known || observation.name != target.Name || observation.finishedAt != current.State.FinishedAt {
			r.stopped[target.ID] = stoppedObservation{name: target.Name, finishedAt: current.State.FinishedAt, since: now}
			log.Info("stopped container recovery deferred for grace period", "container", target.Name,
				"container_id", target.ID, "grace_period", settings.RestartGracePeriod)
			continue
		}
		if now.Sub(observation.since) < settings.restartGrace || now.Before(observation.nextTry) {
			continue
		}
		// Recheck identity and stop generation after inventory, immediately before mutation.
		current, err = docker.inspect(ctx, target.ID)
		if err != nil {
			delete(r.stopped, target.ID)
			problems = append(problems, fmt.Errorf("recovery recheck %s: %w", target.Name, err))
			continue
		}
		if current.ID != target.ID || strings.TrimPrefix(current.Name, "/") != target.Name ||
			current.State.FinishedAt != observation.finishedAt || !recoveryEligible(current) {
			delete(r.stopped, target.ID)
			continue
		}
		if err := checkComposeContainerStart(ctx, docker, current); err != nil {
			delete(r.stopped, target.ID)
			problems = append(problems, fmt.Errorf("recover container %s: %w", target.Name, err))
			continue
		}
		if err := checkDockerMaintenance(r.maintenancePath); err != nil {
			r.stopped = nil
			return errors.Join(append(problems, err)...)
		}
		if dryRun {
			log.Info("would start stopped container", "container", target.Name, "container_id", target.ID, "reason", "recovery grace elapsed")
			continue
		}
		log.Info("starting stopped container", "container", target.Name, "container_id", target.ID, "reason", "recovery grace elapsed")
		if err := docker.start(ctx, target.ID); err != nil {
			if observation.backoff == 0 {
				observation.backoff = 30 * time.Second
			} else {
				observation.backoff = min(2*observation.backoff, 30*time.Minute)
			}
			observation.nextTry = now.Add(observation.backoff)
			r.stopped[target.ID] = observation
			log.Error("stopped container start failed; backing off", "container", target.Name,
				"container_id", target.ID, "retry_after", observation.backoff.String(), "error", err)
			problems = append(problems, fmt.Errorf("recover container %s: %w", target.Name, err))
			continue
		}
		delete(r.stopped, target.ID)
		log.Info("started stopped container", "container", target.Name, "container_id", target.ID, "reason", "recovery grace elapsed")
	}
	for id := range r.stopped {
		if !present[id] {
			delete(r.stopped, id)
		}
	}
	return errors.Join(problems...)
}
