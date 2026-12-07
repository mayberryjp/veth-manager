package main

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func recoveryFixture(t *testing.T) (*containerRecovery, *startupDocker, dockerConfig) {
	t.Helper()
	d := startupFixture()
	for id, c := range d.containersByID {
		c.State.Status = "exited"
		c.State.FinishedAt = "2026-12-01T00:00:00Z"
		d.containersByID[id] = c
	}
	return &containerRecovery{maintenancePath: filepath.Join(t.TempDir(), "docker-maintenance")},
		d, dockerConfig{RestartStoppedContainers: true, RestartGracePeriod: "60m", restartGrace: time.Hour, order: []string{"alpha"}}
}

func TestRecoveryGraceAndLogging(t *testing.T) {
	r, d, settings := recoveryFixture(t)
	now := time.Now()
	var output bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&output, nil))
	for _, elapsed := range []time.Duration{0, time.Hour - time.Nanosecond} {
		if err := r.run(context.Background(), d, settings, now.Add(elapsed), false, log); err != nil {
			t.Fatal(err)
		}
		if len(d.started) != 0 {
			t.Fatalf("started before 60m grace elapsed: %v", d.started)
		}
	}
	if err := r.run(context.Background(), d, settings, now.Add(time.Hour), false, log); err != nil {
		t.Fatal(err)
	}
	if len(d.started) != 1 || d.started[0] != "a" {
		t.Fatalf("recovery selection or exact grace boundary failed: %v", d.started)
	}
	for _, message := range []string{"stopped container recovery deferred", "starting stopped container", "started stopped container", `"container_id":"a"`, `"container":"alpha"`} {
		if !strings.Contains(output.String(), message) {
			t.Errorf("missing log %q: %s", message, output.String())
		}
	}
}

func TestRecoveryStopGenerationAndManagerRestart(t *testing.T) {
	for _, mode := range []string{"new stop", "manager restart", "replacement", "observed running"} {
		t.Run(mode, func(t *testing.T) {
			r, d, settings := recoveryFixture(t)
			now := time.Now()
			log := slog.New(slog.NewTextHandler(io.Discard, nil))
			if err := r.run(context.Background(), d, settings, now, false, log); err != nil {
				t.Fatal(err)
			}
			c := d.containersByID["a"]
			switch mode {
			case "new stop":
				c.State.FinishedAt = now.Format(time.RFC3339Nano)
				d.containersByID["a"] = c
			case "manager restart":
				r = &containerRecovery{maintenancePath: r.maintenancePath}
			case "replacement":
				delete(d.containersByID, "a")
				c.ID = "replacement"
				d.containersByID[c.ID] = c
				d.ids[0] = c.ID
			case "observed running":
				c.State.Running = true
				d.containersByID["a"] = c
				if err := r.run(context.Background(), d, settings, now.Add(30*time.Minute), false, log); err != nil {
					t.Fatal(err)
				}
				c.State.Running = false
				d.containersByID["a"] = c
			}
			if err := r.run(context.Background(), d, settings, now.Add(time.Hour), false, log); err != nil {
				t.Fatal(err)
			}
			if len(d.started) != 0 {
				t.Fatalf("did not reset grace: %v", d.started)
			}
		})
	}
}

func TestRecoveryExclusionsAndDisabled(t *testing.T) {
	for _, mode := range []string{"disabled", "empty order", "excluded", "created", "paused", "removing", "restarting", "dead", "running"} {
		t.Run(mode, func(t *testing.T) {
			r, d, settings := recoveryFixture(t)
			c := d.containersByID["a"]
			switch mode {
			case "disabled":
				settings.RestartStoppedContainers = false
			case "empty order":
				settings.order = nil
			case "excluded":
				c.Config.Labels = map[string]string{restartLabel: "false"}
			case "restarting":
				c.State.Restarting = true
			case "dead":
				c.State.Dead = true
			case "running":
				c.State.Running = true
			default:
				c.State.Status = mode
			}
			d.containersByID["a"] = c
			now := time.Now()
			log := slog.New(slog.NewTextHandler(io.Discard, nil))
			for _, elapsed := range []time.Duration{0, 2 * time.Hour} {
				if err := r.run(context.Background(), d, settings, now.Add(elapsed), false, log); err != nil {
					t.Fatal(err)
				}
			}
			if len(d.started) != 0 {
				t.Fatalf("ineligible container started: %v", d.started)
			}
			if (mode == "disabled" || mode == "empty order") && d.inventoryCalls != 0 {
				t.Fatal("disabled recovery contacted Docker")
			}
		})
	}
}

func TestMaintenanceBlocksStartupAndRecovery(t *testing.T) {
	r, d, settings := recoveryFixture(t)
	if err := os.WriteFile(r.maintenancePath, nil, 0600); err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	now := time.Now()
	for i := 0; i < 2; i++ {
		// Recreating the controller must not clear an existing hold.
		r = &containerRecovery{maintenancePath: r.maintenancePath}
		if err := r.run(context.Background(), d, settings, now, false, log); err == nil {
			t.Fatal("maintenance did not defer recovery")
		}
	}
	starter := containerStarter{statePath: filepath.Join(filepath.Dir(r.maintenancePath), "docker-startup.json")}
	settings.ControlContainerStartOrder = true
	if err := starter.run(context.Background(), d, settings, false, log); err == nil {
		t.Fatal("maintenance did not defer startup")
	}
	if d.inventoryCalls != 0 || len(d.started) != 0 {
		t.Fatal("maintenance allowed lifecycle operations")
	}
	if err := os.Remove(r.maintenancePath); err != nil {
		t.Fatal(err)
	}
	for _, elapsed := range []time.Duration{0, time.Hour} {
		if err := r.run(context.Background(), d, settings, now.Add(elapsed), false, log); err != nil {
			t.Fatal(err)
		}
	}
	if len(d.started) != 1 {
		t.Fatalf("recovery did not resume after hold removed: %v", d.started)
	}
}

type recoveryRecheckDocker struct {
	*startupDocker
	inspections int
	change      func()
}

func (d *recoveryRecheckDocker) inspect(ctx context.Context, id string) (container, error) {
	d.inspections++
	// Each scan inspects the two-container inventory and the selected target.
	if d.inspections == 7 {
		d.change()
	}
	return d.startupDocker.inspect(ctx, id)
}

func TestRecoveryRechecksBeforeStart(t *testing.T) {
	for _, mode := range []string{"renamed", "new stop", "hold", "inventory error"} {
		t.Run(mode, func(t *testing.T) {
			r, base, settings := recoveryFixture(t)
			d := &recoveryRecheckDocker{startupDocker: base}
			d.change = func() {
				c := base.containersByID["a"]
				switch mode {
				case "renamed":
					c.Name = "/retired"
				case "new stop":
					c.State.FinishedAt = "2026-12-02T00:00:00Z"
				case "hold":
					if err := os.WriteFile(r.maintenancePath, nil, 0600); err != nil {
						t.Fatal(err)
					}
				}
				base.containersByID["a"] = c
			}
			now := time.Now()
			log := slog.New(slog.NewTextHandler(io.Discard, nil))
			if err := r.run(context.Background(), d, settings, now, false, log); err != nil {
				t.Fatal(err)
			}
			if mode == "inventory error" {
				base.inventoryError = io.ErrUnexpectedEOF
			}
			err := r.run(context.Background(), d, settings, now.Add(time.Hour), false, log)
			if (err != nil) != (mode == "hold" || mode == "inventory error") {
				t.Fatalf("unexpected recheck result: %v", err)
			}
			if len(base.started) != 0 {
				t.Fatalf("recheck failed to prevent start: %v", base.started)
			}
		})
	}
}

func TestRecoveryBackoffAndDryRun(t *testing.T) {
	for _, dryRun := range []bool{false, true} {
		r, d, settings := recoveryFixture(t)
		d.failID = "a"
		now := time.Now()
		var output bytes.Buffer
		log := slog.New(slog.NewTextHandler(&output, nil))
		if err := r.run(context.Background(), d, settings, now, dryRun, log); err != nil {
			t.Fatal(err)
		}
		err := r.run(context.Background(), d, settings, now.Add(time.Hour), dryRun, log)
		if (err != nil) == dryRun {
			t.Fatalf("unexpected start result dryRun=%v: %v", dryRun, err)
		}
		if dryRun {
			if !strings.Contains(output.String(), "would start stopped container") || len(d.started) != 0 {
				t.Fatalf("dry run mutated or omitted log: %s", output.String())
			}
			continue
		}
		if r.stopped["a"].backoff != 30*time.Second {
			t.Fatal("missing initial retry backoff")
		}
		d.failID = ""
		if err := r.run(context.Background(), d, settings, now.Add(time.Hour+30*time.Second-time.Nanosecond), false, log); err != nil {
			t.Fatal(err)
		}
		if len(d.started) != 0 {
			t.Fatal("retried before backoff elapsed")
		}
		d.failID = "a"
		if err := r.run(context.Background(), d, settings, now.Add(time.Hour+30*time.Second), false, log); err == nil {
			t.Fatal("expected second failure")
		}
		if r.stopped["a"].backoff != time.Minute {
			t.Fatal("backoff did not increase")
		}
		d.failID = ""
		if err := r.run(context.Background(), d, settings, now.Add(time.Hour+90*time.Second), false, log); err != nil {
			t.Fatal(err)
		}
		if len(d.started) != 1 || !strings.Contains(output.String(), "backing off") {
			t.Fatalf("failed to retry or log failure: %v %s", d.started, output.String())
		}
	}
}
