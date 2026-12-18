package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

var errGitHubComposeOutputLimit = errors.New("Docker Compose config exceeded the service metadata limit (output suppressed)")

type githubComposeOutput struct {
	buffer bytes.Buffer
}

func (b *githubComposeOutput) Write(p []byte) (int, error) {
	if len(p) > (4<<20)-b.buffer.Len() {
		return 0, errGitHubComposeOutputLimit
	}
	return b.buffer.Write(p)
}

func (b *githubComposeOutput) Bytes() []byte { return b.buffer.Bytes() }

type githubComposeService struct {
	Image         string
	ContainerName string `json:"container_name"`
	Profiles      []string
	Scale         *int
	Deploy        struct {
		Replicas *int
	}
}

type githubComposeModel struct {
	Services map[string]githubComposeService
}

func (d *githubDeployer) projectPhase(ctx context.Context, project githubProject, phase string, action func() error) error {
	started := time.Now()
	fields := func() []any {
		values := []any{"project", project.Name, "phase", phase, "duration_ms", time.Since(started).Milliseconds()}
		if deadline, ok := ctx.Deadline(); ok {
			values = append(values, "remaining_ms", max(int64(0), time.Until(deadline).Milliseconds()))
		}
		return values
	}
	d.log.Info("GitHub Compose phase started", fields()...)
	interval := d.progressInterval
	if interval <= 0 {
		interval = 30 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	done := make(chan error, 1)
	go func() { done <- action() }()
	for {
		select {
		case err := <-done:
			status := "success"
			if err != nil {
				status = "failed"
			}
			d.log.Info("GitHub Compose phase completed", append(fields(), "status", status)...)
			return err
		case <-ticker.C:
			d.log.Info("GitHub Compose deployment still running", fields()...)
		}
	}
}

func githubDockerError(operation string, err error) error {
	if errors.Is(err, context.Canceled) {
		return fmt.Errorf("%s: %w", operation, context.Canceled)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("%s: %w", operation, context.DeadlineExceeded)
	}
	var response *dockerHTTPError
	if errors.As(err, &response) {
		return fmt.Errorf("%s: Docker HTTP %d (response suppressed)", operation, response.status)
	}
	var timeout net.Error
	if errors.As(err, &timeout) && timeout.Timeout() {
		return fmt.Errorf("%s: Docker API timed out", operation)
	}
	return fmt.Errorf("%s: Docker API request failed (details suppressed)", operation)
}

func (d *githubDeployer) preflightCompose(ctx context.Context, project githubProject, model githubComposeModel) error {
	if d.docker == nil {
		return fmt.Errorf("GitHub Docker diagnostics client is not initialized")
	}
	names := make([]string, 0, len(model.Services))
	for name := range model.Services {
		names = append(names, name)
	}
	sort.Strings(names)
	images := make(map[string]bool)
	for _, name := range names {
		service := model.Services[name]
		if len(service.Profiles) != 0 || service.Scale != nil && *service.Scale == 0 ||
			service.Deploy.Replicas != nil && *service.Deploy.Replicas == 0 {
			continue
		}
		if service.ContainerName != "" {
			existing, err := d.docker.inspect(ctx, service.ContainerName)
			switch {
			case dockerStatus(err, http.StatusNotFound):
			case err != nil:
				return githubDockerError("inspect requested container name", err)
			case existing.ID == "":
				return fmt.Errorf("Docker returned incomplete container ownership metadata")
			default:
				owner := existing.Config.Labels[composeProjectLabel]
				if owner != project.Name {
					if owner != "" && githubProjectName.MatchString(owner) {
						return fmt.Errorf("container %q belongs to Compose project %q, not %q; match the existing project name or choose a different container_name",
							service.ContainerName, owner, project.Name)
					}
					return fmt.Errorf("container %q is not owned by Compose project %q; refusing to adopt it",
						service.ContainerName, project.Name)
				}
				if existing.Config.Labels[composeServiceLabel] != name {
					return fmt.Errorf("container %q belongs to a different service in project %q; choose a different container_name",
						service.ContainerName, project.Name)
				}
			}
		}
		image := service.Image
		if image == "" {
			image = project.Name + "-" + name
		}
		if images[image] {
			continue
		}
		var metadata struct{ ID string }
		err := d.docker.get(ctx, "/images/"+url.PathEscape(image)+"/json", &metadata)
		if dockerStatus(err, http.StatusNotFound) {
			return fmt.Errorf("service %q has no locally cached image; preload its image separately before retrying (--pull never --no-build)", name)
		}
		if err != nil {
			return githubDockerError("inspect cached service image", err)
		}
		if metadata.ID == "" {
			return fmt.Errorf("Docker returned incomplete cached image metadata")
		}
		images[image] = true
	}
	return nil
}

func (d *githubDeployer) logProjectStatus(parent context.Context, project githubProject) {
	// A timed-out deployment still needs diagnostics, but cannot delay retries indefinitely.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), 5*time.Second)
	defer cancel()
	if err := d.projectStatus(ctx, project); err != nil {
		d.log.Warn("GitHub Compose failure diagnostics unavailable", "project", project.Name, "error", err)
	}
}

func (d *githubDeployer) projectStatus(ctx context.Context, project githubProject) error {
	if d.docker == nil {
		return fmt.Errorf("GitHub Docker diagnostics client is not initialized")
	}
	filter := `{"label":["` + composeProjectLabel + `=` + project.Name + `"]}`
	ids, err := d.docker.containerIDs(ctx, "/containers/json?all=1&filters="+url.QueryEscape(filter))
	if err != nil {
		return githubDockerError("list project containers after failure", err)
	}
	d.log.Info("GitHub Compose project status after failure", "project", project.Name, "containers", len(ids))
	for _, id := range ids {
		c, err := d.docker.inspect(ctx, id)
		if dockerStatus(err, http.StatusNotFound) {
			d.log.Info("GitHub Compose container disappeared during diagnostics", "project", project.Name, "container_id", id)
			continue
		}
		if err != nil {
			return githubDockerError("inspect project container after failure", err)
		}
		if c.ID != id || c.Config.Labels[composeProjectLabel] != project.Name {
			return fmt.Errorf("Docker project ownership changed during failure diagnostics")
		}
		switch c.State.Status {
		case "created", "running", "paused", "restarting", "removing", "exited", "dead":
		default:
			return fmt.Errorf("Docker returned invalid container state metadata")
		}
		health := "none"
		if c.State.Health != nil {
			health = c.State.Health.Status
			switch health {
			case "starting", "healthy", "unhealthy", "none":
			default:
				return fmt.Errorf("Docker returned invalid container health metadata")
			}
		}
		d.log.Info("GitHub Compose project container status", "project", project.Name,
			"container", strings.TrimPrefix(c.Name, "/"), "container_id", c.ID,
			"state", c.State.Status, "health", health)
	}
	return nil
}
