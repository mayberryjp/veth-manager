package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func githubLogEntries(t *testing.T, output *bytes.Buffer, message string) []map[string]any {
	t.Helper()
	var entries []map[string]any
	decoder := json.NewDecoder(bytes.NewReader(output.Bytes()))
	for {
		var entry map[string]any
		err := decoder.Decode(&entry)
		if errors.Is(err, io.EOF) {
			return entries
		}
		if err != nil {
			t.Fatal(err)
		}
		if entry["msg"] == message {
			entries = append(entries, entry)
		}
	}
}

type githubDiagnosticsTransport struct {
	http.RoundTripper
	t *testing.T
}

func (rt githubDiagnosticsTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	deadline, ok := req.Context().Deadline()
	if !ok || time.Until(deadline) <= 0 || time.Until(deadline) > 5*time.Second || req.Context().Err() != nil {
		rt.t.Error("failure diagnostics did not use a fresh, bounded request context")
	}
	return rt.RoundTripper.RoundTrip(req)
}

func TestGitHubPhaseProgressIncludesElapsedTimeAndDeadline(t *testing.T) {
	var output bytes.Buffer
	d := &githubDeployer{log: slog.New(slog.NewJSONHandler(&output, nil)), progressInterval: 5 * time.Millisecond}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	failure := errors.New("injected phase failure")
	err := d.projectPhase(ctx, githubProject{Name: "app"}, "up", func() error {
		time.Sleep(30 * time.Millisecond)
		return failure
	})
	if !errors.Is(err, failure) {
		t.Fatal("phase error was lost")
	}
	progress := githubLogEntries(t, &output, "GitHub Compose deployment still running")
	if len(progress) == 0 {
		t.Fatal("long phase did not report progress")
	}
	for _, entry := range progress {
		if entry["project"] != "app" || entry["phase"] != "up" ||
			entry["duration_ms"].(float64) <= 0 || entry["remaining_ms"].(float64) <= 0 {
			t.Fatalf("missing phase progress metadata: %+v", entry)
		}
	}
	completed := githubLogEntries(t, &output, "GitHub Compose phase completed")
	if len(completed) != 1 || completed[0]["status"] != "failed" {
		t.Fatalf("failed phase reported as successful: %+v", completed)
	}
}

func TestGitHubCheckSummariesAndDeploymentReasons(t *testing.T) {
	d, _, _ := githubTestDeployer(t)
	var output bytes.Buffer
	d.log = slog.New(slog.NewJSONHandler(&output, nil))
	d.docker = testDockerServer(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `[]`)
	})
	for _, name := range []string{"stable", "excluded"} {
		project := d.settings.Projects[0]
		project.Name = name
		d.settings.Projects = append(d.settings.Projects, project)
	}
	d.settings.ExcludeProjects = []string{"excluded"}
	fail := true
	d.apply = func(_ context.Context, project githubProject, _ string) error {
		if fail && project.Name == "app" {
			return errors.New("injected deployment failure")
		}
		return nil
	}
	if err := d.run(context.Background(), false); err == nil {
		t.Fatal("first deployment failure hidden")
	}
	fail = false
	for range 2 {
		if err := d.run(context.Background(), false); err != nil {
			t.Fatal(err)
		}
	}
	summaries := githubLogEntries(t, &output, "GitHub Compose check completed")
	if len(summaries) != 3 {
		t.Fatalf("missing check summaries: %+v", summaries)
	}
	for i, want := range []struct {
		status                      string
		deployed, unchanged, failed int
	}{
		{"failed", 1, 0, 1},
		{"success", 1, 1, 0},
		{"success", 0, 2, 0},
	} {
		entry := summaries[i]
		if entry["status"] != want.status || entry["deployed"] != float64(want.deployed) ||
			entry["unchanged"] != float64(want.unchanged) || entry["failed"] != float64(want.failed) ||
			entry["excluded"] != float64(1) || entry["unchecked"] != float64(0) {
			t.Fatalf("incorrect summary %d: %+v", i, entry)
		}
	}
	starts := githubLogEntries(t, &output, "GitHub Compose deployment started")
	var reasons []string
	for _, entry := range starts {
		if entry["project"] == "app" {
			reasons = append(reasons, entry["reason"].(string))
			if entry["revision"] == "" || entry["timeout"] != "10m" {
				t.Fatalf("missing deployment start metadata: %+v", entry)
			}
		}
	}
	if !reflect.DeepEqual(reasons, []string{"first_deployment", "pending_retry"}) {
		t.Fatalf("incorrect deployment reasons: %v", reasons)
	}
}

func TestGitHubComposePreflightPreventsUnsafeUp(t *testing.T) {
	for _, test := range []struct {
		name        string
		owner       string
		container   bool
		imageStatus int
		model       string
		want        string
	}{
		{name: "matching project", owner: "app", container: true, imageStatus: 200},
		{name: "different project", owner: "old-app", container: true, imageStatus: 200, want: `belongs to Compose project "old-app"`},
		{name: "unmanaged container", container: true, imageStatus: 200, want: "refusing to adopt"},
		{name: "missing cached image", imageStatus: 404, want: "no locally cached image"},
		{name: "Docker failure", imageStatus: 500, want: "Docker HTTP 500"},
		{name: "invalid metadata", model: `fake-sensitive-invalid-json`, want: "invalid service metadata"},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			executable, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			record := filepath.Join(dir, "commands.json")
			t.Setenv("VETH_GITHUB_TEST_EXEC", "1")
			t.Setenv("VETH_GITHUB_TEST_RECORD", record)
			model := test.model
			if model == "" {
				model = `{"services":{"app":{"image":"example:cached","container_name":"app","environment":{"PASSWORD":"fake-sensitive-value"}}}}`
			}
			t.Setenv("VETH_GITHUB_TEST_MODEL", model)
			t.Setenv("GORACE", "atexit_sleep_ms=0")
			var output bytes.Buffer
			d := &githubDeployer{
				settings: githubConfig{DockerExecutable: executable, stateDir: dir, waitTimeout: time.Second},
				endpoint: "unix:///var/run/docker.sock",
				log:      slog.New(slog.NewJSONHandler(&output, nil)),
			}
			d.docker = testDockerServer(t, func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.URL.Path == "/containers/app/json":
					if !test.container {
						http.NotFound(w, r)
						return
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"Id": "live", "Config": map[string]any{
						"Labels": map[string]string{composeProjectLabel: test.owner, composeServiceLabel: "app"}}})
				case strings.HasPrefix(r.URL.Path, "/images/"):
					w.WriteHeader(test.imageStatus)
					if test.imageStatus != 200 {
						_, _ = io.WriteString(w, "fake-sensitive-daemon-message")
					} else {
						_, _ = io.WriteString(w, `{"Id":"cached"}`)
					}
				default:
					t.Errorf("unexpected preflight request: %s", r.URL.Path)
					http.NotFound(w, r)
				}
			})
			err = d.applyCompose(context.Background(), githubProject{Name: "app", ComposeFile: "compose.yaml"}, dir)
			if test.want == "" && err != nil || test.want != "" && (err == nil || !strings.Contains(err.Error(), test.want)) {
				t.Fatalf("unexpected preflight result: %v", err)
			}
			if strings.Contains(output.String(), "fake-sensitive") || err != nil && strings.Contains(err.Error(), "fake-sensitive") {
				t.Fatal("Compose configuration or daemon response leaked")
			}
			data, err := os.ReadFile(record)
			if err != nil {
				t.Fatal(err)
			}
			var commands []githubCommandRecord
			decoder := json.NewDecoder(bytes.NewReader(data))
			for {
				var command githubCommandRecord
				err := decoder.Decode(&command)
				if errors.Is(err, io.EOF) {
					break
				}
				if err != nil {
					t.Fatal(err)
				}
				commands = append(commands, command)
			}
			wantCommands := 1
			if test.want == "" {
				wantCommands = 2
			}
			if len(commands) != wantCommands {
				t.Fatalf("preflight did not gate Compose up: %+v", commands)
			}
		})
	}
}

func TestGitHubPreflightSkipsInactiveServicesAndUsesCachedBuildImage(t *testing.T) {
	d := &githubDeployer{docker: testDockerServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/images/app-worker/json" {
			t.Errorf("unexpected image inspection for inactive service: %s", r.URL.Path)
		}
		_, _ = io.WriteString(w, `{"Id":"cached-build"}`)
	})}
	zero := 0
	model := githubComposeModel{Services: map[string]githubComposeService{
		"worker":   {},
		"optional": {Profiles: []string{"manual"}, Image: "not-cached"},
		"scaled":   {Scale: &zero, Image: "not-cached"},
	}}
	if err := d.preflightCompose(context.Background(), githubProject{Name: "app"}, model); err != nil {
		t.Fatal(err)
	}
}

func TestGitHubComposeMetadataOutputIsBounded(t *testing.T) {
	var output githubComposeOutput
	size := int64((4 << 20) + 1)
	_, err := io.Copy(&output, io.LimitReader(strings.NewReader(strings.Repeat("x", int(size))), size))
	if !errors.Is(err, errGitHubComposeOutputLimit) || len(output.Bytes()) > 4<<20 {
		t.Fatal("Compose service metadata exceeded its memory bound")
	}
}

func TestGitHubFailureDiagnosticsUseFreshBoundedContextAndSafeMetadata(t *testing.T) {
	var output bytes.Buffer
	d := &githubDeployer{log: slog.New(slog.NewJSONHandler(&output, nil))}
	d.docker = testDockerServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/containers/json":
			if !strings.Contains(r.URL.Query().Get("filters"), composeProjectLabel+"=app") || r.URL.Query().Get("all") != "1" {
				t.Error("failure diagnostics did not filter the complete project inventory")
			}
			_, _ = io.WriteString(w, `[{"Id":"running"},{"Id":"exited"},{"Id":"gone"}]`)
		case "/containers/running/json":
			_, _ = io.WriteString(w, `{"Id":"running","Name":"/app","Config":{"Labels":{"com.docker.compose.project":"app"},"Env":["PASSWORD=fake-sensitive-value"]},"State":{"Status":"running","Health":{"Status":"unhealthy","Log":[{"Output":"fake-sensitive-health-output"}]}}}`)
		case "/containers/exited/json":
			_, _ = io.WriteString(w, `{"Id":"exited","Name":"/other","Config":{"Labels":{"com.docker.compose.project":"app"}},"State":{"Status":"exited"}}`)
		default:
			http.NotFound(w, r)
		}
	})
	d.docker.client.Transport = githubDiagnosticsTransport{RoundTripper: d.docker.client.Transport, t: t}
	parent, cancel := context.WithCancel(context.Background())
	cancel()
	d.logProjectStatus(parent, githubProject{Name: "app"})
	states := githubLogEntries(t, &output, "GitHub Compose project container status")
	if len(states) != 2 || states[0]["health"] != "unhealthy" || states[1]["state"] != "exited" ||
		len(githubLogEntries(t, &output, "GitHub Compose container disappeared during diagnostics")) != 1 {
		t.Fatalf("project states were not reported after cancellation: %s", output.String())
	}
	if strings.Contains(output.String(), "fake-sensitive") {
		t.Fatal("failure diagnostics leaked environment or health-check output")
	}
}
