package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func githubTestDeployer(t *testing.T) (*githubDeployer, *string, *string) {
	t.Helper()
	revision, content := strings.Repeat("a", 40), "services: {}\n"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer fake-test-token" {
			t.Error("API request did not carry configured token")
		}
		switch {
		case strings.HasPrefix(r.URL.Path, "/repos/owner/repo/commits/"):
			_ = json.NewEncoder(w).Encode(map[string]string{"sha": revision})
		case r.URL.Path == "/repos/owner/repo/tarball/"+revision:
			_, _ = w.Write(githubTestArchive(t,
				githubTestEntry{name: "root/deploy/compose.yaml", body: content},
				githubTestEntry{name: "root/deploy/service.env", body: "VALUE=example\n"},
				githubTestEntry{name: "root/Dockerfile", body: "FROM scratch\n"},
			))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	settings := githubConfig{Enabled: true, APIToken: "fake-test-token",
		CheckInterval: "5m", DeploymentTimeout: "10m", ComposeWaitTimeout: "2m", DockerExecutable: "docker",
		Projects: []githubProject{{Name: "app", Repository: "owner/repo", Ref: "main", ComposeFile: "deploy/compose.yaml"}},
		stateDir: filepath.Join(t.TempDir(), "state")}
	d, err := newGitHubDeployer(settings, "unix:///var/run/docker.sock", slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	d.apiBase, d.client = server.URL, server.Client()
	return d, &revision, &content
}

func TestGitHubDeployOnlyChangedComposeContents(t *testing.T) {
	d, revision, content := githubTestDeployer(t)
	var snapshots []string
	d.apply = func(_ context.Context, _ githubProject, snapshot string) error {
		for _, name := range []string{"deploy/compose.yaml", "deploy/service.env", "Dockerfile"} {
			if _, err := os.Stat(filepath.Join(snapshot, filepath.FromSlash(name))); err != nil {
				t.Fatalf("full snapshot missing %s: %v", name, err)
			}
		}
		snapshots = append(snapshots, snapshot)
		return nil
	}
	check := func() {
		t.Helper()
		if err := d.run(context.Background(), false); err != nil {
			t.Fatal(err)
		}
	}
	check()
	check()
	*revision = strings.Repeat("b", 40) // Unrelated repository change.
	check()
	if len(snapshots) != 1 {
		t.Fatalf("same Compose contents redeployed: %d", len(snapshots))
	}
	*revision, *content = strings.Repeat("c", 40), "services:\n  app:\n    image: example:test\n"
	check()
	if len(snapshots) != 2 || snapshots[0] == snapshots[1] {
		t.Fatalf("changed Compose contents not deployed to immutable snapshot: %v", snapshots)
	}
	if _, err := os.Stat(snapshots[0]); err != nil {
		t.Fatal("previous snapshot backing bind mounts was removed")
	}
	// Restarting the process still skips the last successful content/revision.
	restarted, err := newGitHubDeployer(d.settings, d.endpoint, d.log)
	if err != nil {
		t.Fatal(err)
	}
	restarted.apiBase, restarted.client = d.apiBase, d.client
	restarted.apply = func(context.Context, githubProject, string) error {
		t.Fatal("successful persisted revision redeployed after restart")
		return nil
	}
	if err := restarted.run(context.Background(), false); err != nil {
		t.Fatal(err)
	}
}

func TestGitHubDeploymentAndStateFailuresRetry(t *testing.T) {
	d, _, _ := githubTestDeployer(t)
	calls := 0
	var applied string
	d.apply = func(_ context.Context, _ githubProject, snapshot string) error {
		calls++
		applied = snapshot
		if calls == 1 {
			return errors.New("injected deployment failure")
		}
		return nil
	}
	statePath := filepath.Join(d.settings.stateDir, d.identity(d.settings.Projects[0])+".json")
	if err := d.run(context.Background(), false); err == nil {
		t.Fatal("deployment failure ignored")
	}
	if _, err := os.Stat(statePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("failed deployment wrote successful state")
	}
	if _, err := os.Stat(applied); err != nil {
		t.Fatal("failed deployment snapshot was removed")
	}
	d.save = func(string, githubState) error { return errors.New("injected persistent state failure") }
	if err := d.run(context.Background(), false); err == nil {
		t.Fatal("state failure ignored")
	}
	if _, err := os.Stat(statePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("failed state write was recorded as success")
	}
	d.save = saveGitHubState
	if err := d.run(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if calls != 3 {
		t.Fatalf("failed deployment/state writes were not retried: %d", calls)
	}
	if err := d.run(context.Background(), false); err != nil || calls != 3 {
		t.Fatalf("successful retry was not persisted: calls=%d, error=%v", calls, err)
	}
}

func TestGitHubLogsProjectFailureBeforeNextProject(t *testing.T) {
	for _, discovery := range []bool{false, true} {
		name := "explicit"
		if discovery {
			name = "discovered"
		}
		t.Run(name, func(t *testing.T) {
			var d *githubDeployer
			first := "app"
			if discovery {
				d, _, _, _ = githubDirectoryTestDeployer(t)
				first = "homeassistant"
			} else {
				d, _, _ = githubTestDeployer(t)
				second := d.settings.Projects[0]
				second.Name = "later"
				d.settings.Projects = append(d.settings.Projects, second)
			}
			var output bytes.Buffer
			d.log = slog.New(slog.NewJSONHandler(&output, nil))
			failure := errors.New("injected deployment failure")
			calls := 0
			d.apply = func(_ context.Context, project githubProject, _ string) error {
				calls++
				if project.Name == first {
					return failure
				}
				var entry struct {
					Level   string `json:"level"`
					Message string `json:"msg"`
					Project string `json:"project"`
					Error   string `json:"error"`
				}
				decoder := json.NewDecoder(bytes.NewReader(output.Bytes()))
				for {
					if err := decoder.Decode(&entry); err != nil {
						t.Fatalf("project failure not logged before next deployment: %v", err)
					}
					if entry.Message == "GitHub Compose project failed; deployment remains pending for retry" {
						break
					}
				}
				if entry.Level != "ERROR" || entry.Project != first || entry.Error != failure.Error() ||
					entry.Message != "GitHub Compose project failed; deployment remains pending for retry" {
					t.Fatalf("unexpected project failure log: %+v", entry)
				}
				return nil
			}
			if err := d.run(context.Background(), false); !errors.Is(err, failure) || calls != 2 {
				t.Fatalf("failure aggregation or subsequent project changed: calls=%d, err=%v", calls, err)
			}
		})
	}
}

func TestGitHubDryRunDoesNotDeployOrWriteState(t *testing.T) {
	d, _, _ := githubTestDeployer(t)
	d.apply = func(context.Context, githubProject, string) error {
		t.Fatal("dry run deployed")
		return nil
	}
	if err := d.run(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(d.settings.stateDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("dry run wrote persistent data")
	}
}

func TestGitHubFailedUpdateStateDoesNotCacheNewHash(t *testing.T) {
	d, revision, content := githubTestDeployer(t)
	calls := 0
	d.apply = func(context.Context, githubProject, string) error { calls++; return nil }
	if err := d.run(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	statePath := filepath.Join(d.settings.stateDir, d.identity(d.settings.Projects[0])+".json")
	previous, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatal(err)
	}
	*revision, *content = strings.Repeat("b", 40), "services:\n  app:\n    image: example:changed\n"
	d.save = func(string, githubState) error { return errors.New("injected persistent state failure") }
	if err := d.run(context.Background(), false); err == nil {
		t.Fatal("updated deployment ignored persistent state failure")
	}
	current, err := os.ReadFile(statePath)
	if err != nil || string(previous) != string(current) {
		t.Fatal("failed state update replaced previous successful state")
	}
	d.save = saveGitHubState
	if err := d.run(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if calls != 3 {
		t.Fatalf("updated hash cached before successful persistent write: calls=%d", calls)
	}
}

func TestGitHubPartialFailureThenSourceRevertRedeploysLastSuccess(t *testing.T) {
	d, revision, content := githubTestDeployer(t)
	firstRevision, firstContent := *revision, *content
	calls := 0
	d.apply = func(context.Context, githubProject, string) error {
		calls++
		if calls == 2 {
			return errors.New("injected partial Compose failure")
		}
		return nil
	}
	if err := d.run(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	identity := d.identity(d.settings.Projects[0])
	pendingPath := filepath.Join(d.settings.stateDir, identity+".pending")
	if _, err := os.Stat(pendingPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("successful deployment retained pending marker")
	}
	*revision, *content = strings.Repeat("b", 40), "services:\n  app:\n    image: example:changed\n"
	if err := d.run(context.Background(), false); err == nil {
		t.Fatal("partial failure ignored")
	}
	if _, err := os.Stat(pendingPath); err != nil {
		t.Fatal("partial failure did not retain persistent pending marker")
	}
	*revision, *content = firstRevision, firstContent
	// Restart to prove the pending state is durable, not an in-memory flag.
	restarted, err := newGitHubDeployer(d.settings, d.endpoint, d.log)
	if err != nil {
		t.Fatal(err)
	}
	restarted.apiBase, restarted.client, restarted.apply = d.apiBase, d.client, d.apply
	if err := restarted.run(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if calls != 3 {
		t.Fatalf("reverted source incorrectly skipped partial deployment repair: calls=%d", calls)
	}
	if _, err := os.Stat(pendingPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("successful repair did not clear pending marker")
	}
}

func TestGitHubStateWriteErrorAfterReplacementStillRetries(t *testing.T) {
	d, _, _ := githubTestDeployer(t)
	calls := 0
	d.apply = func(context.Context, githubProject, string) error { calls++; return nil }
	d.save = func(filename string, state githubState) error {
		if err := saveGitHubState(filename, state); err != nil {
			return err
		}
		return errors.New("injected state durability confirmation failure")
	}
	if err := d.run(context.Background(), false); err == nil {
		t.Fatal("state confirmation failure ignored")
	}
	d.save = saveGitHubState
	if err := d.run(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Fatal("failed state confirmation was skipped because replacement state existed")
	}
}

func TestGitHubCleanupFailureIsLoggedWithoutFilesystemOutput(t *testing.T) {
	d, _, _ := githubTestDeployer(t)
	var output bytes.Buffer
	d.log = slog.New(slog.NewTextHandler(&output, nil))
	d.apply = func(context.Context, githubProject, string) error { return nil }
	d.cleanup = func(path string) error {
		if err := os.RemoveAll(path); err != nil {
			t.Fatal(err)
		}
		return errors.New("fake-sensitive-filesystem-error")
	}
	if err := d.run(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "GitHub staging cleanup failed") ||
		strings.Contains(output.String(), "fake-sensitive") {
		t.Fatalf("cleanup warning missing or leaked filesystem output: %s", output.String())
	}
}

func TestGitHubProjectIdentityChangeDeploys(t *testing.T) {
	d, _, _ := githubTestDeployer(t)
	calls := 0
	d.apply = func(context.Context, githubProject, string) error { calls++; return nil }
	if err := d.run(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	d.settings.Projects[0].Ref = "other-branch"
	if err := d.run(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Fatal("changed project identity reused unrelated success state")
	}
}

func TestGitHubIdentityIncludesDeploymentTarget(t *testing.T) {
	d, _, _ := githubTestDeployer(t)
	original := d.settings.Projects[0]
	identity := d.identity(original)
	for _, field := range []string{"name", "repository", "ref", "compose_file", "endpoint"} {
		t.Run(field, func(t *testing.T) {
			project := original
			changed := &githubDeployer{endpoint: d.endpoint}
			switch field {
			case "name":
				project.Name = "other"
			case "repository":
				project.Repository = "owner/other"
			case "ref":
				project.Ref = "other"
			case "compose_file":
				project.ComposeFile = "other.yaml"
			case "endpoint":
				changed.endpoint = "tcp://127.0.0.1:2375"
			}
			if changed.identity(project) == identity {
				t.Fatal("deployment identity did not change")
			}
		})
	}
}

func TestGitHubRedirectDoesNotLeakToken(t *testing.T) {
	var received string
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received = r.Header.Get("Authorization")
		fmt.Fprint(w, "ok")
	}))
	defer target.Close()
	var apiToken string
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		apiToken = r.Header.Get("Authorization")
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer origin.Close()
	d := &githubDeployer{settings: githubConfig{APIToken: "fake-test-token"},
		apiBase: origin.URL, client: origin.Client()}
	response, err := d.request(context.Background(), "/archive")
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if apiToken != "Bearer fake-test-token" || received != "" {
		t.Fatal("token was missing at original origin or leaked across origins")
	}
}

func TestGitHubAPIErrorsRedactUpstreamOutput(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprint(w, "fake-sensitive-upstream-output fake-test-token")
	}))
	defer server.Close()
	d := &githubDeployer{settings: githubConfig{APIToken: "fake-test-token"},
		apiBase: server.URL, client: server.Client()}
	_, err := d.request(context.Background(), "/")
	if err == nil || !strings.Contains(err.Error(), "HTTP 401") ||
		strings.Contains(err.Error(), "fake-") {
		t.Fatalf("API status error missing or leaked upstream secrets: %v", err)
	}
}

func TestGitHubDockerEnvironmentStripsOverrides(t *testing.T) {
	got := githubDockerEnvironment([]string{"PATH=/bin", "DOCKER_HOST=bad", "DOCKER_CONFIG=bad",
		"DOCKER_CONTEXT=bad", "COMPOSE_FILE=bad", "COMPOSE_PROJECT_NAME=bad", "compose_profiles=bad", "OTHER=ok"})
	if want := []string{"PATH=/bin", "OTHER=ok"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("unexpected sanitized Docker environment: %v", got)
	}

}

func githubDirectoryTestDeployer(t *testing.T) (*githubDeployer, *string, *map[string]string, *int) {
	t.Helper()
	revision := strings.Repeat("a", 40)
	files := map[string]string{
		"house/mqtt.yml":           "services:\n  mqtt:\n    image: example:mqtt\n",
		"house/ha.yaml":            "name: homeassistant\nservices:\n  ha:\n    image: example:ha\n",
		"house/settings.yaml":      "name: 42\nsetting: true\n",
		"house/README.md":          "not a Compose file",
		"house/nested/hidden.yml":  "services: {}\n",
		"office/not-this-host.yml": "services: {}\n",
	}
	downloads := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer fake-test-token" {
			t.Error("directory request missing configured API token")
		}
		switch r.URL.Path {
		case "/repos/owner/repo/commits/main":
			_ = json.NewEncoder(w).Encode(map[string]string{"sha": revision})
		case "/repos/owner/repo/tarball/" + revision:
			downloads++
			var entries []githubTestEntry
			for name, body := range files {
				entries = append(entries, githubTestEntry{name: "root/" + name, body: body})
			}
			_, _ = w.Write(githubTestArchive(t, entries...))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	settings := githubConfig{Enabled: true, APIToken: "fake-test-token",
		CheckInterval: "5m", DeploymentTimeout: "10m", ComposeWaitTimeout: "2m", DockerExecutable: "docker",
		Repository: "owner/repo", Directory: "house", stateDir: filepath.Join(t.TempDir(), "state")}
	d, err := newGitHubDeployer(settings, "unix:///var/run/docker.sock",
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	d.apiBase, d.client = server.URL, server.Client()
	return d, &revision, &files, &downloads
}

func TestGitHubDirectoryDiscoversAndTracksProjectsIndependently(t *testing.T) {
	d, revision, files, downloads := githubDirectoryTestDeployer(t)
	var applied []string
	d.apply = func(_ context.Context, project githubProject, snapshot string) error {
		if project.ComposeFile != "house/ha.yaml" && project.ComposeFile != "house/mqtt.yml" &&
			project.ComposeFile != "house/new.yml" {
			t.Fatalf("unexpected discovered Compose file: %s", project.ComposeFile)
		}
		if _, err := os.Stat(filepath.Join(snapshot, "house", "settings.yaml")); err != nil {
			t.Fatal("supporting files missing from shared snapshot")
		}
		applied = append(applied, project.Name)
		return nil
	}
	check := func(want []string) {
		t.Helper()
		applied = nil
		if err := d.run(context.Background(), false); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(applied, want) {
			t.Fatalf("deployed %v, want %v", applied, want)
		}
	}
	check([]string{"homeassistant", "mqtt"})
	check(nil)
	if *downloads != 1 {
		t.Fatalf("expected one shared archive download, got %d", *downloads)
	}
	*revision = strings.Repeat("b", 40)
	(*files)["office/not-this-host.yml"] += "# unrelated change\n"
	check(nil)
	*revision = strings.Repeat("c", 40)
	(*files)["house/mqtt.yml"] += "# changed\n"
	check([]string{"mqtt"})
	*revision = strings.Repeat("d", 40)
	(*files)["house/new.yml"] = "services:\n  new:\n    image: example:new\n"
	delete(*files, "house/ha.yaml")
	check([]string{"new"})
	restarted, err := newGitHubDeployer(d.settings, d.endpoint, d.log)
	if err != nil {
		t.Fatal(err)
	}
	restarted.apiBase, restarted.client = d.apiBase, d.client
	restarted.apply = func(context.Context, githubProject, string) error {
		t.Fatal("successful discovered projects redeployed after restart")
		return nil
	}
	if err := restarted.run(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if *downloads != 4 {
		t.Fatalf("downloaded %d archives, want one per revision", *downloads)
	}
}

func TestGitHubDirectoryRetriesOnlyFailedProjectIncludingSourceRevert(t *testing.T) {
	d, revision, files, _ := githubDirectoryTestDeployer(t)
	calls := make(map[string]int)
	fail := false
	d.apply = func(_ context.Context, project githubProject, _ string) error {
		calls[project.Name]++
		if fail && project.Name == "homeassistant" {
			return errors.New("injected partial failure")
		}
		return nil
	}
	if err := d.run(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	original := (*files)["house/ha.yaml"]
	*revision = strings.Repeat("b", 40)
	(*files)["house/ha.yaml"] += "# update\n"
	(*files)["house/mqtt.yml"] += "# update\n"
	fail = true
	if err := d.run(context.Background(), false); err == nil {
		t.Fatal("directory project failure ignored")
	}
	fail = false
	*revision = strings.Repeat("c", 40)
	(*files)["house/ha.yaml"] = original
	if err := d.run(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if calls["homeassistant"] != 3 || calls["mqtt"] != 2 {
		t.Fatalf("unexpected per-project retry counts: %v", calls)
	}
}

func TestGitHubDirectoryRejectsAmbiguousDiscoveryBeforeDeploying(t *testing.T) {
	for _, invalid := range []string{"duplicate discovered", "duplicate explicit", "invalid YAML",
		"invalid services", "interpolated name", "multiple documents", "missing directory", "no Compose"} {
		t.Run(invalid, func(t *testing.T) {
			d, _, files, _ := githubDirectoryTestDeployer(t)
			switch invalid {
			case "duplicate discovered":
				(*files)["house/mqtt.yaml"] = "services: {}\n"
			case "duplicate explicit":
				d.settings.Projects = []githubProject{{Name: "mqtt", Repository: "owner/other",
					Ref: "main", ComposeFile: "compose.yaml"}}
			case "invalid YAML":
				(*files)["house/bad.yml"] = "services: ["
			case "invalid services":
				(*files)["house/bad.yml"] = "services: invalid\n"
			case "interpolated name":
				(*files)["house/bad.yml"] = "name: ${PROJECT}\nservices: {}\n"
			case "multiple documents":
				(*files)["house/bad.yml"] = "services: {}\n---\nservices: {}\n"
			case "missing directory":
				d.settings.Directory = "missing"
			case "no Compose":
				delete(*files, "house/mqtt.yml")
				delete(*files, "house/ha.yaml")
			}
			d.apply = func(context.Context, githubProject, string) error {
				t.Fatal("invalid discovery mutated Docker")
				return nil
			}
			if err := d.run(context.Background(), false); err == nil {
				t.Fatal("invalid directory discovery accepted")
			}
		})
	}
}

func TestGitHubDirectoryExcludesResolvedProjectNames(t *testing.T) {
	d, _, _, _ := githubDirectoryTestDeployer(t)
	d.settings.ExcludeProjects = []string{"homeassistant"}
	var output bytes.Buffer
	d.log = slog.New(slog.NewTextHandler(&output, nil))
	var applied []string
	d.apply = func(_ context.Context, project githubProject, _ string) error {
		applied = append(applied, project.Name)
		return nil
	}
	if err := d.run(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(applied, []string{"mqtt"}) {
		t.Fatalf("excluded project's resolved name was not skipped: %v", applied)
	}
	project := githubProject{Name: "homeassistant", Repository: "owner/repo", Ref: "main", ComposeFile: "house/ha.yaml"}
	if _, err := os.Stat(filepath.Join(d.settings.stateDir, d.identity(project)+".json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("excluded discovered project wrote deployment state")
	}
	if !strings.Contains(output.String(), "GitHub Compose project excluded") ||
		!strings.Contains(output.String(), "homeassistant") {
		t.Fatal("excluded project was not logged")
	}
	d.settings.ExcludeProjects = append(d.settings.ExcludeProjects, "mqtt")
	applied = nil
	if err := d.run(context.Background(), false); err != nil || len(applied) != 0 {
		t.Fatalf("excluding every discovered project should succeed without deployment: applied=%v, err=%v", applied, err)
	}
}

func TestGitHubExclusionPreservesPendingRetryUntilRemoved(t *testing.T) {
	d, _, _ := githubTestDeployer(t)
	d.apply = func(context.Context, githubProject, string) error {
		return errors.New("injected partial failure")
	}
	if err := d.run(context.Background(), false); err == nil {
		t.Fatal("expected pending deployment after partial failure")
	}
	pendingPath := filepath.Join(d.settings.stateDir, d.identity(d.settings.Projects[0])+".pending")
	before, err := os.ReadFile(pendingPath)
	if err != nil {
		t.Fatal(err)
	}
	d.settings.ExcludeProjects = []string{"app"}
	restarted, err := newGitHubDeployer(d.settings, d.endpoint, d.log)
	if err != nil {
		t.Fatal(err)
	}
	restarted.apiBase = "http://127.0.0.1:1"
	restarted.apply = func(context.Context, githubProject, string) error {
		t.Fatal("excluded explicit project retried deployment")
		return nil
	}
	if err := restarted.run(context.Background(), false); err != nil {
		t.Fatalf("excluded explicit project should not fetch GitHub or retry: %v", err)
	}
	after, err := os.ReadFile(pendingPath)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("exclusion modified pending deployment state")
	}
	restarted.settings.ExcludeProjects = nil
	restarted.apiBase, restarted.client = d.apiBase, d.client
	calls := 0
	restarted.apply = func(context.Context, githubProject, string) error { calls++; return nil }
	if err := restarted.run(context.Background(), false); err != nil || calls != 1 {
		t.Fatalf("removing exclusion did not resume pending retry: calls=%d, err=%v", calls, err)
	}
	if _, err := os.Stat(pendingPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("successful resumed retry did not clear pending state")
	}
}

func TestGitHubDirectoryDryRunDiscoversWithoutPersistentWrites(t *testing.T) {
	d, _, _, _ := githubDirectoryTestDeployer(t)
	var output bytes.Buffer
	d.log = slog.New(slog.NewTextHandler(&output, nil))
	d.apply = func(context.Context, githubProject, string) error {
		t.Fatal("directory dry run deployed")
		return nil
	}
	if err := d.run(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(d.settings.stateDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("directory dry run created persistent data")
	}
	for _, file := range []string{"house/ha.yaml", "house/mqtt.yml"} {
		if !strings.Contains(output.String(), file) {
			t.Fatalf("dry run did not report discovered project %s", file)
		}
	}
}
