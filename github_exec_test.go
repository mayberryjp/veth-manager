package main

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

type githubCommandRecord struct {
	Args []string
	Dir  string
	Env  []string
}

// The test executable stands in for Docker; intercept its invocation
// before the testing package interprets Docker's command-line arguments.
func init() {
	if os.Getenv("VETH_GITHUB_TEST_EXEC") != "1" {
		return
	}
	if os.Getenv("VETH_GITHUB_TEST_CHILD") == "1" {
		pids, err := json.Marshal([]int{os.Getppid(), os.Getpid()})
		ready := os.Getenv("VETH_GITHUB_TEST_RECORD") + ".child"
		if err != nil || os.WriteFile(ready+".tmp", pids, 0600) != nil || os.Rename(ready+".tmp", ready) != nil {
			os.Exit(82)
		}
		time.Sleep(30 * time.Second)
		os.Exit(0)
	}
	dir, _ := os.Getwd()
	record := githubCommandRecord{Args: os.Args[1:], Dir: dir, Env: os.Environ()}
	file, err := os.OpenFile(os.Getenv("VETH_GITHUB_TEST_RECORD"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		os.Exit(80)
	}
	err = json.NewEncoder(file).Encode(record)
	_ = file.Close()
	if err != nil {
		os.Exit(81)
	}
	if phase := os.Getenv("VETH_GITHUB_TEST_BLOCK_PHASE"); phase != "" && slices.Contains(os.Args[1:], phase) {
		child := exec.Command(os.Args[0])
		child.Env = append(os.Environ(), "VETH_GITHUB_TEST_CHILD=1")
		child.Stdout, child.Stderr = os.Stdout, os.Stderr
		if err := child.Start(); err != nil {
			os.Exit(83)
		}
		_ = child.Wait()
		os.Exit(0)
	}
	if os.Getenv("VETH_GITHUB_TEST_FAIL") == "1" {
		_, _ = os.Stderr.WriteString("fake-sensitive-compose-output")
		os.Exit(7)
	}
	if slices.Contains(os.Args[1:], "config") {
		model := os.Getenv("VETH_GITHUB_TEST_MODEL")
		if model == "" {
			model = `{"services":{"app":{"image":"example:cached","environment":{"PASSWORD":"fake-sensitive-compose-value"}}}}`
		}
		_, _ = os.Stdout.WriteString(model)
	}
	os.Exit(0)
}

func githubExecTestDocker(t *testing.T) *dockerClient {
	t.Helper()
	return testDockerServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/images/example:cached/json":
			_, _ = io.WriteString(w, `{"Id":"cached"}`)
		default:
			t.Errorf("unexpected Docker preflight request: %s", r.URL.Path)
			http.NotFound(w, r)
		}
	})
}

func TestGitHubComposeInvocationIsPinnedAndDirect(t *testing.T) {
	for _, test := range []struct {
		name    string
		config  string
		seconds string
	}{
		{name: "default", seconds: "120"},
		{name: "five minutes", config: "compose_wait_timeout: 5m\n", seconds: "300"},
		{name: "minutes and seconds", config: "compose_wait_timeout: 1m31s\n", seconds: "91"},
	} {
		t.Run(test.name, func(t *testing.T) {
			testGitHubComposeInvocation(t, test.config, test.seconds)
		})
	}
}

func testGitHubComposeInvocation(t *testing.T, config, seconds string) {
	t.Helper()
	dir := t.TempDir()
	snapshot := filepath.Join(dir, "snapshot")
	composeDir := filepath.Join(snapshot, "deploy")
	if err := os.MkdirAll(composeDir, 0700); err != nil {
		t.Fatal(err)
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	recordPath := filepath.Join(dir, "commands.json")
	t.Setenv("VETH_GITHUB_TEST_EXEC", "1")
	t.Setenv("VETH_GITHUB_TEST_RECORD", recordPath)
	t.Setenv("DOCKER_HOST", "tcp://wrong:1")
	t.Setenv("DOCKER_CONFIG", snapshot)
	t.Setenv("COMPOSE_FILE", "wrong.yaml")
	configPath := filepath.Join(dir, "github.yaml")
	if err := os.WriteFile(configPath, []byte("enabled: false\n"+config), 0600); err != nil {
		t.Fatal(err)
	}
	settings, err := loadGitHubConfig(configPath, true)
	if err != nil {
		t.Fatal(err)
	}
	settings.DockerExecutable = executable
	settings.stateDir = filepath.Join(dir, "state")
	d := &githubDeployer{settings: settings, endpoint: "unix:///var/run/docker.sock",
		docker: githubExecTestDocker(t),
		log:    slog.New(slog.NewTextHandler(io.Discard, nil))}
	project := githubProject{Name: "app", ComposeFile: "deploy/compose.yaml"}
	if err := d.applyCompose(context.Background(), project, snapshot); err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(recordPath)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	decoder := json.NewDecoder(file)
	base := []string{"--config", filepath.Join(d.settings.stateDir, "docker-config"),
		"--host", d.endpoint, "compose", "--project-name", "app", "--project-directory", composeDir,
		"--file", filepath.Join(snapshot, "deploy", "compose.yaml")}
	for _, action := range [][]string{
		{"config", "--format", "json"},
		{"up", "--detach", "--force-recreate", "--pull", "never", "--no-build", "--wait", "--wait-timeout", seconds},
	} {
		var record githubCommandRecord
		if err := decoder.Decode(&record); err != nil {
			t.Fatal(err)
		}
		want := append(append([]string(nil), base...), action...)
		if !reflect.DeepEqual(record.Args, want) || record.Dir != composeDir {
			t.Fatalf("unexpected Docker invocation: %+v", record)
		}
		for _, variable := range record.Env {
			if strings.HasPrefix(variable, "DOCKER_") || strings.HasPrefix(variable, "COMPOSE_") {
				t.Fatal("Docker/Compose environment override reached subprocess")
			}
		}
	}
	var extra githubCommandRecord
	if err := decoder.Decode(&extra); err != io.EOF {
		t.Fatal("unexpected extra Docker command")
	}
	t.Setenv("VETH_GITHUB_TEST_FAIL", "1")
	err = d.applyCompose(context.Background(), project, snapshot)
	if err == nil || !strings.Contains(err.Error(), "config failed") ||
		!strings.Contains(err.Error(), "exit code 7") || strings.Contains(err.Error(), "fake-sensitive") {
		t.Fatalf("Compose error missing or output leaked: %v", err)
	}
}
