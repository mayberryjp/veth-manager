//go:build linux

package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestGitHubComposeCancellationStopsPlugin(t *testing.T) {
	for _, phase := range []string{"config", "up"} {
		for _, deadline := range []bool{false, true} {
			name := phase + "/cancel"
			if deadline {
				name = phase + "/deadline"
			}
			t.Run(name, func(t *testing.T) {
				dir := t.TempDir()
				executable, err := os.Executable()
				if err != nil {
					t.Fatal(err)
				}
				record := filepath.Join(dir, "commands.json")
				t.Setenv("VETH_GITHUB_TEST_EXEC", "1")
				t.Setenv("VETH_GITHUB_TEST_RECORD", record)
				t.Setenv("VETH_GITHUB_TEST_BLOCK_PHASE", phase)
				t.Setenv("VETH_GITHUB_TEST_CHILD", "")
				t.Setenv("GORACE", "atexit_sleep_ms=0")
				d := &githubDeployer{
					settings: githubConfig{DockerExecutable: executable, stateDir: dir, waitTimeout: time.Second},
					endpoint: "unix:///var/run/docker.sock",
					docker:   githubExecTestDocker(t),
					log:      slog.New(slog.NewTextHandler(io.Discard, nil)),
				}
				ctx, cancel := context.WithCancel(context.Background())
				want := context.Canceled
				if deadline {
					cancel()
					ctx, cancel = context.WithTimeout(context.Background(), 3*time.Second)
					want = context.DeadlineExceeded
				}
				defer cancel()
				done := make(chan error, 1)
				go func() {
					done <- d.applyCompose(ctx, githubProject{Name: "app", ComposeFile: "compose.yaml"}, dir)
				}()
				var pids []int
				t.Cleanup(func() {
					cancel()
					for _, pid := range pids {
						if err := syscall.Kill(pid, syscall.SIGKILL); err != nil && !errors.Is(err, syscall.ESRCH) {
							t.Errorf("clean up helper process %d: %v", pid, err)
						}
					}
					select {
					case <-done:
					case <-time.After(3 * time.Second):
						t.Error("Compose command did not return after helper cleanup")
					}
				})
				readyBy := time.Now().Add(2 * time.Second)
				for {
					data, err := os.ReadFile(record + ".child")
					if err == nil {
						if err := json.Unmarshal(data, &pids); err != nil {
							t.Fatal(err)
						}
						if len(pids) != 2 || pids[0] <= 0 || pids[1] <= 0 {
							t.Fatalf("invalid helper PIDs: %v", pids)
						}
						break
					}
					if !errors.Is(err, os.ErrNotExist) {
						t.Fatal(err)
					}
					if time.Now().After(readyBy) {
						t.Fatal("Compose plugin helper did not become ready")
					}
					time.Sleep(10 * time.Millisecond)
				}
				if !deadline {
					cancel()
				}
				select {
				case err := <-done:
					done <- err
					if !errors.Is(err, want) {
						t.Fatalf("expected %v, got %v", want, err)
					}
				case <-time.After(4 * time.Second):
					t.Fatal("Compose command exceeded cancellation bound")
				}
				stoppedBy := time.Now().Add(time.Second)
				for {
					status, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pids[1]), "status"))
					if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ESRCH) ||
						err == nil && strings.Contains(string(status), "State:\tZ") {
						break
					}
					if err != nil {
						t.Fatal(err)
					}
					if time.Now().After(stoppedBy) {
						t.Fatal("Compose plugin survived command cancellation")
					}
					time.Sleep(10 * time.Millisecond)
				}
			})
		}
	}
}
