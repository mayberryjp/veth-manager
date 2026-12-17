package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestProposeRulesCLI(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "drops.log")
	config := filepath.Join(dir, "firewall.yaml")
	now := time.Now()
	record := func(when time.Time) string {
		return when.Format(time.Stamp) + ` host veth-manager[1]: DROP IF="app" DIR=ingress SRC=10.0.0.1 DST=203.0.113.1 PROTO=6 SPT=123 DPT=443 LEN=40 RULE="default" REASON=default-deny TIME=` + when.Format(time.RFC3339Nano) + "\n"
	}
	if err := os.WriteFile(path, []byte(record(now.Add(-time.Hour))+record(now.Add(-48*time.Hour))), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(config, []byte("drop_log: drops.log\n"), 0600); err != nil {
		t.Fatal(err)
	}
	managerPath := filepath.Join(dir, "manager.yaml")
	runCLI := func(text string) (string, error) {
		t.Helper()
		if err := os.WriteFile(managerPath, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(os.Args[0], "-test.run=^TestSandoSyncCLIHelper$", "--")
		cmd.Env = append(os.Environ(), "VETH_SANDO_CLI_TEST=1", "VETH_MANAGER_CONFIG="+managerPath)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	for _, tc := range []struct {
		config  string
		packets string
	}{
		{"operation: propose-rules\nrule_analysis:\n  log: '" + path + "'\n", "1"},
		{"operation: propose-rules\nrule_analysis:\n  since: 7d\n  sort: bytes\n", "2"},
		{"operation: propose-rules\nrule_analysis:\n  log: '" + path + "'\n  since: 168h\n", "2"},
	} {
		out, err := runCLI(tc.config)
		lines := strings.Split(strings.TrimSpace(out), "\n")
		if err != nil || len(lines) != 2 || strings.Fields(lines[1])[0] != tc.packets {
			t.Fatalf("configuration %s: %q %v", tc.config, out, err)
		}
		if !strings.HasSuffix(lines[0], "LAST_SEEN") ||
			!strings.HasSuffix(lines[1], "60 minutes ago") {
			t.Fatalf("CLI missing last seen timestamp: %q", out)
		}
	}
	for _, text := range []string{
		"operation: invalid\n",
		"operation: propose-rules\ndry_run: true\n",
		"operation: propose-rules\nrule_analysis:\n  since: 0d\n",
		"operation: propose-rules\nrule_analysis:\n  sort: invalid\n",
		"operation: propose-rules\nrule_analysis:\n  log: '" + filepath.Join(dir, "missing.log") + "'\n",
	} {
		if out, err := runCLI(text); err == nil || strings.Contains(out, "PACKETS") {
			t.Fatalf("invalid configuration %s: %q %v", text, out, err)
		}
	}
}
