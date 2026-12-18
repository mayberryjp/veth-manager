package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestGitHubConfigDefaults(t *testing.T) {
	filename := filepath.Join(t.TempDir(), "github.yaml")
	settings, err := loadGitHubConfig(filename, false)
	if err != nil || settings.Enabled || settings.interval != 5*time.Minute ||
		settings.timeout != 10*time.Minute || settings.DockerExecutable != "docker" {
		t.Fatalf("unexpected missing-file defaults: %+v, %v", settings, err)
	}
	if _, err := loadGitHubConfig(filename, true); err == nil {
		t.Fatal("explicit missing file accepted")
	}
	if err := os.WriteFile(filename, []byte(`enabled: true
api_token: fake-test-token
check_interval: 2s
projects:
  - name: app
    repository: example/app
`), 0600); err != nil {
		t.Fatal(err)
	}
	settings, err = loadGitHubConfig(filename, true)
	if err != nil {
		t.Fatal(err)
	}
	if settings.interval != 2*time.Second || settings.Projects[0].Ref != "main" ||
		settings.Projects[0].ComposeFile != "compose.yaml" {
		t.Fatalf("unexpected project defaults: %+v", settings)
	}
}

func TestGitHubConfigRejectsUnsafeOrAmbiguousInput(t *testing.T) {
	validProject := "projects:\n  - name: app\n    repository: example/app\n"
	cases := map[string]string{
		"unknown":           "enable: true\n",
		"duplicate":         "enabled: false\nenabled: true\n",
		"null root":         "null\n",
		"null string":       "api_token: null\n",
		"null projects":     "projects: null\n",
		"string boolean":    "enabled: 'false'\n",
		"number token":      "api_token: 123\n",
		"number interval":   "check_interval: 10\n",
		"fast interval":     "check_interval: 500ms\n",
		"bad timeout":       "deployment_timeout: 0s\n",
		"empty wait":        "compose_wait_timeout: ''\n",
		"zero wait":         "compose_wait_timeout: 0s\n",
		"negative wait":     "compose_wait_timeout: -1s\n",
		"fractional wait":   "compose_wait_timeout: 1500ms\n",
		"invalid wait":      "compose_wait_timeout: later\n",
		"numeric wait":      "compose_wait_timeout: 300\n",
		"null wait":         "compose_wait_timeout: null\n",
		"overflow wait":     "compose_wait_timeout: 999999999999h\n",
		"missing token":     "enabled: true\n" + validProject,
		"no projects":       "enabled: true\napi_token: fake\n",
		"empty executable":  "docker_executable: ''\n",
		"second document":   "enabled: false\n---\nenabled: false\n",
		"nested unknown":    validProject + "    unexpected: nope\n",
		"nested duplicate":  validProject + "    name: duplicate\n",
		"nested null":       validProject + "    ref: null\n",
		"sequence type":     "projects: [false]\n",
		"project name":      "projects:\n  - name: --host\n    repository: example/app\n",
		"repository URL":    "projects:\n  - name: app\n    repository: https://github.com/example/app\n",
		"duplicate names":   validProject + "  - name: app\n    repository: example/other\n",
		"yaml alias":        "api_token: &token fake\ncheck_interval: *token\n",
		"directory alone":   "directory: house\n",
		"repository alone":  "repository: owner/repo\n",
		"ref alone":         "ref: main\n",
		"directory escape":  "repository: owner/repo\ndirectory: ../house\n",
		"directory root":    "repository: owner/repo\ndirectory: /house\n",
		"directory URL":     "repository: https://github.com/owner/repo\ndirectory: house\n",
		"directory ref":     "repository: owner/repo\ndirectory: house\nref: 'bad ref'\n",
		"null excludes":     "exclude_projects: null\n",
		"scalar excludes":   "exclude_projects: portainer\n",
		"numeric exclude":   "exclude_projects: [123]\n",
		"null exclude":      "exclude_projects: [null]\n",
		"mapping exclude":   "exclude_projects: [{name: portainer}]\n",
		"invalid exclude":   "exclude_projects: [Portainer]\n",
		"duplicate exclude": "exclude_projects: [portainer, portainer]\n",
		"alias exclude":     "api_token: &name portainer\nexclude_projects: [*name]\n",
	}

	for _, compose := range []string{"../compose.yaml", "/compose.yaml", `C:\compose.yaml`,
		`dir\compose.yaml`, "dir/../compose.yaml", "./compose.yaml", "dir//compose.yaml"} {
		cases["path "+compose] = validProject + "    compose_file: '" + compose + "'\n"
	}
	for name, input := range cases {
		t.Run(name, func(t *testing.T) {
			filename := filepath.Join(t.TempDir(), "github.yaml")
			if err := os.WriteFile(filename, []byte(input), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := loadGitHubConfig(filename, true); err == nil {
				t.Fatal("invalid configuration accepted")
			}
		})
	}
}

func TestGitHubDirectoryConfig(t *testing.T) {
	filename := filepath.Join(t.TempDir(), "github.yaml")
	if err := os.WriteFile(filename, []byte("enabled: true\napi_token: fake\nrepository: mayberryjp/dockercompose\ndirectory: house\nexclude_projects: [portainer]\n"), 0600); err != nil {
		t.Fatal(err)
	}
	settings, err := loadGitHubConfig(filename, true)
	if err != nil {
		t.Fatal(err)
	}
	if settings.Ref != "main" || settings.Directory != "house" || len(settings.Projects) != 0 {
		t.Fatalf("unexpected directory settings: %+v", settings)
	}
	if len(settings.ExcludeProjects) != 1 || settings.ExcludeProjects[0] != "portainer" {
		t.Fatalf("unexpected excluded projects: %v", settings.ExcludeProjects)
	}
}

func TestGitHubConfigErrorsDoNotEchoSecrets(t *testing.T) {
	for _, input := range []string{"api_token: [fake-sensitive-test-token\n",
		"api_token: fake-sensitive-test-token\napi_token: fake-sensitive-test-token\n"} {
		filename := filepath.Join(t.TempDir(), "github.yaml")
		if err := os.WriteFile(filename, []byte(input), 0600); err != nil {
			t.Fatal(err)
		}
		_, err := loadGitHubConfig(filename, true)
		if err == nil || strings.Contains(err.Error(), "fake-sensitive-test-token") {
			t.Fatalf("expected redacted parse error, got %v", err)
		}
	}
}
