package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"strings"
	"time"
	"unicode"

	"gopkg.in/yaml.v3"
)

const defaultGitHubConfig = "/etc/veth-manager/github.yaml"
const defaultGitHubStateDir = "/var/lib/veth-manager/github"

type githubConfig struct {
	Enabled            bool            `yaml:"enabled"`
	APIToken           string          `yaml:"api_token"`
	CheckInterval      string          `yaml:"check_interval"`
	DeploymentTimeout  string          `yaml:"deployment_timeout"`
	ComposeWaitTimeout string          `yaml:"compose_wait_timeout"`
	DockerExecutable   string          `yaml:"docker_executable"`
	Repository         string          `yaml:"repository"`
	Ref                string          `yaml:"ref"`
	Directory          string          `yaml:"directory"`
	Projects           []githubProject `yaml:"projects"`
	ExcludeProjects    []string        `yaml:"exclude_projects"`
	interval           time.Duration
	timeout            time.Duration
	waitTimeout        time.Duration
	stateDir           string
}

type githubProject struct {
	Name        string `yaml:"name" json:"name"`
	Repository  string `yaml:"repository" json:"repository"`
	Ref         string `yaml:"ref" json:"ref"`
	ComposeFile string `yaml:"compose_file" json:"compose_file"`
}

var githubProjectName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*$`)
var githubRepository = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9][A-Za-z0-9_.-]*$`)

func githubRelativePath(value string) bool {
	if value == "" || path.IsAbs(value) || strings.ContainsAny(value, "\\:\x00") {
		return false
	}
	for _, part := range strings.Split(value, "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return true
}

// Inspect nodes before decoding: yaml.v3 otherwise accepts nulls and some
// non-string scalars in string fields. Aliases and merge keys are not supported.
func githubMapping(node *yaml.Node, fields map[string]string) error {
	if node.Kind != yaml.MappingNode || node.Tag != "!!map" {
		return fmt.Errorf("GitHub configuration requires mappings")
	}
	seen := make(map[string]bool)
	for i := 0; i < len(node.Content); i += 2 {
		key, value := node.Content[i], node.Content[i+1]
		if key.Kind != yaml.ScalarNode || key.Tag != "!!str" {
			return fmt.Errorf("GitHub configuration keys must be strings")
		}
		tag, ok := fields[key.Value]
		if !ok || seen[key.Value] {
			return fmt.Errorf("GitHub configuration has an unknown or duplicate field")
		}
		seen[key.Value] = true
		if value.Tag != tag || (tag == "!!seq" && value.Kind != yaml.SequenceNode) ||
			(tag != "!!seq" && value.Kind != yaml.ScalarNode) {
			return fmt.Errorf("GitHub configuration field %s has an invalid type", key.Value)
		}
		if tag == "!!seq" {
			for _, project := range value.Content {
				if key.Value == "exclude_projects" {
					if project.Kind != yaml.ScalarNode || project.Tag != "!!str" {
						return fmt.Errorf("GitHub exclude_projects requires literal project name strings")
					}
					continue
				}
				if err := githubMapping(project, map[string]string{
					"name": "!!str", "repository": "!!str", "ref": "!!str", "compose_file": "!!str",
				}); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func loadGitHubConfig(filename string, explicit bool) (githubConfig, error) {
	c := githubConfig{CheckInterval: "5m", DeploymentTimeout: "10m", ComposeWaitTimeout: "2m", DockerExecutable: "docker",
		interval: 5 * time.Minute, timeout: 10 * time.Minute, waitTimeout: 2 * time.Minute, stateDir: defaultGitHubStateDir}
	f, err := os.Open(filename)
	if errors.Is(err, os.ErrNotExist) && !explicit {
		return c, nil
	}
	if err != nil {
		return c, fmt.Errorf("read GitHub configuration: %w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, (1<<20)+1))
	if err != nil || len(data) > 1<<20 {
		return c, fmt.Errorf("GitHub configuration cannot be read or exceeds 1 MiB")
	}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	var document yaml.Node
	if err := decoder.Decode(&document); err != nil || len(document.Content) != 1 {
		return c, fmt.Errorf("invalid GitHub YAML configuration")
	}
	if err := decoder.Decode(new(yaml.Node)); err != io.EOF {
		return c, fmt.Errorf("GitHub configuration must contain one YAML document")
	}
	root := document.Content[0]
	if err := githubMapping(root, map[string]string{
		"enabled": "!!bool", "api_token": "!!str", "check_interval": "!!str",
		"deployment_timeout": "!!str", "docker_executable": "!!str", "projects": "!!seq",
		"repository": "!!str", "ref": "!!str", "directory": "!!str",
		"exclude_projects":     "!!seq",
		"compose_wait_timeout": "!!str",
	}); err != nil {
		return c, err
	}
	if err := root.Decode(&c); err != nil {
		return c, fmt.Errorf("invalid GitHub configuration values")
	}
	if err := c.validate(); err != nil {
		return c, err
	}
	return c, nil
}

func (c *githubConfig) validate() error {
	var err error
	c.interval, err = time.ParseDuration(c.CheckInterval)
	if err != nil || c.interval < time.Second {
		return fmt.Errorf("GitHub check_interval must be a duration of at least 1s")
	}
	c.timeout, err = time.ParseDuration(c.DeploymentTimeout)
	if err != nil || c.timeout <= 0 {
		return fmt.Errorf("GitHub deployment_timeout must be a positive duration")
	}
	c.waitTimeout, err = time.ParseDuration(c.ComposeWaitTimeout)
	if err != nil || c.waitTimeout < time.Second || c.waitTimeout%time.Second != 0 {
		return fmt.Errorf("GitHub compose_wait_timeout must be a duration of at least 1s in whole seconds")
	}
	if strings.TrimSpace(c.DockerExecutable) == "" || strings.ContainsRune(c.DockerExecutable, '\x00') {
		return fmt.Errorf("GitHub docker_executable must not be empty")
	}
	if c.Enabled && (strings.TrimSpace(c.APIToken) == "" || (len(c.Projects) == 0 && c.Directory == "")) {
		return fmt.Errorf("enabled GitHub deployment requires api_token and projects or a repository directory")
	}
	if strings.ContainsAny(c.APIToken, "\r\n") {
		return fmt.Errorf("GitHub api_token must not contain newlines")
	}
	if c.Repository != "" || c.Directory != "" || c.Ref != "" {
		if !githubRepository.MatchString(c.Repository) || !githubRelativePath(c.Directory) {
			return fmt.Errorf("GitHub folder discovery requires repository owner/repo and a repository-relative directory without traversal")
		}
		if c.Ref == "" {
			c.Ref = "main"
		}
		if !githubValidRef(c.Ref) {
			return fmt.Errorf("GitHub directory ref is invalid")
		}
	}
	excluded := make(map[string]bool)
	for _, name := range c.ExcludeProjects {
		if !githubProjectName.MatchString(name) || excluded[name] {
			return fmt.Errorf("GitHub exclude_projects requires unique lowercase Compose project names")
		}
		excluded[name] = true
	}
	seen := make(map[string]bool)
	for i := range c.Projects {
		p := &c.Projects[i]
		if p.Ref == "" {
			p.Ref = "main"
		}
		if p.ComposeFile == "" {
			p.ComposeFile = "compose.yaml"
		}
		if !githubProjectName.MatchString(p.Name) || seen[p.Name] {
			return fmt.Errorf("GitHub projects require unique lowercase Compose project names")
		}
		seen[p.Name] = true
		if !githubRepository.MatchString(p.Repository) {
			return fmt.Errorf("GitHub project repository must be owner/repo")
		}
		if !githubValidRef(p.Ref) {
			return fmt.Errorf("GitHub project ref is invalid")
		}
		if !githubRelativePath(p.ComposeFile) {
			return fmt.Errorf("GitHub compose_file must be a repository-relative path without traversal")
		}
	}
	return nil
}

func githubValidRef(ref string) bool {
	return len(ref) <= 1024 && !strings.ContainsFunc(ref, func(r rune) bool {
		return unicode.IsControl(r) || unicode.IsSpace(r)
	})
}
