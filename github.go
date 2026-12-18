package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

type githubState struct {
	Identity string `json:"identity"`
	Hash     string `json:"hash"`
	Revision string `json:"revision"`
}

type githubDeployer struct {
	settings         githubConfig
	endpoint         string
	log              *slog.Logger
	client           *http.Client
	docker           *dockerClient
	apiBase          string
	mu               sync.Mutex
	apply            func(context.Context, githubProject, string) error
	save             func(string, githubState) error
	cleanup          func(string) error
	progressInterval time.Duration
}

type githubProjectOutcome string

const (
	githubUnchanged githubProjectOutcome = "unchanged"
	githubDeployed  githubProjectOutcome = "deployed"
	githubPlanned   githubProjectOutcome = "planned"
	githubFailed    githubProjectOutcome = "failed"
)

var githubRevision = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64})$`)
var githubDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)

func newGitHubDeployer(settings githubConfig, endpoint string, log *slog.Logger) (*githubDeployer, error) {
	if err := settings.validate(); err != nil {
		return nil, err
	}
	endpoint, err := githubDockerHost(endpoint)
	if err != nil {
		return nil, err
	}
	if settings.stateDir == "" {
		settings.stateDir = defaultGitHubStateDir
	}
	settings.stateDir, err = filepath.Abs(settings.stateDir)
	if err != nil {
		return nil, fmt.Errorf("resolve GitHub state directory failed")
	}
	if strings.ContainsAny(settings.DockerExecutable, `/\`) && !filepath.IsAbs(settings.DockerExecutable) {
		settings.DockerExecutable, err = filepath.Abs(settings.DockerExecutable)
		if err != nil {
			return nil, fmt.Errorf("resolve GitHub Docker executable failed")
		}
	}
	if log == nil {
		log = slog.Default()
	}
	d := &githubDeployer{settings: settings, endpoint: endpoint, log: log,
		client: &http.Client{Timeout: 2 * time.Minute}, apiBase: "https://api.github.com",
		cleanup: os.RemoveAll}
	d.docker, err = newDockerEndpoint(endpoint)
	if err != nil {
		return nil, err
	}
	d.apply = d.applyCompose
	d.save = func(filename string, state githubState) error {
		return saveGitHubStateLogged(filename, state, d.log)
	}
	return d, nil
}

func githubDockerHost(value string) (string, error) {
	if strings.HasPrefix(value, "/") {
		value = "unix://" + value
	}
	host, err := url.Parse(value)
	if err == nil && host.User == nil && host.RawQuery == "" && host.Fragment == "" {
		switch host.Scheme {
		case "unix":
			if host.Host == "" && strings.HasPrefix(host.Path, "/") && host.Path != "/" {
				return value, nil
			}
		case "tcp":
			name, port, splitErr := net.SplitHostPort(host.Host)
			number, portErr := strconv.Atoi(port)
			if splitErr == nil && portErr == nil && name != "" && number >= 1 && number <= 65535 && host.Path == "" {
				return value, nil
			}
		}
	}
	return "", fmt.Errorf("GitHub Docker endpoint must be an absolute Unix socket path, unix:///path, or tcp://host:port")
}

func (d *githubDeployer) request(ctx context.Context, route string) (*http.Response, error) {
	base, err := url.Parse(d.apiBase)
	if err != nil || base.Host == "" || base.User != nil ||
		(base.Scheme != "https" && base.Scheme != "http") {
		return nil, fmt.Errorf("invalid GitHub API origin")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(d.apiBase, "/")+route, nil)
	if err != nil {
		return nil, fmt.Errorf("construct GitHub API request failed")
	}
	req.Header.Set("Authorization", "Bearer "+d.settings.APIToken)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "veth-manager")
	client := *d.client
	if client.Timeout <= 0 || client.Timeout > 2*time.Minute {
		client.Timeout = 2 * time.Minute
	}
	client.CheckRedirect = func(next *http.Request, via []*http.Request) error {
		if len(via) >= 5 || next.URL.User != nil ||
			(next.URL.Scheme != "https" && next.URL.Scheme != "http") ||
			(base.Scheme == "https" && next.URL.Scheme != "https") {
			return fmt.Errorf("GitHub redirect refused")
		}
		// Go's default redirect policy trusts subdomains. Tokens here are
		// authorized only for this exact API origin, never codeload or a CDN.
		next.Header.Del("Authorization")
		if next.URL.Scheme == base.Scheme && strings.EqualFold(next.URL.Host, base.Host) {
			next.Header.Set("Authorization", "Bearer "+d.settings.APIToken)
		}
		return nil
	}
	response, err := client.Do(req)
	if err != nil {
		// URLs, response bodies, and transport error strings can contain secrets.
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("GitHub API request failed")
	}
	if response.StatusCode != http.StatusOK {
		response.Body.Close()
		return nil, fmt.Errorf("GitHub API returned HTTP %d", response.StatusCode)
	}
	return response, nil
}

func (d *githubDeployer) revision(ctx context.Context, project githubProject) (string, error) {
	response, err := d.request(ctx, "/repos/"+project.Repository+"/commits/"+url.PathEscape(project.Ref))
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, (1<<20)+1))
	if err != nil || len(data) > 1<<20 {
		return "", fmt.Errorf("invalid or oversized GitHub commit response")
	}
	var commit struct {
		SHA string `json:"sha"`
	}
	if json.Unmarshal(data, &commit) != nil || !githubRevision.MatchString(commit.SHA) {
		return "", fmt.Errorf("GitHub commit response has an invalid revision")
	}
	return commit.SHA, nil
}

func (d *githubDeployer) identity(project githubProject) string {
	data, _ := json.Marshal(struct {
		Project  githubProject
		Endpoint string
	}{project, d.endpoint})
	hash := sha256.Sum256(data)
	return hex.EncodeToString(hash[:])
}

func readGitHubState(filename string) (*githubState, error) {
	file, err := os.Open(filename)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read GitHub deployment state failed")
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, 4097))
	if err != nil || len(data) > 4096 {
		return nil, fmt.Errorf("invalid GitHub deployment state")
	}
	var state githubState
	if json.Unmarshal(data, &state) != nil || !githubDigest.MatchString(state.Identity) ||
		!githubDigest.MatchString(state.Hash) || !githubRevision.MatchString(state.Revision) {
		return nil, fmt.Errorf("invalid GitHub deployment state")
	}
	return &state, nil
}

func saveGitHubState(filename string, state githubState) error {
	return saveGitHubStateLogged(filename, state, slog.Default())
}

func saveGitHubStateLogged(filename string, state githubState, log *slog.Logger) error {
	data, err := json.Marshal(state)
	if err != nil {
		return fmt.Errorf("encode GitHub state failed")
	}
	file, err := os.CreateTemp(filepath.Dir(filename), ".state-*")
	if err != nil {
		return fmt.Errorf("create GitHub state failed")
	}
	defer func() {
		if err := os.Remove(file.Name()); err != nil && !errors.Is(err, os.ErrNotExist) {
			log.Warn("GitHub temporary state cleanup failed")
		}
	}()
	err = file.Chmod(0600)
	if err == nil {
		_, err = file.Write(data)
	}
	if err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	if err != nil || closeErr != nil {
		return fmt.Errorf("write GitHub state failed")
	}
	if err := os.Rename(file.Name(), filename); err != nil {
		return fmt.Errorf("replace GitHub state failed")
	}
	// Linux is the deployment platform. Sync the directory entry as well as
	// the file before allowing Docker mutations after a pending-marker write.
	if runtime.GOOS == "linux" {
		directory, err := os.Open(filepath.Dir(filename))
		if err != nil {
			return fmt.Errorf("open GitHub state directory for synchronization failed")
		}
		syncErr := directory.Sync()
		closeErr := directory.Close()
		if syncErr != nil || closeErr != nil {
			return fmt.Errorf("synchronize GitHub state directory failed")
		}
	}
	return nil
}

func githubFileHash(filename string) (string, error) {
	file, err := os.Open(filename)
	if err != nil {
		return "", fmt.Errorf("open watched GitHub Compose file failed")
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return "", fmt.Errorf("watched GitHub Compose file must be regular")
	}
	hash := sha256.New()
	if _, err := io.Copy(hash, io.LimitReader(file, githubMaxExtractedBytes+1)); err != nil {
		return "", fmt.Errorf("hash watched GitHub Compose file failed")
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

// run performs one check. The caller owns polling and cancellation; it does not
// depend on container recovery, service invocation state, or flow processing.
func (d *githubDeployer) run(ctx context.Context, dryRun bool) (problem error) {
	if !d.settings.Enabled {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	started := time.Now()
	d.log.Info("GitHub Compose check started", "dry_run", dryRun)
	var deployed, unchanged, excluded, failed, planned, total int
	defer func() {
		status := "success"
		if problem != nil {
			status = "failed"
		}
		if ctx.Err() != nil {
			status = "canceled"
		}
		d.log.Info("GitHub Compose check completed", "status", status, "projects", total,
			"deployed", deployed, "unchanged", unchanged, "excluded", excluded, "failed", failed,
			"planned", planned, "unchecked", total-deployed-unchanged-excluded-failed-planned,
			"duration_ms", time.Since(started).Milliseconds(), "dry_run", dryRun)
	}()
	projects := append([]githubProject(nil), d.settings.Projects...)
	var discovered []githubProject
	var snapshot, revision string
	if d.settings.Directory != "" {
		var cleanup func()
		var err error
		discovered, snapshot, revision, cleanup, err = d.directoryProjects(ctx, dryRun)
		if err != nil {
			return fmt.Errorf("GitHub directory discovery: %w", err)
		}
		defer cleanup()
		seen := make(map[string]bool)
		for _, project := range append(append([]githubProject(nil), projects...), discovered...) {
			if slices.Contains(d.settings.ExcludeProjects, project.Name) {
				continue
			}
			if seen[project.Name] {
				return fmt.Errorf("GitHub discovery requires unique project names; duplicate %s", project.Name)
			}
			seen[project.Name] = true
		}
	}
	var failures []error
	explicitCount := len(projects)
	total = len(projects) + len(discovered)
	for i, project := range append(projects, discovered...) {
		if ctx.Err() != nil {
			return errors.Join(append(failures, ctx.Err())...)
		}
		if slices.Contains(d.settings.ExcludeProjects, project.Name) {
			d.log.Info("GitHub Compose project excluded", "project", project.Name)
			excluded++
			continue
		}
		check, cancel := context.WithTimeout(ctx, d.settings.timeout)
		projectStarted := time.Now()
		var err error
		var outcome githubProjectOutcome
		if i >= explicitCount {
			outcome, err = d.checkProjectSnapshot(check, project, revision, snapshot, dryRun)
		} else {
			outcome, err = d.checkProject(check, project, dryRun)
		}
		cancel()
		if err != nil {
			failed++
			d.log.Error("GitHub Compose project failed; deployment remains pending for retry",
				"project", project.Name, "error", err, "duration_ms", time.Since(projectStarted).Milliseconds())
			failures = append(failures, fmt.Errorf("GitHub project %s: %w", project.Name, err))
			if outcome == githubFailed {
				d.logProjectStatus(ctx, project)
			}
			continue
		}
		switch outcome {
		case githubDeployed:
			deployed++
		case githubPlanned:
			planned++
		case githubUnchanged:
			unchanged++
		default:
			failed++
			err := fmt.Errorf("GitHub project %s returned an invalid check outcome", project.Name)
			d.log.Error("GitHub Compose project check failed", "project", project.Name, "error", err)
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
}

func (d *githubDeployer) checkProject(ctx context.Context, project githubProject, dryRun bool) (githubProjectOutcome, error) {
	revision, err := d.revision(ctx, project)
	if err != nil {
		return "", err
	}
	return d.checkProjectSnapshot(ctx, project, revision, "", dryRun)
}

func (d *githubDeployer) checkProjectSnapshot(ctx context.Context, project githubProject, revision, source string, dryRun bool) (githubProjectOutcome, error) {
	identity := d.identity(project)
	statePath := filepath.Join(d.settings.stateDir, identity+".json")
	pendingPath := filepath.Join(d.settings.stateDir, identity+".pending")
	state, err := readGitHubState(statePath)
	if err != nil {
		return "", err
	}
	pending, err := readGitHubState(pendingPath)
	if err != nil {
		return "", err
	}
	if pending != nil && pending.Identity != identity {
		return "", fmt.Errorf("GitHub pending deployment identity does not match project")
	}
	if pending == nil && state != nil && state.Identity == identity && state.Revision == revision {
		return githubUnchanged, nil
	}
	reason := "compose_changed"
	if state == nil {
		reason = "first_deployment"
	}
	if pending != nil {
		reason = "pending_retry"
	}
	// A dry run may read GitHub but must not deploy or create persistent files.
	// The archive is streamed into a private staging directory only for real runs.
	if dryRun {
		d.log.Info("GitHub revision requires content check", "project", project.Name,
			"compose_file", project.ComposeFile, "dry_run", true)
		return githubPlanned, nil
	}
	if source != "" {
		hash, err := githubFileHash(filepath.Join(source, filepath.FromSlash(project.ComposeFile)))
		if err != nil {
			return "", err
		}
		if pending == nil && state != nil && state.Identity == identity && state.Hash == hash {
			return githubUnchanged, nil
		}
		return d.deploySnapshot(ctx, project, source, statePath, pendingPath, reason,
			githubState{Identity: identity, Hash: hash, Revision: revision})
	}
	parent := filepath.Join(d.settings.stateDir, "workspaces", identity)
	if err := os.MkdirAll(parent, 0700); err != nil {
		return "", fmt.Errorf("create GitHub workspace failed")
	}
	stage, err := os.MkdirTemp(parent, ".fetch-")
	if err != nil {
		return "", fmt.Errorf("create GitHub staging directory failed")
	}
	defer func() {
		if err := d.cleanup(stage); err != nil {
			// Filesystem errors can include repository-controlled filenames.
			d.log.Warn("GitHub staging cleanup failed", "project", project.Name)
		}
	}()
	response, err := d.request(ctx, "/repos/"+project.Repository+"/tarball/"+revision)
	if err != nil {
		return "", err
	}
	err = extractGitHubArchive(response.Body, stage)
	response.Body.Close()
	if err != nil {
		return "", err
	}
	hash, err := githubFileHash(filepath.Join(stage, filepath.FromSlash(project.ComposeFile)))
	if err != nil {
		return "", err
	}
	if pending == nil && state != nil && state.Identity == identity && state.Hash == hash {
		return githubUnchanged, nil
	}
	// A snapshot can itself be a bind-mount source for a non-root container.
	// Its private ancestors protect host access; its repository root needs the
	// same ordinary directory permissions as the extracted subdirectories.
	if err := os.Chmod(stage, 0755); err != nil {
		return "", fmt.Errorf("set GitHub snapshot directory permissions failed")
	}
	snapshot := filepath.Join(parent, revision)
	if _, err := os.Stat(snapshot); err == nil {
		existing, err := githubFileHash(filepath.Join(snapshot, filepath.FromSlash(project.ComposeFile)))
		if err != nil || existing != hash {
			return "", fmt.Errorf("existing immutable GitHub snapshot does not match revision")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("inspect GitHub snapshot failed")
	} else if err := os.Rename(stage, snapshot); err != nil {
		return "", fmt.Errorf("finalize immutable GitHub snapshot failed")
	}
	// Never remove finalized snapshots, even on failure: a partial Compose up
	// or a failed state write may already have containers bind-mounting them.
	return d.deploySnapshot(ctx, project, snapshot, statePath, pendingPath, reason,
		githubState{Identity: identity, Hash: hash, Revision: revision})
}

func (d *githubDeployer) deploySnapshot(ctx context.Context, project githubProject, snapshot, statePath, pendingPath, reason string, next githubState) (githubProjectOutcome, error) {
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	// A failed up may already have changed Docker. Persist this before invoking
	// Compose so a later source revert cannot incorrectly reuse the last success.
	if err := saveGitHubStateLogged(pendingPath, next, d.log); err != nil {
		return "", fmt.Errorf("mark GitHub deployment pending: %w", err)
	}
	started := time.Now()
	d.log.Info("GitHub Compose deployment started", "project", project.Name, "revision", next.Revision,
		"compose_file", project.ComposeFile, "reason", reason, "timeout", d.settings.DeploymentTimeout)
	if err := d.apply(ctx, project, snapshot); err != nil {
		return githubFailed, err
	}
	if err := d.save(statePath, next); err != nil {
		return githubFailed, err
	}
	if err := os.Remove(pendingPath); err != nil {
		return githubFailed, fmt.Errorf("clear GitHub pending deployment failed")
	}
	d.log.Info("GitHub Compose deployment applied", "project", project.Name, "revision", next.Revision,
		"duration_ms", time.Since(started).Milliseconds())
	return githubDeployed, nil
}

// Each direct child with a services mapping is an independent Compose project.
// Supporting YAML files without services are not deployment entrypoints.
func (d *githubDeployer) discoverProjects(snapshot string) ([]githubProject, error) {
	folder := filepath.Join(snapshot, filepath.FromSlash(d.settings.Directory))
	entries, err := os.ReadDir(folder)
	if err != nil {
		return nil, fmt.Errorf("read configured GitHub directory failed")
	}
	var projects []githubProject
	for _, entry := range entries {
		extension := filepath.Ext(entry.Name())
		if entry.IsDir() || (extension != ".yaml" && extension != ".yml") {
			continue
		}
		file, err := os.Open(filepath.Join(folder, entry.Name()))
		if err != nil {
			return nil, fmt.Errorf("read GitHub directory YAML failed")
		}
		var document yaml.Node
		decoder := yaml.NewDecoder(file)
		err = decoder.Decode(&document)
		if err == nil {
			if decoder.Decode(new(yaml.Node)) != io.EOF {
				err = fmt.Errorf("multiple YAML documents")
			}
		}
		closeErr := file.Close()
		if err == io.EOF {
			continue
		}
		if err != nil || closeErr != nil || len(document.Content) != 1 {
			return nil, fmt.Errorf("invalid YAML in GitHub directory")
		}
		root := document.Content[0]
		if root.Kind != yaml.MappingNode {
			continue
		}
		name := strings.TrimSuffix(entry.Name(), extension)
		services := false
		var declaredName *yaml.Node
		seen := make(map[string]bool)
		for i := 0; i < len(root.Content); i += 2 {
			key, value := root.Content[i], root.Content[i+1]
			if key.Kind != yaml.ScalarNode || key.Tag != "!!str" || seen[key.Value] {
				return nil, fmt.Errorf("GitHub directory YAML has invalid or duplicate keys")
			}
			seen[key.Value] = true
			switch key.Value {
			case "services":
				if value.Kind != yaml.MappingNode || value.Tag != "!!map" {
					return nil, fmt.Errorf("GitHub Compose services must be a mapping")
				}
				services = true
			case "name":
				declaredName = value
			}
		}
		if !services {
			continue
		}
		if declaredName != nil {
			if declaredName.Kind != yaml.ScalarNode || declaredName.Tag != "!!str" {
				return nil, fmt.Errorf("GitHub Compose name must be a literal string")
			}
			name = declaredName.Value
		}
		if !githubProjectName.MatchString(name) {
			return nil, fmt.Errorf("GitHub discovered project name must be a literal lowercase Compose project name")
		}
		projects = append(projects, githubProject{Name: name, Repository: d.settings.Repository,
			Ref: d.settings.Ref, ComposeFile: d.settings.Directory + "/" + entry.Name()})
	}
	if len(projects) == 0 {
		return nil, fmt.Errorf("configured GitHub directory contains no Compose files")
	}
	return projects, nil
}

func (d *githubDeployer) directoryProjects(ctx context.Context, dryRun bool) ([]githubProject, string, string, func(), error) {
	check, cancel := context.WithTimeout(ctx, d.settings.timeout)
	defer cancel()
	project := githubProject{Repository: d.settings.Repository, Ref: d.settings.Ref}
	revision, err := d.revision(check, project)
	if err != nil {
		return nil, "", "", nil, err
	}
	// Directory snapshots are shared by all projects, but never by different
	// sources. Finalize them atomically before any Compose call can use them.
	source, _ := json.Marshal([]string{d.settings.Repository, d.settings.Ref, d.settings.Directory})
	digest := sha256.Sum256(source)
	parent := filepath.Join(d.settings.stateDir, "workspaces", "directories", hex.EncodeToString(digest[:]))
	snapshot := filepath.Join(parent, revision)
	noop := func() {}
	if !dryRun {
		if _, err := os.Stat(snapshot); err == nil {
			projects, err := d.discoverProjects(snapshot)
			return projects, snapshot, revision, noop, err
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, "", "", nil, fmt.Errorf("inspect GitHub directory snapshot failed")
		}
		if err := os.MkdirAll(parent, 0700); err != nil {
			return nil, "", "", nil, fmt.Errorf("create GitHub directory workspace failed")
		}
	} else {
		parent = ""
	}
	stage, err := os.MkdirTemp(parent, ".github-directory-")
	if err != nil {
		return nil, "", "", nil, fmt.Errorf("create GitHub directory staging failed")
	}
	cleanup := func() {
		if err := d.cleanup(stage); err != nil {
			d.log.Warn("GitHub directory staging cleanup failed")
		}
	}
	keep := false
	defer func() {
		if !keep {
			cleanup()
		}
	}()
	response, err := d.request(check, "/repos/"+project.Repository+"/tarball/"+revision)
	if err != nil {
		return nil, "", "", nil, err
	}
	err = extractGitHubArchive(response.Body, stage)
	response.Body.Close()
	if err != nil {
		return nil, "", "", nil, err
	}
	projects, err := d.discoverProjects(stage)
	if err != nil {
		return nil, "", "", nil, err
	}
	if dryRun {
		keep = true
		return projects, stage, revision, cleanup, nil
	}
	if err := os.Chmod(stage, 0755); err != nil {
		return nil, "", "", nil, fmt.Errorf("set GitHub directory snapshot permissions failed")
	}
	if err := os.Rename(stage, snapshot); err != nil {
		return nil, "", "", nil, fmt.Errorf("finalize GitHub directory snapshot failed")
	}
	return projects, snapshot, revision, noop, nil
}

func githubDockerEnvironment(environ []string) []string {
	result := make([]string, 0, len(environ))
	for _, value := range environ {
		name, _, _ := strings.Cut(value, "=")
		name = strings.ToUpper(name)
		if !strings.HasPrefix(name, "COMPOSE_") && !strings.HasPrefix(name, "DOCKER_") {
			result = append(result, value)
		}
	}
	return result
}

func (d *githubDeployer) applyCompose(ctx context.Context, project githubProject, snapshot string) error {
	configDir := filepath.Join(d.settings.stateDir, "docker-config")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		return fmt.Errorf("create pinned Docker client config directory failed")
	}
	composePath := filepath.Join(snapshot, filepath.FromSlash(project.ComposeFile))
	composeDir := filepath.Dir(composePath)
	base := []string{"--config", configDir, "--host", d.endpoint, "compose",
		"--project-name", project.Name, "--project-directory", composeDir,
		"--file", composePath}
	// The official Docker CLI and its Compose plugin are optional runtime
	// dependencies, needed only when GitHub deployment is enabled.
	run := func(action []string, output io.Writer) error {
		args := append(append([]string(nil), base...), action...)
		command := exec.CommandContext(ctx, d.settings.DockerExecutable, args...)
		command.Dir = composeDir
		command.Env = githubDockerEnvironment(os.Environ())
		configureGitHubCommand(command)
		command.WaitDelay = time.Second
		// Compose output can include interpolated secrets. Discard rather than
		// buffering it, logging it, or embedding it in an error.
		// Nil streams use the null device, not pipes a plugin could keep open.
		command.Stdout = output
		if err := command.Run(); err != nil {
			if command.Process != nil {
				if stopErr := command.Cancel(); stopErr != nil && !errors.Is(stopErr, os.ErrProcessDone) {
					d.log.Error("GitHub Compose subprocess cleanup failed", "project", project.Name, "error", stopErr)
				}
			}
			if ctx.Err() != nil {
				return fmt.Errorf("Docker Compose %s canceled: %w", action[0], ctx.Err())
			}
			if errors.Is(err, errGitHubComposeOutputLimit) {
				return errGitHubComposeOutputLimit
			}
			if errors.Is(err, exec.ErrWaitDelay) {
				return fmt.Errorf("Docker Compose %s output did not close after process exit (output suppressed)", action[0])
			}
			var exit *exec.ExitError
			if errors.As(err, &exit) {
				return fmt.Errorf("Docker Compose %s failed (exit code %d; output suppressed)", action[0], exit.ExitCode())
			}
			return fmt.Errorf("Docker Compose %s could not start (output suppressed)", action[0])
		}
		return nil
	}
	var model githubComposeModel
	if err := d.projectPhase(ctx, project, "validate", func() error {
		var output githubComposeOutput
		if err := run([]string{"config", "--format", "json"}, &output); err != nil {
			return err
		}
		if err := json.Unmarshal(output.Bytes(), &model); err != nil || model.Services == nil {
			return fmt.Errorf("Docker Compose config returned invalid service metadata (output suppressed)")
		}
		return nil
	}); err != nil {
		return err
	}
	if err := d.projectPhase(ctx, project, "preflight", func() error {
		return d.preflightCompose(ctx, project, model)
	}); err != nil {
		return err
	}
	return d.projectPhase(ctx, project, "up", func() error {
		return run([]string{"up", "--detach", "--force-recreate", "--pull", "never", "--no-build", "--wait", "--wait-timeout",
			strconv.FormatInt(int64(d.settings.waitTimeout/time.Second), 10)}, nil)
	})
}
