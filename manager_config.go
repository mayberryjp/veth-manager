package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"gopkg.in/yaml.v3"
)

const defaultManagerConfig = "/etc/veth-manager/manager.yaml"

type managerConfig struct {
	Operation   string `yaml:"operation"`
	DryRun      bool   `yaml:"dry_run"`
	Interval    string `yaml:"interval"`
	MappingFile string `yaml:"mapping_file"`
	interval    time.Duration
	Renaming    struct {
		Enabled bool   `yaml:"enabled"`
		Mode    string `yaml:"mode"`
	} `yaml:"renaming"`
	StaticFDB struct {
		Enabled bool `yaml:"enabled"`
	} `yaml:"static_fdb"`
	VNStat struct {
		Enabled    bool   `yaml:"enabled"`
		Executable string `yaml:"executable"`
	} `yaml:"vnstat"`
	RuleAnalysis struct {
		Log   string `yaml:"log"`
		Since string `yaml:"since"`
		Sort  string `yaml:"sort"`
	} `yaml:"rule_analysis"`
	OrphanCleanup struct {
		Enabled  bool   `yaml:"enabled"`
		Interval string `yaml:"interval"`
		MinAge   string `yaml:"min_age"`
		interval time.Duration
		minAge   time.Duration
	} `yaml:"orphan_cleanup"`
}

func loadManagerConfig(path string, explicit bool) (managerConfig, error) {
	c := managerConfig{}
	c.Operation, c.Interval, c.interval = "daemon", "30s", 30*time.Second
	c.Renaming.Mode = "primary-repair"
	c.VNStat.Enabled, c.VNStat.Executable = true, "auto"
	c.RuleAnalysis.Since, c.RuleAnalysis.Sort = "24h", "packets"
	c.OrphanCleanup.Interval, c.OrphanCleanup.MinAge = "5m", "10m"
	c.OrphanCleanup.interval, c.OrphanCleanup.minAge = 5*time.Minute, 10*time.Minute
	if ext := filepath.Ext(path); ext != ".yaml" && ext != ".yml" {
		return c, fmt.Errorf("manager configuration must be a .yaml or .yml file")
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) && !explicit {
		return c, nil
	}
	if err != nil {
		return c, fmt.Errorf("manager configuration %s: %w", path, err)
	}
	if json.Valid(data) {
		return c, fmt.Errorf("manager configuration must be YAML, not JSON")
	}
	var document yaml.Node
	d := yaml.NewDecoder(bytes.NewReader(data))
	if err := d.Decode(&document); err != nil {
		return c, fmt.Errorf("manager configuration: %w", err)
	}
	var extra yaml.Node
	if err := d.Decode(&extra); err != io.EOF {
		return c, fmt.Errorf("manager configuration must contain one YAML document")
	}
	if len(document.Content) != 1 || document.Content[0].Kind != yaml.MappingNode {
		return c, fmt.Errorf("manager configuration must be a YAML mapping")
	}
	root := document.Content[0]
	for i := 0; i < len(root.Content); i += 2 {
		key, section := root.Content[i], root.Content[i+1]
		if key.Kind != yaml.ScalarNode || key.Tag != "!!str" {
			return c, fmt.Errorf("manager configuration keys must be strings")
		}
		switch key.Value {
		case "operation", "interval", "mapping_file", "dry_run":
			tag := "!!str"
			if key.Value == "dry_run" {
				tag = "!!bool"
			}
			if section.Kind != yaml.ScalarNode || section.Tag != tag {
				return c, fmt.Errorf("%s must have type %s", key.Value, tag)
			}
			continue
		case "renaming", "static_fdb", "orphan_cleanup", "vnstat", "rule_analysis":
			if section.Kind != yaml.MappingNode || section.Tag != "!!map" {
				return c, fmt.Errorf("%s must be a mapping", key.Value)
			}
		default:
			return c, fmt.Errorf("unknown manager configuration field %q", key.Value)
		}
		for j := 0; j < len(section.Content); j += 2 {
			field, value := section.Content[j], section.Content[j+1]
			allowed := map[string]map[string]string{
				"renaming":       {"enabled": "!!bool", "mode": "!!str"},
				"static_fdb":     {"enabled": "!!bool"},
				"orphan_cleanup": {"enabled": "!!bool", "interval": "!!str", "min_age": "!!str"},
				"vnstat":         {"enabled": "!!bool", "executable": "!!str"},
				"rule_analysis":  {"log": "!!str", "since": "!!str", "sort": "!!str"},
			}
			tag, ok := allowed[key.Value][field.Value]
			if !ok {
				return c, fmt.Errorf("unknown %s field %q", key.Value, field.Value)
			}
			if field.Kind != yaml.ScalarNode || field.Tag != "!!str" ||
				value.Kind != yaml.ScalarNode || value.Tag != tag {
				return c, fmt.Errorf("%s.%s must have type %s", key.Value, field.Value, tag)
			}
		}
	}
	if err := root.Decode(&c); err != nil {
		return c, fmt.Errorf("manager configuration: %w", err)
	}
	switch c.Operation {
	case "daemon", "once", "sando-sync", "sando-dump", "propose-rules":
	default:
		return c, fmt.Errorf("operation must be daemon, once, sando-sync, sando-dump or propose-rules")
	}
	switch c.Renaming.Mode {
	case "primary-repair", "auto", "primary", "alternative":
	default:
		return c, fmt.Errorf("renaming.mode must be primary-repair, auto, primary or alternative")
	}
	c.interval, err = time.ParseDuration(c.Interval)
	if err != nil || c.interval < time.Second {
		return c, fmt.Errorf("interval must be a duration of at least 1s")
	}
	if c.VNStat.Executable == "" {
		return c, fmt.Errorf("vnstat.executable must not be empty")
	}
	if c.DryRun && c.Operation != "daemon" && c.Operation != "once" {
		return c, fmt.Errorf("dry_run requires daemon or once operation")
	}
	for _, item := range []struct {
		name, text string
		out        *time.Duration
	}{
		{"interval", c.OrphanCleanup.Interval, &c.OrphanCleanup.interval},
		{"min_age", c.OrphanCleanup.MinAge, &c.OrphanCleanup.minAge},
	} {
		duration, err := time.ParseDuration(item.text)
		if err != nil || duration < time.Second {
			return c, fmt.Errorf("orphan_cleanup.%s must be a duration of at least 1s", item.name)
		}
		*item.out = duration
	}
	if c.OrphanCleanup.minAge < c.OrphanCleanup.interval {
		return c, fmt.Errorf("orphan_cleanup.min_age must be at least orphan_cleanup.interval")
	}
	return c, nil
}
