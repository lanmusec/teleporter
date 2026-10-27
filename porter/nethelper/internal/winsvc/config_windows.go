//go:build windows

package winsvc

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

const configVersion = 1

// ServiceConfig is stored in the protected helper root and read by the service
// at startup. AllowedSIDs lists the interactive users permitted to use the
// control and conduit pipes.
type ServiceConfig struct {
	Version     int      `json:"version"`
	AllowedSIDs []string `json:"allowed_sids"`
	ControlPipe string   `json:"control_pipe"`
	ConduitBase string   `json:"conduit_base"`
}

func DefaultServiceConfig() ServiceConfig {
	return ServiceConfig{Version: configVersion, ControlPipe: ControlPipe, ConduitBase: ConduitBase}
}

func LoadServiceConfig(root string) (ServiceConfig, error) {
	raw, err := os.ReadFile(ConfigPath(root))
	if err != nil {
		return ServiceConfig{}, fmt.Errorf("read service config: %w", err)
	}
	var cfg ServiceConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return ServiceConfig{}, fmt.Errorf("parse service config: %w", err)
	}
	if cfg.Version != configVersion {
		return ServiceConfig{}, fmt.Errorf("unsupported service config version %d", cfg.Version)
	}
	if cfg.ControlPipe == "" {
		cfg.ControlPipe = ControlPipe
	}
	if cfg.ConduitBase == "" {
		cfg.ConduitBase = ConduitBase
	}
	sids, err := UpdateAllowedSIDs(cfg.AllowedSIDs, nil, nil)
	if err != nil {
		return ServiceConfig{}, fmt.Errorf("validate service config: %w", err)
	}
	cfg.AllowedSIDs = sids
	return cfg, nil
}

func SaveServiceConfig(root string, cfg ServiceConfig) error {
	cfg.Version = configVersion
	if cfg.ControlPipe == "" {
		cfg.ControlPipe = ControlPipe
	}
	if cfg.ConduitBase == "" {
		cfg.ConduitBase = ConduitBase
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	path := ConfigPath(root)
	tmp, err := os.CreateTemp(filepath.Dir(path), ".service-*.tmp")
	if err != nil {
		return fmt.Errorf("create service config: %w", err)
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(append(raw, '\n')); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	return secureAdminFile(path)
}

// UpdateAllowedSIDs canonicalizes and deduplicates SIDs, and applies removals.
func UpdateAllowedSIDs(existing, add, remove []string) ([]string, error) {
	removed := make(map[string]struct{}, len(remove))
	for _, raw := range remove {
		sid, err := normalizeSID(raw)
		if err != nil {
			return nil, err
		}
		removed[sid] = struct{}{}
	}
	seen := make(map[string]struct{}, len(existing)+len(add))
	out := make([]string, 0, len(existing)+len(add))
	for _, raw := range append(append([]string(nil), existing...), add...) {
		sid, err := normalizeSID(raw)
		if err != nil {
			return nil, err
		}
		if _, drop := removed[sid]; drop {
			continue
		}
		if _, ok := seen[sid]; ok {
			continue
		}
		seen[sid] = struct{}{}
		out = append(out, sid)
	}
	return out, nil
}

func normalizeSID(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("empty SID")
	}
	sid, err := windows.StringToSid(raw)
	if err != nil {
		return "", fmt.Errorf("invalid SID %q: %w", raw, err)
	}
	return sid.String(), nil
}
