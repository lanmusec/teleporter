package helper

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"time"
)

const journalVersion = 3

type journal struct {
	Version           int      `json:"version"`
	State             string   `json:"state"`
	Interface         string   `json:"interface"`
	VirtualIP         string   `json:"virtual_ip"`
	Routes            []string `json:"routes"`
	AccessGrantRoutes []string `json:"access_grant_routes,omitempty"`
	// LegacyTargetRoutes is only populated while reading a v1/v2 journal so
	// Recover can remove routes left by an upgraded helper. It is never written
	// to the current journal format.
	LegacyTargetRoutes []string `json:"target_routes,omitempty"`
	Conduit            string   `json:"conduit,omitempty"`
	UpdatedAt          int64    `json:"updated_at"`
}

type journalStore struct {
	path string
}

func newJournalStore(dir string) *journalStore {
	return &journalStore{path: filepath.Join(dir, "capture.json")}
}

func (s *journalStore) load() (*journal, error) {
	raw, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("net-helper: read journal: %w", err)
	}
	var j journal
	if err := json.Unmarshal(raw, &j); err != nil {
		return nil, fmt.Errorf("net-helper: parse journal: %w", err)
	}
	switch j.Version {
	case 1, 2:
		// Pre-upgrade journals used target_routes. Read them only so Recover can
		// clean up the stale routes; the next save writes version 3.
		j.AccessGrantRoutes = j.LegacyTargetRoutes
		j.LegacyTargetRoutes = nil
	case journalVersion:
		if len(j.LegacyTargetRoutes) > 0 {
			return nil, errors.New("net-helper: version 3 journal still contains legacy target_routes")
		}
	default:
		return nil, fmt.Errorf("net-helper: unsupported journal version %d", j.Version)
	}
	if err := validateJournal(&j); err != nil {
		return nil, err
	}
	return &j, nil
}

func validateJournal(j *journal) error {
	if j.State != "applying" && j.State != "active" {
		return fmt.Errorf("net-helper: invalid journal state %q", j.State)
	}
	if !validIfaceName(j.Interface) {
		return fmt.Errorf("net-helper: invalid journal interface %q", j.Interface)
	}
	if len(j.Routes) == 0 {
		return errors.New("net-helper: journal has no routes")
	}
	for _, raw := range j.Routes {
		p, err := netip.ParsePrefix(raw)
		if err != nil || !p.Addr().Is4() || p.Bits() == 0 || p != p.Masked() {
			return fmt.Errorf("net-helper: invalid journal route %q", raw)
		}
	}
	seenGrants := make(map[netip.Prefix]struct{}, len(j.AccessGrantRoutes))
	for _, raw := range j.AccessGrantRoutes {
		p, err := netip.ParsePrefix(raw)
		if err != nil || !p.Addr().Is4() || p.Bits() != 32 {
			return fmt.Errorf("net-helper: invalid journal access-grant route %q", raw)
		}
		if _, ok := seenGrants[p]; ok {
			return fmt.Errorf("net-helper: duplicate journal access-grant route %q", raw)
		}
		seenGrants[p] = struct{}{}
	}
	if addr, err := netip.ParseAddr(j.VirtualIP); err != nil || !addr.Is4() {
		return fmt.Errorf("net-helper: journal virtual IP %q is invalid", j.VirtualIP)
	}
	return nil
}

func (s *journalStore) save(j *journal) error {
	j.Version = journalVersion
	j.LegacyTargetRoutes = nil
	j.UpdatedAt = time.Now().UnixMilli()
	if err := validateJournal(j); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(j, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(s.path)
	tmp, err := os.CreateTemp(dir, ".capture-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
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
	return os.Rename(name, s.path)
}

func (s *journalStore) clear() error {
	err := os.Remove(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
