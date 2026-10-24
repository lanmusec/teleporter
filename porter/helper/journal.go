package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

const (
	journalVersion = 1

	journalApplying = "applying"
	journalActive   = "active"
	journalConflict = "conflict"
)

type Journal struct {
	Version   int             `json:"version"`
	State     string          `json:"state"`
	Target    Target          `json:"target"`
	Snapshot  json.RawMessage `json:"snapshot"`
	OwnerUID  int             `json:"owner_uid,omitempty"`
	UpdatedAt int64           `json:"updated_at"`
	Message   string          `json:"message,omitempty"`
	Conflicts []string        `json:"conflicts,omitempty"`
}

type journalStore struct {
	path string
}

func newJournalStore(stateDir string) *journalStore {
	return &journalStore{path: filepath.Join(stateDir, "state.json")}
}

func (s *journalStore) Load() (*Journal, error) {
	raw, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read journal: %w", err)
	}
	var j Journal
	if err := json.Unmarshal(raw, &j); err != nil {
		return nil, fmt.Errorf("parse journal: %w", err)
	}
	if j.Version != journalVersion {
		return nil, fmt.Errorf("unsupported journal version %d", j.Version)
	}
	if j.State == "" || len(j.Snapshot) == 0 {
		return nil, errors.New("journal is missing state or snapshot")
	}
	if _, err := j.Target.ports(); err != nil {
		return nil, fmt.Errorf("journal target: %w", err)
	}
	return &j, nil
}

func (s *journalStore) Save(j *Journal) error {
	if j == nil {
		return errors.New("journal is nil")
	}
	j.Version = journalVersion
	if j.UpdatedAt == 0 {
		j.UpdatedAt = time.Now().UnixMilli()
	}
	raw, err := json.MarshalIndent(j, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal journal: %w", err)
	}
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create journal directory: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".state.json.tmp-")
	if err != nil {
		return fmt.Errorf("create journal temp: %w", err)
	}
	name := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(name)
	}
	if err := tmp.Chmod(0o600); err != nil {
		cleanup()
		return fmt.Errorf("chmod journal: %w", err)
	}
	if _, err := tmp.Write(raw); err != nil {
		cleanup()
		return fmt.Errorf("write journal: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("sync journal: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(name)
		return fmt.Errorf("close journal: %w", err)
	}
	if err := os.Rename(name, s.path); err != nil {
		_ = os.Remove(name)
		return fmt.Errorf("replace journal: %w", err)
	}
	syncDir(dir)
	return nil
}

func (s *journalStore) Clear() error {
	err := os.Remove(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("remove journal: %w", err)
	}
	syncDir(filepath.Dir(s.path))
	return nil
}

func syncDir(dir string) {
	if f, err := os.Open(dir); err == nil {
		_ = f.Sync()
		_ = f.Close()
	}
}
