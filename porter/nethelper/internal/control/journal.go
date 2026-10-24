package control

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/lanmusec/teleporter/porter/nethelper/internal/model"
)

const (
	journalVersion = 1

	stateApplying = "applying"
	stateActive   = "active"
	stateConflict = "conflict"
)

type Journal struct {
	Version   int             `json:"version"`
	State     string          `json:"state"`
	Config    model.Config    `json:"config"`
	Snapshot  json.RawMessage `json:"snapshot"`
	Applied   *AppliedState   `json:"applied,omitempty"`
	Owner     string          `json:"owner,omitempty"`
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
		return nil, fmt.Errorf("read net-helper journal: %w", err)
	}
	var j Journal
	if err := json.Unmarshal(raw, &j); err != nil {
		return nil, fmt.Errorf("parse net-helper journal: %w", err)
	}
	if err := validateJournal(&j); err != nil {
		return nil, err
	}
	return &j, nil
}

func validateJournal(j *Journal) error {
	if j.Version != journalVersion {
		return fmt.Errorf("unsupported net-helper journal version %d", j.Version)
	}
	switch j.State {
	case stateApplying, stateActive, stateConflict:
	default:
		return fmt.Errorf("invalid net-helper journal state %q", j.State)
	}
	if _, err := model.ParseConfig(j.Config); err != nil {
		return fmt.Errorf("net-helper journal config: %w", err)
	}
	if len(j.Snapshot) == 0 || !json.Valid(j.Snapshot) {
		return errors.New("net-helper journal snapshot is missing or invalid")
	}
	if j.State == stateActive && j.Applied == nil {
		return errors.New("active net-helper journal has no applied state")
	}
	if j.Applied != nil && len(j.Applied.Details) > 0 && !json.Valid(j.Applied.Details) {
		return errors.New("net-helper journal applied details are invalid")
	}
	return nil
}

func (s *journalStore) Save(j *Journal) error {
	if j == nil {
		return errors.New("net-helper journal is nil")
	}
	j.Version = journalVersion
	if j.UpdatedAt == 0 {
		j.UpdatedAt = time.Now().UnixMilli()
	}
	if err := validateJournal(j); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(j, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal net-helper journal: %w", err)
	}
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create net-helper journal directory: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".state.json.tmp-")
	if err != nil {
		return fmt.Errorf("create net-helper journal temp: %w", err)
	}
	name := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(name)
	}
	if err := tmp.Chmod(0o600); err != nil {
		cleanup()
		return fmt.Errorf("chmod net-helper journal: %w", err)
	}
	if _, err := tmp.Write(raw); err != nil {
		cleanup()
		return fmt.Errorf("write net-helper journal: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("sync net-helper journal: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(name)
		return fmt.Errorf("close net-helper journal: %w", err)
	}
	if err := os.Rename(name, s.path); err != nil {
		_ = os.Remove(name)
		return fmt.Errorf("replace net-helper journal: %w", err)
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
		return fmt.Errorf("remove net-helper journal: %w", err)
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
