//go:build !linux

package datapath

import (
	"context"
	"log/slog"
)

func New(Config, *slog.Logger) (DataPlane, error) { return nil, ErrUnsupported }

func CleanupJournal(context.Context, string, *slog.Logger) error { return nil }
