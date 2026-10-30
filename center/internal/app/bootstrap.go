package app

import (
	"context"
	"fmt"
	"log/slog"
	"strings"

	"golang.org/x/crypto/bcrypt"

	"github.com/lanmusec/teleporter/center/internal/store"
)

// bootstrap creates the initial system administrator when the users table is empty.
// Password source: admin_password_hash (recommended) or admin_password.
func bootstrap(ctx context.Context, st store.Store, cfg *Config, log *slog.Logger) error {
	users, err := st.ListUsers(ctx)
	if err != nil {
		return fmt.Errorf("bootstrap: list users: %w", err)
	}
	if len(users) > 0 {
		return nil
	}

	hash := strings.TrimSpace(cfg.AdminPasswordHash)
	if hash == "" && strings.TrimSpace(cfg.AdminPassword) != "" {
		h, err := bcrypt.GenerateFromPassword([]byte(cfg.AdminPassword), bcrypt.DefaultCost)
		if err != nil {
			return fmt.Errorf("bootstrap: hash admin password: %w", err)
		}
		hash = string(h)
	}
	if hash == "" {
		return fmt.Errorf(`bootstrap: no users exist and no admin password source is configured.
Provide one of:
  - admin_password_hash (recommended) or admin_password in the tcenter config.
Recovery: run 'tcenter admin ensure-admin --user <username>' offline, then restart`)
	}

	username := strings.TrimSpace(cfg.AdminUser)
	if username == "" {
		username = "admin"
	}
	u := store.User{
		Username:     username,
		PasswordHash: hash,
		Role:         "admin",
	}
	id, err := st.CreateUser(ctx, u)
	if err != nil {
		return fmt.Errorf("bootstrap: create admin user: %w", err)
	}
	log.Info("bootstrap admin created", "user", username, "user_id", id)
	return nil
}

// validateStartupState requires at least one enabled administrator.
func validateStartupState(ctx context.Context, st store.Store, log *slog.Logger) error {
	users, err := st.ListUsers(ctx)
	if err != nil {
		return fmt.Errorf("startup check: list users: %w", err)
	}
	admins := 0
	for _, u := range users {
		if u.Role == "admin" && !u.Disabled {
			admins++
		}
	}
	if admins == 0 {
		return fmt.Errorf("startup check: no enabled admin exists. " +
			"Recover with: tcenter admin ensure-admin --user <username|id>")
	}
	log.Info("startup check ok", "enabled_admins", admins)
	return nil
}

// ValidateStartupState is the startup invariant check entry point reusable by the recovery CLI.
func ValidateStartupState(ctx context.Context, st store.Store, log *slog.Logger) error {
	return validateStartupState(ctx, st, log)
}
