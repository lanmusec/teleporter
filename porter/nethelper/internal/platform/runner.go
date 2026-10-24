package platform

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// commandRunner runs fixed-argument OS tools. No code path builds a shell
// command string, so user-controlled values are always passed as single argv
// entries.
type commandRunner interface {
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
}

type execRunner struct{}

func (execRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C", "LANG=C")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return out, fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return out, nil
}

// runQuiet runs a command whose failure is expected and non-fatal (cache
// flushes, optional cleanup).
func runQuiet(ctx context.Context, runner commandRunner, name string, args ...string) {
	_, _ = runner.Run(ctx, name, args...)
}
