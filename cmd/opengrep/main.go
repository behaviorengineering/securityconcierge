// Command opengrep runs the pinned Opengrep release, so go.mod can list it as a tool.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"time"

	"github.com/behaviorengineering/securityconcierge/internal/opengrep"
)

// downloadBudget bounds the first run, which fetches about 200 MB.
const downloadBudget = 10 * time.Minute

func main() {
	os.Exit(run())
}

func run() int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	path, err := ensure(ctx)
	if err != nil {
		fmt.Fprintln(os.Stderr, "opengrep:", err)
		return 2
	}
	cmd := exec.CommandContext(ctx, path, os.Args[1:]...) //nolint:gosec // Verified binary; args are the caller's own.
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return exit.ExitCode()
		}
		fmt.Fprintln(os.Stderr, "opengrep:", err)
		return 2
	}
	return 0
}

func ensure(ctx context.Context) (string, error) {
	cache, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, downloadBudget)
	defer cancel()
	return opengrep.Ensure(ctx, cache+string(os.PathSeparator)+"securityconcierge")
}
