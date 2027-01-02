// Command clamav updates the virus list and runs the pinned ClamAV scanner,
// so go.mod can list it as a tool. It takes clamscan's arguments.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"time"

	"github.com/xynova-engineering/securityconcierge/internal/clamav"
)

// setupBudget bounds the download, about 200 MB on a first run, and the virus list update.
const setupBudget = 10 * time.Minute

// failed is clamscan's own exit code for an error, kept apart from 1 for a virus.
const failed = 2

func main() {
	os.Exit(run())
}

func run() int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	scanner, err := prepare(ctx)
	if err != nil {
		fmt.Fprintln(os.Stderr, "clamav:", err)
		return failed
	}
	defer func() { _ = scanner.Close() }()

	cmd := scanner.Scan(ctx, os.Args[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.ExitCode() > 0 {
			return exit.ExitCode()
		}
		fmt.Fprintln(os.Stderr, "clamav:", err)
		return failed
	}
	return 0
}

func prepare(ctx context.Context) (*clamav.Scanner, error) {
	cache, err := os.UserCacheDir()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, setupBudget)
	defer cancel()
	scanner, err := clamav.Open(ctx, filepath.Join(cache, "securityconcierge"))
	if err != nil {
		return nil, err
	}
	if err := scanner.Update(ctx, os.Stderr); err != nil {
		return nil, errors.Join(err, scanner.Close())
	}
	return scanner, nil
}
