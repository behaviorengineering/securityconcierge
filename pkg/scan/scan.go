// Package scan runs the pinned Gitleaks, OSV-Scanner and Opengrep tools without a shell.
package scan

import (
	"context"
	"fmt"
	"os"
	"os/exec"
)

// Secrets scans dir for secrets with the pinned Gitleaks tool.
func Secrets(ctx context.Context, dir string) error {
	return run(ctx, dir, "gitleaks", "detect", "--source", ".", "--redact", "--no-banner", "--no-color")
}

// Vulns scans dir for known vulnerabilities with the pinned OSV-Scanner tool.
func Vulns(ctx context.Context, dir string) error {
	return run(ctx, dir, "osv-scanner", "scan", "source", "--recursive", ".")
}

// Code scans dir for risky code with the pinned Opengrep tool, using the rules at
// the given path. This module ships no rules. Any finding is an error.
func Code(ctx context.Context, dir, rules string) error {
	if rules == "" {
		return fmt.Errorf("opengrep scan: a rules path is required")
	}
	return run(ctx, dir, "opengrep", "scan", "--error", "--config", rules, ".")
}

// CI runs the secret scan, then the vulnerability scan.
func CI(ctx context.Context, dir string) error {
	if err := Secrets(ctx, dir); err != nil {
		return err
	}
	return Vulns(ctx, dir)
}

func run(ctx context.Context, dir, tool string, args ...string) error {
	if ctx == nil {
		return fmt.Errorf("%s scan: context is required", tool)
	}
	cmdArgs := append([]string{"tool", tool}, args...)
	cmd := exec.CommandContext(ctx, "go", cmdArgs...) //nolint:gosec // Tool name and args are fixed by this package.
	cmd.Dir = dir
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s scan failed: %w", tool, err)
	}
	return nil
}
