package scan

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestSecretsRequiresModuleTools(t *testing.T) {
	dir := t.TempDir()
	err := Secrets(context.Background(), dir)
	if err == nil {
		t.Fatal("expected gitleaks scan to fail outside a module with pinned tools")
	}
}

func TestCIStopsWhenSecretScanFails(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/empty\n\ngo 1.27.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := CI(context.Background(), dir)
	if err == nil {
		t.Fatal("expected CI to fail when the secret scan cannot run")
	}
}

func TestVirusesRequiresPath(t *testing.T) {
	if err := Viruses(context.Background(), t.TempDir(), ""); err == nil {
		t.Fatal("expected an error without a path")
	}
}

func TestCodeRequiresRules(t *testing.T) {
	if err := Code(context.Background(), t.TempDir(), ""); err == nil {
		t.Fatal("expected an error without a rules path")
	}
}
