package opengrep

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func server(t *testing.T, body string, hits *int) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		*hits++
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(s.Close)
	return s
}

func sum(body string) string {
	h := sha256.Sum256([]byte(body))
	return hex.EncodeToString(h[:])
}

func deadline(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func TestInstallDownloadsOnce(t *testing.T) {
	hits := 0
	s := server(t, "program", &hits)
	dir := t.TempDir()
	a := asset{name: "tool", sha256: sum("program")}
	for range 2 {
		if _, err := install(deadline(t), dir, s.URL, a); err != nil {
			t.Fatal(err)
		}
	}
	if hits != 1 {
		t.Fatalf("downloads = %d, want 1", hits)
	}
}

func TestInstallRejectsWrongChecksum(t *testing.T) {
	hits := 0
	s := server(t, "tampered", &hits)
	dir := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := install(ctx, dir, s.URL, asset{name: "tool", sha256: sum("program")}); err == nil {
		t.Fatal("expected a checksum error")
	}
	if _, err := os.Stat(filepath.Join(dir, "tool")); !os.IsNotExist(err) {
		t.Fatal("a file that failed its checksum must not be kept")
	}
}

func TestInstallNeedsDeadline(t *testing.T) {
	if _, err := install(context.Background(), t.TempDir(), "http://127.0.0.1:0", asset{name: "tool"}); err == nil {
		t.Fatal("expected a missing deadline error")
	}
}
