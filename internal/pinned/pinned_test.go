package pinned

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

func sum(body string) string {
	h := sha256.Sum256([]byte(body))
	return hex.EncodeToString(h[:])
}

func server(t *testing.T, status int, hits *int) string {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		*hits++
		w.WriteHeader(status)
		_, _ = w.Write([]byte("program"))
	}))
	t.Cleanup(s.Close)
	return s.URL
}

func TestEnsureReplacesAChangedFile(t *testing.T) {
	hits := 0
	url := server(t, http.StatusOK, &hits)
	file := filepath.Join(t.TempDir(), "tool")
	if err := os.WriteFile(file, []byte("changed"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for range 2 {
		if err := Ensure(ctx, url, file, sum("program")); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(file) //nolint:gosec // Test file.
	if err != nil || string(got) != "program" || hits != 1 {
		t.Fatalf("file = %q, downloads = %d, err = %v", got, hits, err)
	}
}

func TestEnsureDoesNotRetryARefusal(t *testing.T) {
	hits := 0
	url := server(t, http.StatusNotFound, &hits)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := Ensure(ctx, url, filepath.Join(t.TempDir(), "tool"), sum("program")); err == nil {
		t.Fatal("expected an error")
	}
	if hits != 1 {
		t.Fatalf("requests = %d, want 1", hits)
	}
}
