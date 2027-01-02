// Package pinned downloads release files and keeps them only when they match a pinned checksum.
package pinned

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/failsafe-go/failsafe-go"
	"github.com/failsafe-go/failsafe-go/retrypolicy"
)

var errPermanent = errors.New("download refused")

// Ensure makes sure file holds the release at url with the SHA-256 want,
// downloading it when it is missing or different. ctx must carry a deadline.
func Ensure(ctx context.Context, url, file, want string) error {
	if verify(file, want) == nil {
		return nil
	}
	if err := download(ctx, url, file, want); err != nil {
		return fmt.Errorf("fetch %s: %w", filepath.Base(file), err)
	}
	return nil
}

func verify(file, want string) error {
	f, err := os.Open(file) //nolint:gosec // Path is built from the cache directory and a fixed asset name.
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != want {
		return fmt.Errorf("checksum %s does not match the pinned %s", got, want)
	}
	return nil
}

func download(ctx context.Context, url, file, want string) error {
	if _, ok := ctx.Deadline(); !ok {
		return errors.New("context deadline is required")
	}
	if err := os.MkdirAll(filepath.Dir(file), 0o750); err != nil {
		return err
	}
	retry := retrypolicy.NewBuilder[any]().
		AbortOnErrors(errPermanent).
		WithBackoff(time.Second, 10*time.Second).
		WithJitterFactor(0.2).
		WithMaxRetries(3).
		Build()
	return failsafe.With(retry).WithContext(ctx).Run(func() error {
		return fetch(ctx, url, file, want)
	})
}

// fetch writes url to a temporary file and moves it into place only once its checksum matches.
func fetch(ctx context.Context, url, file, want string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		if resp.StatusCode < http.StatusInternalServerError && resp.StatusCode != http.StatusTooManyRequests {
			return fmt.Errorf("%w: %s", errPermanent, resp.Status)
		}
		return fmt.Errorf("download: %s", resp.Status)
	}
	tmp, err := os.CreateTemp(filepath.Dir(file), "download-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	_, err = io.Copy(tmp, resp.Body)
	if err = errors.Join(err, tmp.Close()); err != nil {
		return err
	}
	if err := verify(tmp.Name(), want); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), 0o700); err != nil { //nolint:gosec // The file is a program the owner runs.
		return err
	}
	return os.Rename(tmp.Name(), file)
}
