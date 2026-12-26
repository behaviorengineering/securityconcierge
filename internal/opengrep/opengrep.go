// Package opengrep fetches the pinned Opengrep release and checks it before use.
// Opengrep is not a Go program, so it cannot be pinned as a tool line in go.mod.
package opengrep

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/failsafe-go/failsafe-go"
	"github.com/failsafe-go/failsafe-go/retrypolicy"
)

// Version is the pinned Opengrep release.
const Version = "v2.2.0"

const releaseURL = "https://github.com/opengrep/opengrep/releases/download/" + Version + "/"

type asset struct {
	name   string
	sha256 string
}

// assets maps GOOS/GOARCH to a release file and its checksum.
var assets = map[string]asset{
	"linux/amd64":   {"opengrep_linux_x86", "c5c4eaa125fb86348107e90faedee4fb8dfcd69b02eede3d035a7dd798e73a74"},
	"linux/arm64":   {"opengrep_linux_aarch64", "135a399a546e555f386dec49fd66ccd4a569245d0e304b0109974c98d97470ca"},
	"darwin/amd64":  {"opengrep_osx_x86", "764387bef0eab6ce0ce211c4e7c515530a772c1bd08c28e6863963bbe77035fc"},
	"darwin/arm64":  {"opengrep_osx_arm64", "d7883ca87e3f6370cf3c86719ac478c688bbc91a6a959b52ed513b4e55f26618"},
	"windows/amd64": {"opengrep_windows_x86.zip", "2e48572b683226f2ee4aa76dfc00e58118499e133a595c8bd2dd86c7aeac940c"},
}

var errPermanent = errors.New("download refused")

// Ensure returns the path of the verified Opengrep binary under cacheDir,
// downloading it first when needed. ctx must carry a deadline.
func Ensure(ctx context.Context, cacheDir string) (string, error) {
	platform := runtime.GOOS + "/" + runtime.GOARCH
	a, ok := assets[platform]
	if !ok {
		return "", fmt.Errorf("opengrep %s has no release for %s", Version, platform)
	}
	return install(ctx, filepath.Join(cacheDir, "opengrep", Version), releaseURL+a.name, a)
}

func install(ctx context.Context, dir, url string, a asset) (string, error) {
	file := filepath.Join(dir, a.name)
	if verify(file, a.sha256) != nil {
		if err := download(ctx, url, file, a.sha256); err != nil {
			return "", fmt.Errorf("fetch %s: %w", a.name, err)
		}
	}
	if filepath.Ext(file) != ".zip" {
		return file, nil
	}
	return unzip(file, filepath.Join(dir, "windows"))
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

// unzip extracts the Windows archive (a program and its DLLs, all at the top level).
func unzip(archive, dir string) (string, error) {
	r, err := zip.OpenReader(archive)
	if err != nil {
		return "", err
	}
	defer func() { _ = r.Close() }()
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return "", err
	}
	for _, f := range r.File {
		if err := extract(f, filepath.Join(dir, filepath.Base(f.Name))); err != nil {
			return "", fmt.Errorf("extract %s: %w", f.Name, err)
		}
	}
	return filepath.Join(dir, "opengrep.exe"), nil
}

func extract(f *zip.File, target string) (err error) {
	src, err := f.Open()
	if err != nil {
		return err
	}
	defer func() { _ = src.Close() }()
	dst, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o700) //nolint:gosec // Base name inside the cache directory.
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, dst.Close()) }()
	_, err = io.Copy(dst, src) //nolint:gosec // The archive passed the pinned checksum.
	return err
}
