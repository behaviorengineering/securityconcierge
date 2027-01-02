// Package clamav fetches the pinned ClamAV release, checks it, and runs it without installing it.
// ClamAV is not a Go program, so it cannot be pinned as a tool line in go.mod.
package clamav

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/xynova-engineering/securityconcierge/internal/pinned"
)

// Version is the pinned ClamAV release.
const Version = "1.5.5"

const (
	releaseURL = "https://github.com/Cisco-Talos/clamav/releases/download/clamav-" + Version + "/"
	windows    = "windows"
	darwin     = "darwin"

	// maxListAge is how old, in days, the virus list may be before a scan is refused.
	maxListAge = "7"
)

type asset struct {
	name   string
	sha256 string
}

// assets maps GOOS/GOARCH to a release file and its checksum.
var assets = map[string]asset{
	"linux/amd64":   {"clamav-1.5.5.linux.x86_64.deb", "fff17fb1f8917d1ea1308c9736dabe376077458aba000a5dadcce7193a8c538c"},
	"linux/arm64":   {"clamav-1.5.5.linux.aarch64.deb", "3df976260dd631936f945c7b92e32bf530f43dab05a8a469b3a8cbb5d83b6100"},
	"darwin/amd64":  {"clamav-1.5.5.macos.universal.pkg", "b69eecbfc4eba394d7ee44b07abe9d0215801c14819465876b6e5c739205fb51"},
	"darwin/arm64":  {"clamav-1.5.5.macos.universal.pkg", "b69eecbfc4eba394d7ee44b07abe9d0215801c14819465876b6e5c739205fb51"},
	"windows/amd64": {"clamav-1.5.5.win.x64.zip", "90169f5e551010bfbd0208b50d9b2fa8988ef396cccbd46b0cc8cae03e22a4a4"},
	"windows/arm64": {"clamav-1.5.5.win.arm64.zip", "e930d55a682128f44d0330b847503323c2174bebee1a18caf394a163d86c9003"},
}

// Scanner is a verified copy of ClamAV, unpacked for one run.
type Scanner struct {
	dir  string // Programs, libraries and the certificate; removed by Close.
	list string // The virus list, kept between runs.
}

// Open returns a Scanner from the verified release under cacheDir, downloading it
// first when needed. ctx must carry a deadline. The caller must Close the Scanner.
func Open(ctx context.Context, cacheDir string) (*Scanner, error) {
	platform := runtime.GOOS + "/" + runtime.GOARCH
	a, ok := assets[platform]
	if !ok {
		return nil, fmt.Errorf("clamav %s has no release for %s", Version, platform)
	}
	home := filepath.Join(cacheDir, "clamav")
	archive := filepath.Join(home, Version, a.name)
	if err := pinned.Ensure(ctx, releaseURL+a.name, archive, a.sha256); err != nil {
		return nil, err
	}
	list := filepath.Join(home, "virus-list")
	if err := os.MkdirAll(list, 0o750); err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp(home, "run-*")
	if err != nil {
		return nil, err
	}
	s := &Scanner{dir: dir, list: list}
	if err := unpack(ctx, archive, dir); err != nil {
		return nil, errors.Join(fmt.Errorf("unpack %s: %w", a.name, err), s.Close())
	}
	return s, nil
}

// Close removes the unpacked copy. The download and the virus list stay in the cache.
func (s *Scanner) Close() error {
	return os.RemoveAll(s.dir)
}

// Update fetches the newest virus list. When that fails and an earlier list is
// there, it says so on w and returns nil: Scan refuses a list that is too old.
func (s *Scanner) Update(ctx context.Context, w io.Writer) error {
	if _, ok := ctx.Deadline(); !ok {
		return errors.New("context deadline is required")
	}
	conf := filepath.Join(s.dir, "freshclam.conf")
	if err := os.WriteFile(conf, []byte(settings()), 0o600); err != nil {
		return err
	}
	cmd := s.command(ctx, "freshclam", "--config-file="+conf, "--datadir="+s.list, "--stdout")
	out, err := cmd.CombinedOutput()
	if err == nil {
		return nil
	}
	if !hasList(s.list) {
		return fmt.Errorf("fetch the virus list: %w\n%s", err, out)
	}
	_, err = fmt.Fprintf(w, "clamav: could not update the virus list, using the one from before: %v\n", err)
	return err
}

// Scan returns the command that scans with the caller's clamscan arguments.
// It exits 0 when nothing is found, 1 when a virus is found and 2 on an error.
func (s *Scanner) Scan(ctx context.Context, args ...string) *exec.Cmd {
	fixed := []string{"--database=" + s.list, "--fail-if-cvd-older-than=" + maxListAge}
	return s.command(ctx, "clamscan", append(fixed, args...)...)
}

func (s *Scanner) command(ctx context.Context, program string, args ...string) *exec.Cmd {
	if runtime.GOOS == windows {
		program += ".exe"
	}
	cmd := exec.CommandContext(ctx, filepath.Join(s.dir, program), args...) //nolint:gosec // Verified program; args are the caller's own.
	cmd.Env = append(os.Environ(), "CVD_CERTS_DIR="+s.dir, "LD_LIBRARY_PATH="+s.dir, "DYLD_LIBRARY_PATH="+s.dir)
	return cmd
}

// settings is the smallest configuration the virus list updater accepts.
func settings() string {
	conf := "DatabaseMirror database.clamav.net\n"
	// Without an owner, the updater run as root switches to a "clamav" account that is not there.
	if u, err := user.Current(); err == nil && runtime.GOOS != windows {
		conf += "DatabaseOwner " + u.Username + "\n"
	}
	return conf
}

func hasList(dir string) bool {
	for _, name := range []string{"main", "daily"} {
		found, err := filepath.Glob(filepath.Join(dir, name+".c[vl]d"))
		if err != nil || len(found) == 0 {
			return false
		}
	}
	return true
}

// wanted says whether a release file is one a scan needs: the two programs,
// their libraries, and the certificate that the virus list is signed with.
func wanted(name string) bool {
	base := filepath.Base(filepath.FromSlash(name))
	switch base {
	case "clamscan", "freshclam", "clamscan.exe", "freshclam.exe", "clamav.crt":
		return true
	}
	return strings.HasSuffix(base, ".dylib") || strings.HasSuffix(base, ".dll") || strings.Contains(base, ".so.")
}
