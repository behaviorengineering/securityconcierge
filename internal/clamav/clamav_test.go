package clamav

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func names(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}

func save(t *testing.T, name string, body []byte) string {
	t.Helper()
	file := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(file, body, 0o600); err != nil {
		t.Fatal(err)
	}
	return file
}

// deb builds a Debian package whose first member has an odd size, as real ones can.
func deb(t *testing.T, headers ...tar.Header) string {
	t.Helper()
	var data bytes.Buffer
	gz := gzip.NewWriter(&data)
	tw := tar.NewWriter(gz)
	for _, h := range headers {
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(make([]byte, h.Size)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	var ar bytes.Buffer
	ar.WriteString("!<arch>\n")
	fmt.Fprintf(&ar, "%-16s%-12d%-6d%-6d%-8s%-10d`\n2.0\n", "debian-binary", 0, 0, 0, "100644", 3)
	fmt.Fprintf(&ar, "%-16s%-12d%-6d%-6d%-8s%-10d`\n", "data.tar.gz", 0, 0, 0, "100644", data.Len())
	ar.Write(data.Bytes())
	return save(t, "clamav.deb", ar.Bytes())
}

func TestUnpackDebKeepsOnlyWhatAScanNeeds(t *testing.T) {
	archive := deb(t,
		tar.Header{Name: "./usr/local/bin/clamscan", Typeflag: tar.TypeReg, Size: 4, Mode: 0o755},
		tar.Header{Name: "./usr/local/bin/clamd", Typeflag: tar.TypeReg, Size: 4, Mode: 0o755},
		tar.Header{Name: "./usr/local/lib/libclamav.so.12.1.0", Typeflag: tar.TypeReg, Size: 4, Mode: 0o644},
		tar.Header{Name: "./usr/local/lib/libclamav.so.12", Typeflag: tar.TypeSymlink, Linkname: "libclamav.so.12.1.0"},
	)
	dir := t.TempDir()
	if err := unpack(context.Background(), archive, dir); err != nil {
		t.Fatal(err)
	}
	want := []string{"clamscan", "libclamav.so.12", "libclamav.so.12.1.0"}
	if got := names(t, dir); !slices.Equal(got, want) {
		t.Fatalf("files = %v, want %v", got, want)
	}
}

func TestUnpackRefusesALinkOutsideItsFolder(t *testing.T) {
	for _, to := range []string{"../../etc/passwd", "/etc/passwd", ".."} {
		archive := deb(t, tar.Header{Name: "./usr/local/lib/libclamav.so.12", Typeflag: tar.TypeSymlink, Linkname: to})
		if err := unpack(context.Background(), archive, t.TempDir()); err == nil {
			t.Fatalf("link to %q: expected an error", to)
		}
	}
}

func TestUnpackZipStaysInsideItsFolder(t *testing.T) {
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	for _, name := range []string{"clamav/clamscan.exe", "../../libclamav.dll", "clamav/certs/clamav.crt", "clamav/NEWS.md"} {
		if _, err := w.Create(name); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := unpack(context.Background(), save(t, "clamav.zip", b.Bytes()), dir); err != nil {
		t.Fatal(err)
	}
	want := []string{"clamav.crt", "clamscan.exe", "libclamav.dll"}
	if got := names(t, dir); !slices.Equal(got, want) {
		t.Fatalf("files = %v, want %v", got, want)
	}
}

func TestUpdateWithoutAnyListFails(t *testing.T) {
	s := &Scanner{dir: t.TempDir(), list: t.TempDir()} // No updater in the folder, so the update cannot run.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := s.Update(ctx, &bytes.Buffer{}); err == nil {
		t.Fatal("expected an error when there is no virus list at all")
	}
}

func TestUpdateFallsBackToTheEarlierListAndSaysSo(t *testing.T) {
	s := &Scanner{dir: t.TempDir(), list: t.TempDir()}
	for _, name := range []string{"main.cvd", "daily.cld"} {
		if err := os.WriteFile(filepath.Join(s.list, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var said bytes.Buffer
	if err := s.Update(ctx, &said); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(said.String(), "could not update") {
		t.Fatalf("message = %q", said.String())
	}
}

func TestScanRefusesAnOldList(t *testing.T) {
	s := &Scanner{dir: "run", list: "list"}
	if args := s.Scan(context.Background(), "x").Args; !slices.Contains(args, "--fail-if-cvd-older-than=7") {
		t.Fatalf("args = %v", args)
	}
}
