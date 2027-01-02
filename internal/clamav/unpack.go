package clamav

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

// unpack puts the files a scan needs, and no others, straight into dir.
func unpack(ctx context.Context, archive, dir string) error {
	switch filepath.Ext(archive) {
	case ".zip":
		return unzip(archive, dir)
	case ".deb":
		return undeb(archive, dir)
	case ".pkg":
		return unpkg(ctx, archive, dir)
	}
	return errors.New("unknown kind of archive")
}

func unzip(archive, dir string) error {
	r, err := zip.OpenReader(archive)
	if err != nil {
		return err
	}
	defer func() { _ = r.Close() }()
	for _, f := range r.File {
		if f.FileInfo().IsDir() || !wanted(f.Name) {
			continue
		}
		src, err := f.Open()
		if err != nil {
			return err
		}
		if err := errors.Join(write(dir, f.Name, src), src.Close()); err != nil {
			return err
		}
	}
	return nil
}

// undeb reads a Debian package: an ar archive that holds data.tar.gz.
func undeb(archive, dir string) error {
	f, err := os.Open(archive) //nolint:gosec // Path is built from the cache directory and a fixed asset name.
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	data, err := member(f, "data.tar.gz")
	if err != nil {
		return err
	}
	gz, err := gzip.NewReader(data)
	if err != nil {
		return err
	}
	defer func() { _ = gz.Close() }()
	return untar(tar.NewReader(gz), dir)
}

// member returns the named file of an ar archive.
func member(r io.Reader, name string) (io.Reader, error) {
	const magic, headerSize = "!<arch>\n", 60
	start := make([]byte, len(magic))
	if _, err := io.ReadFull(r, start); err != nil {
		return nil, err
	}
	if !bytes.Equal(start, []byte(magic)) {
		return nil, errors.New("not an ar archive")
	}
	header := make([]byte, headerSize)
	for {
		if _, err := io.ReadFull(r, header); err != nil {
			return nil, fmt.Errorf("find %s: %w", name, err)
		}
		size, err := strconv.ParseInt(strings.TrimSpace(string(header[48:58])), 10, 64)
		if err != nil {
			return nil, err
		}
		if strings.TrimRight(string(header[:16]), " /") == name {
			return io.LimitReader(r, size), nil
		}
		if _, err := io.CopyN(io.Discard, r, size+size%2); err != nil { // Entries start on an even byte.
			return nil, err
		}
	}
}

func untar(r *tar.Reader, dir string) error {
	for {
		h, err := r.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if !wanted(h.Name) {
			continue
		}
		switch h.Typeflag {
		case tar.TypeReg:
			err = write(dir, h.Name, r)
		case tar.TypeSymlink:
			err = link(dir, h.Name, h.Linkname)
		}
		if err != nil {
			return err
		}
	}
}

// unpkg opens the macOS package with the tools that come with macOS.
func unpkg(ctx context.Context, archive, dir string) error {
	tree := filepath.Join(dir, "package")
	if err := system(ctx, "/usr/sbin/pkgutil", "--expand-full", archive, tree); err != nil {
		return err
	}
	err := filepath.WalkDir(tree, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !wanted(path) {
			return err
		}
		if d.Type()&fs.ModeSymlink != 0 {
			to, err := os.Readlink(path)
			if err != nil {
				return err
			}
			return link(dir, path, to)
		}
		return os.Rename(path, filepath.Join(dir, filepath.Base(path))) //nolint:gosec // This run's private folder, from a verified package.
	})
	if err := errors.Join(err, os.RemoveAll(tree)); err != nil {
		return err
	}
	// The maker's signature only lets the programs load libraries from /usr/local/clamav.
	// The package has passed its checksum, so sign this private copy again without that limit.
	return system(ctx, "/usr/bin/codesign", "--force", "--sign", "-",
		filepath.Join(dir, "clamscan"), filepath.Join(dir, "freshclam"))
}

func system(ctx context.Context, program string, args ...string) error {
	out, err := exec.CommandContext(ctx, program, args...).CombinedOutput() //nolint:gosec // Fixed macOS programs.
	if err != nil {
		return fmt.Errorf("%s: %w: %s", filepath.Base(program), err, bytes.TrimSpace(out))
	}
	return nil
}

func write(dir, name string, src io.Reader) (err error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, root.Close()) }()
	dst, err := root.OpenFile(filepath.Base(filepath.FromSlash(name)), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o700)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, dst.Close()) }()
	_, err = io.Copy(dst, src)
	return err
}

// link recreates a library's version link, which must stay inside dir.
func link(dir, name, to string) (err error) {
	if !filepath.IsLocal(to) || filepath.Base(to) != to {
		return fmt.Errorf("link %s points outside its folder", filepath.Base(name))
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, root.Close()) }()
	return root.Symlink(to, filepath.Base(filepath.FromSlash(name)))
}
