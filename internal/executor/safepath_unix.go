//go:build linux || freebsd

package executor

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// openDirNoSymlink walks absDir component by component from "/" with O_NOFOLLOW|O_DIRECTORY.
// If checkSticky is true, intermediate world-writable directories require S_ISVTX (e.g. /tmp),
// and the final directory itself must never be world-writable.
func openDirNoSymlink(absDir string, checkWorldWritable bool) (int, error) {
	if !filepath.IsAbs(absDir) || filepath.Clean(absDir) != absDir || strings.IndexByte(absDir, 0) >= 0 {
		return -1, fmt.Errorf("non-canonical directory path %q", absDir)
	}
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	parts := strings.Split(strings.TrimPrefix(absDir, "/"), "/")
	for i, comp := range parts {
		if comp == "" {
			continue
		}
		if comp == "." || comp == ".." {
			_ = unix.Close(fd)
			return -1, fmt.Errorf("traversal component %q in path", comp)
		}
		next, err := unix.Openat(fd, comp, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		_ = unix.Close(fd)
		if err != nil {
			return -1, fmt.Errorf("open directory component %q: %w", comp, err)
		}
		fd = next
		if checkWorldWritable {
			var st unix.Stat_t
			if serr := unix.Fstat(fd, &st); serr != nil {
				_ = unix.Close(fd)
				return -1, serr
			}
			isFinal := i == len(parts)-1
			if st.Mode&0o002 != 0 {
				if isFinal || st.Mode&unix.S_ISVTX == 0 {
					_ = unix.Close(fd)
					return -1, fmt.Errorf("directory component %q is world-writable (mode %#o)", comp, st.Mode&0o7777)
				}
			}
		}
	}
	return fd, nil
}

// verifySocketDir ensures sockPath's parent directory exists, resolves through zero symlinks, and is not world-writable.
func verifySocketDir(sockPath string) error {
	if !filepath.IsAbs(sockPath) || filepath.Clean(sockPath) != sockPath || strings.IndexByte(sockPath, 0) >= 0 {
		return fmt.Errorf("non-canonical socket path %q", sockPath)
	}
	dir := filepath.Dir(sockPath)
	fd, err := openDirNoSymlink(dir, true)
	if err != nil {
		return err
	}
	return unix.Close(fd)
}

// writeFileNoSymlink atomically replaces absPath without following symlinks at any parent or leaf component.
func writeFileNoSymlink(absPath string, content []byte, perm os.FileMode) error {
	if !filepath.IsAbs(absPath) || filepath.Clean(absPath) != absPath || absPath == "/" || strings.IndexByte(absPath, 0) >= 0 {
		return fmt.Errorf("non-canonical target path %q", absPath)
	}
	dir, base := filepath.Dir(absPath), filepath.Base(absPath)
	if base == "" || base == "." || base == ".." {
		return fmt.Errorf("invalid target filename %q", base)
	}
	dirfd, err := openDirNoSymlink(dir, false)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(dirfd) }()

	var st unix.Stat_t
	exists := false
	if serr := unix.Fstatat(dirfd, base, &st, unix.AT_SYMLINK_NOFOLLOW); serr == nil {
		switch st.Mode & unix.S_IFMT {
		case unix.S_IFLNK:
			return fmt.Errorf("refusing symlink target %q", absPath)
		case unix.S_IFREG:
			exists = true
		default:
			return fmt.Errorf("refusing non-regular target %q", absPath)
		}
	} else if !errors.Is(serr, unix.ENOENT) {
		return fmt.Errorf("stat target %q: %w", absPath, serr)
	}

	if perm == 0 {
		if perm = 0o644; exists {
			perm = os.FileMode(st.Mode & 0o777)
		}
	}
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return err
	}
	tmpName := "." + base + ".rhizod-" + hex.EncodeToString(rnd[:])
	tmpfd, err := unix.Openat(dirfd, tmpName, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, uint32(perm.Perm()))
	if err != nil {
		return fmt.Errorf("create temp file in %q: %w", dir, err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = unix.Unlinkat(dirfd, tmpName, 0)
		}
	}()

	f := os.NewFile(uintptr(tmpfd), tmpName)
	_, werr := f.Write(content)
	// Before the mode: a change of the owner can take bits away. The program that reads the file may depend on its group.
	if werr == nil && exists {
		werr = unix.Fchown(tmpfd, int(st.Uid), int(st.Gid))
	}
	if werr == nil {
		werr = unix.Fchmod(tmpfd, uint32(perm.Perm()))
	}
	if werr == nil {
		werr = f.Sync()
	}
	cerr := f.Close()
	if werr != nil {
		return werr
	}
	if cerr != nil {
		return cerr
	}
	if err := unix.Renameat(dirfd, tmpName, dirfd, base); err != nil {
		return fmt.Errorf("rename into place %q: %w", absPath, err)
	}
	cleanup = false
	return unix.Fsync(dirfd)
}
