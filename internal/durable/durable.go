// Package durable changes small state files so that a crash leaves the old or the new content.
package durable

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// Lock waits until no other program holds the lock of path. The caller releases it.
func Lock(path string) (release func(), err error) { return lock(path, syscall.LOCK_EX) }

// ErrLocked means that somebody else holds the lock.
var ErrLocked = syscall.EWOULDBLOCK

// TryLock does not wait. The system frees the lock when the program that holds it ends in any way.
func TryLock(path string) (release func(), err error) {
	return lock(path, syscall.LOCK_EX|syscall.LOCK_NB)
}

func lock(path string, how int) (release func(), err error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), how); err != nil {
		f.Close()
		return nil, err
	}
	return func() { f.Close() }, nil
}

// Writable tells whether this user can Replace path, without trying it and without leaving anything behind. beside is the
// file that is opened for writing next to it, such as the lock. One that belongs to another user stops every change.
func Writable(path, beside string) error {
	dir := filepath.Dir(path)
	fi, err := os.Stat(dir)
	for errors.Is(err, fs.ErrNotExist) && dir != filepath.Dir(dir) { // it would be made
		dir = filepath.Dir(dir)
		fi, err = os.Stat(dir)
	}
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return &os.PathError{Op: "write", Path: dir, Err: syscall.ENOTDIR}
	}
	const x, w, r = 1, 2, 4
	if err := syscall.Access(dir, w|x); err != nil {
		return &os.PathError{Op: "write", Path: dir, Err: err}
	}
	if err := syscall.Access(beside, r|w); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return &os.PathError{Op: "write", Path: beside, Err: err}
	}
	return nil
}

// Replace writes data to path. It is on disk when Replace returns.
func Replace(path string, data []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Chmod(mode)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		return err
	}
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
