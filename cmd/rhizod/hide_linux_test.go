package main

import (
	"fmt"
	"os"
	"os/exec"
	"testing"

	"golang.org/x/sys/unix"
)

func TestHideMemory(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root may read everything")
	}
	read := func() error { return exec.Command("cat", fmt.Sprintf("/proc/%d/environ", os.Getpid())).Run() }
	if err := read(); err != nil {
		t.Skipf("already hidden here: %v", err)
	}
	hideMemory()
	defer func() { _ = unix.Prctl(unix.PR_SET_DUMPABLE, 1, 0, 0, 0) }()
	if read() == nil {
		t.Fatal("a child process reads the environment of rhizod")
	}
}
