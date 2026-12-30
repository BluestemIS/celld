package main

import (
	"log"

	"golang.org/x/sys/unix"
)

// hideMemory keeps other processes of the same user from reading the environment and memory of this one, in /proc or as
// a debugger. A command that an AI session starts is such a process. It does not hold against root.
func hideMemory() {
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		log.Printf("rhizod: memory is not hidden: %v", err)
	}
}
