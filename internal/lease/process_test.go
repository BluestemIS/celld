package lease

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/BluestemIS/rhizod/internal/durable"
	"github.com/BluestemIS/rhizod/internal/journal"
)

// fileStore lets several processes share the records.
type fileStore struct{ path string }

func (s fileStore) load() (r struct {
	Rev  uint64
	Data []byte
}) {
	data, _ := os.ReadFile(s.path)
	_ = json.Unmarshal(data, &r)
	return r
}
func (s fileStore) ReadLease(string) ([]byte, uint64, error) {
	r := s.load()
	return r.Data, r.Rev, nil
}
func (s fileStore) WriteLease(_ string, data []byte, rev uint64) (uint64, error) {
	free, err := durable.Lock(s.path)
	if err != nil {
		return 0, err
	}
	defer free()
	r := s.load()
	if r.Rev != rev {
		return 0, ErrConflict
	}
	r.Rev, r.Data = rev+1, data
	out, _ := json.Marshal(r)
	return r.Rev, durable.Replace(s.path, out, 0o600)
}

// worker writes one line at the start and one at the end of each change.
func worker(dir string) {
	r := NewManager(fileStore{filepath.Join(dir, "store")}, Config{Owner: "node1", Dir: dir, TTL: 250 * time.Millisecond,
		Settled: func(context.Context, Work) (string, error) { return "active", nil }}).Resource("host.node1")
	log, err := os.OpenFile(filepath.Join(dir, "log"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		panic(err)
	}
	for {
		l, err := r.Acquire(context.Background(), "work")
		if err != nil {
			time.Sleep(3 * time.Millisecond)
			continue
		}
		for range 5 {
			_ = l.Act(l.Context(), "x", "y", nil, func(context.Context) error {
				fmt.Fprintf(log, "start %d\n", l.Epoch())
				time.Sleep(4 * time.Millisecond)
				fmt.Fprintf(log, "end %d\n", l.Epoch())
				return nil
			})
			time.Sleep(time.Millisecond)
		}
		l.Release()
	}
}

// Processes are frozen, woken and killed at any point. Changes never overlap, and a replaced owner changes nothing.
func TestProcesses(t *testing.T) {
	if dir := os.Getenv("LEASE_WORKER"); dir != "" {
		worker(dir)
	}
	dir := t.TempDir()
	start := func() *exec.Cmd {
		c := exec.Command(os.Args[0], "-test.run=^TestProcesses$")
		c.Env = append(os.Environ(), "LEASE_WORKER="+dir)
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		return c
	}
	procs := []*exec.Cmd{start(), start(), start()}
	defer func() {
		for _, c := range procs {
			_ = c.Process.Kill()
			_ = c.Wait()
		}
	}()
	kills, freezes := 0, 0
	for end := time.Now().Add(9 * time.Second); time.Now().Before(end); time.Sleep(time.Duration(rand.Intn(120)) * time.Millisecond) {
		i := rand.Intn(len(procs))
		if rand.Intn(4) == 0 {
			_ = procs[i].Process.Kill()
			_ = procs[i].Wait()
			procs[i] = start()
			kills++
			continue
		}
		p := procs[i].Process
		_ = p.Signal(syscall.SIGSTOP)
		time.Sleep(time.Duration(rand.Intn(500)) * time.Millisecond)
		_ = p.Signal(syscall.SIGCONT)
		freezes++
	}
	data, err := os.ReadFile(filepath.Join(dir, "log"))
	if err != nil {
		t.Fatal(err)
	}
	var open, last uint64
	epochs, changes := map[uint64]bool{}, 0
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var word string
		var n uint64
		if _, err := fmt.Sscan(line, &word, &n); err != nil {
			t.Fatal(line, err)
		}
		if n < last {
			t.Fatalf("epoch %d worked after %d", n, last)
		}
		switch {
		case word == "end" && open != n:
			t.Fatalf("epoch %d ended, %d had started", n, open)
		case word == "start" && open == n:
			t.Fatalf("epoch %d started twice", n)
		}
		open, last = n, n
		if word == "end" {
			open = 0
			changes++
		}
		epochs[n] = true
	}
	// Every change has a record of its start, and at most one worker at the end leaves one without an end.
	for _, c := range procs {
		_ = c.Process.Kill()
		_ = c.Wait()
	}
	ends, broken := map[string]string{}, 0
	if err := journal.Open(journal.File(dir)).Send(func(r journal.Record) error {
		switch r.Result {
		case journal.Started:
			ends[r.ID] = ""
		case journal.Unknown:
		default:
			if e, ok := ends[r.ID]; !ok || e != "" {
				t.Errorf("%s of %s after %q", r.Result, r.ID, e)
			}
			ends[r.ID] = r.Result
			if r.Result == journal.Settled {
				broken++
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	noEnd := 0
	for _, e := range ends {
		if e == "" {
			noEnd++
		}
	}
	if noEnd > 1 || len(ends) < changes {
		t.Fatalf("%d actions recorded for %d changes, %d without an end", len(ends), changes, noEnd)
	}
	t.Logf("%d changes, %d owners, %d kills, %d freezes, %d broken off", changes, len(epochs), kills, freezes, broken)
	if changes < 50 || len(epochs) < 10 || kills == 0 || freezes == 0 {
		t.Fatal(errors.New("too little happened"))
	}
}
