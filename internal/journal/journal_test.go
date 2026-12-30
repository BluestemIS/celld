package journal

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func start(id string) Record { return Record{ID: id, Result: Started, Op: "restart", Target: "db"} }

func fresh(t *testing.T) *Journal { return Open(filepath.Join(t.TempDir(), "journal.jsonl")) }

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func sent(t *testing.T, j *Journal) (ids []string) {
	t.Helper()
	must(t, j.Send(func(r Record) error { ids = append(ids, r.ID+"."+r.Result); return nil }))
	return ids
}

func TestSendOnceInOrder(t *testing.T) {
	j := fresh(t)
	must(t, j.Send(func(Record) error { t.Error("sent"); return nil }))
	for i := range 5 {
		must(t, j.Add(start(fmt.Sprint(i))))
	}
	down := errors.New("down")
	n := 0
	if err := j.Send(func(Record) error {
		if n++; n == 3 {
			return down
		}
		return nil
	}); !errors.Is(err, down) {
		t.Fatal(err)
	}
	// Another program goes on where this one stopped.
	if got := fmt.Sprint(sent(t, Open(j.path))); got != "[2.started 3.started 4.started]" {
		t.Fatal(got)
	}
	if got := sent(t, j); got != nil {
		t.Fatal(got)
	}
}

func TestCutOffLine(t *testing.T) {
	j := fresh(t)
	must(t, j.Add(start("a")))
	good, _ := os.ReadFile(j.path)
	must(t, j.Add(start("b")))
	all, _ := os.ReadFile(j.path)
	for n := len(good); n < len(all); n++ {
		must(t, os.WriteFile(j.path, all[:n], 0o600))
		j := Open(j.path)
		must(t, j.Add(start("c")))
		if got := fmt.Sprint(sent(t, j)); got != "[a.started c.started]" {
			t.Fatalf("cut at %d: %s", n, got)
		}
	}
}

// A new line that is shorter than the rest of the old one must not leave a tail.
func TestLongCutOffLine(t *testing.T) {
	j := fresh(t)
	must(t, j.Add(start("a")))
	good, _ := os.ReadFile(j.path)
	must(t, os.WriteFile(j.path, append(good, strings.Repeat("x", 5000)...), 0o600))
	must(t, j.Add(start("b")))
	if got := fmt.Sprint(sent(t, j)); got != "[a.started b.started]" {
		t.Fatal(got)
	}
}

// The disk took the whole line and then reported an error. The change is refused, so the record must go.
func TestRefusedLineGoes(t *testing.T) {
	j := fresh(t)
	must(t, j.Add(start("a")))
	real := j.write
	j.write = func(f *os.File, data []byte) error { _ = real(f, data); return syscall.EIO }
	if err := j.Add(start("b")); !errors.Is(err, syscall.EIO) {
		t.Fatal(err)
	}
	if got := fmt.Sprint(sent(t, Open(j.path))); got != "[a.started]" {
		t.Fatal(got)
	}
}

func TestDamagedFileStopsChanges(t *testing.T) {
	for _, bad := range []string{"x\n", "{}\n", `{"seq":1}` + "\n" + `{"seq":1}` + "\n"} {
		j := fresh(t)
		must(t, os.WriteFile(j.path, []byte(bad), 0o600))
		if j.Ready() == nil || j.Add(start("a")) == nil || !strings.Contains(j.Metrics("execd"), `rhizod_journal_usable{role="execd"} 0`) {
			t.Fatalf("%q was accepted", bad)
		}
		must(t, os.Remove(j.path))
		must(t, j.Add(start("a")))
		if !strings.Contains(j.Metrics("execd"), `rhizod_journal_usable{role="execd"} 1`) {
			t.Fatal("not usable again")
		}
	}
	if (*Journal)(nil).Ready() == nil || (*Journal)(nil).Add(start("a")) == nil {
		t.Fatal("no journal, but accepted")
	}
}

func TestFullDisk(t *testing.T) {
	j := fresh(t)
	must(t, j.Add(start("a")))
	real := j.write
	j.write = func(f *os.File, data []byte) error {
		_, _ = f.Write(data[:len(data)/2])
		return syscall.ENOSPC
	}
	if err := j.Add(start("b")); !errors.Is(err, syscall.ENOSPC) || !strings.Contains(j.Metrics("execd"), `rhizod_journal_usable{role="execd"} 0`) {
		t.Fatal(err)
	}
	j.write = real
	must(t, j.Add(start("c")))
	if got := fmt.Sprint(sent(t, j)); got != "[a.started c.started]" {
		t.Fatal(got)
	}
}

func TestBacklog(t *testing.T) {
	j := fresh(t)
	must(t, j.Add(start("old")))
	now := time.Now()
	j.now = func() time.Time { return now.Add(maxWait + time.Minute) }
	if j.Ready() == nil || j.Add(start("new")) == nil {
		t.Fatal("a start was accepted although nothing was sent for hours")
	}
	must(t, j.Add(Record{ID: "old", Result: OK})) // an end always
	if !strings.Contains(j.Metrics("execd"), `rhizod_journal_unsent{role="execd"} 2`) || !strings.Contains(j.Metrics("execd"), `rhizod_journal_usable{role="execd"} 1`) {
		t.Fatal(j.Metrics("execd"))
	}
	sent(t, j)
	must(t, j.Ready())

	j = fresh(t)
	for i := range maxUnsent {
		must(t, j.Add(Record{ID: fmt.Sprint(i), Result: OK}))
	}
	if j.Ready() == nil {
		t.Fatal("no limit")
	}
	sent(t, j)
	must(t, j.Add(start("new")))
}

// The file stays small, and no record goes before the mesh has it.
func TestFileIsBounded(t *testing.T) {
	defer func(f int64, k int) { maxFile, keep = f, k }(maxFile, keep)
	maxFile, keep = 20_000, 30
	j := fresh(t)
	pad := strings.Repeat("x", maxDetail+500)
	var last []string
	for i := range 300 {
		must(t, j.Add(Record{ID: fmt.Sprint(i), Result: OK, Detail: pad}))
		if i%50 == 49 && i < 200 {
			last = append(last, sent(t, j)...)
		}
	}
	info, _ := os.Stat(j.path)
	if info.Size() > int64(101*(maxDetail+300)) {
		t.Fatalf("%d bytes", info.Size())
	}
	last = append(last, sent(t, Open(j.path))...)
	if len(last) != 300 {
		t.Fatalf("%d records sent", len(last))
	}
	for i, id := range last {
		if id != fmt.Sprintf("%d.ok", i) {
			t.Fatalf("record %d is %s", i, id)
		}
	}
}

func TestManyPrograms(t *testing.T) {
	j := fresh(t)
	var wg sync.WaitGroup
	var mu sync.Mutex
	got := map[string]int{}
	for p := range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			j := Open(j.path)
			for i := range 25 {
				if err := j.Add(start(fmt.Sprint(p, "-", i))); err != nil {
					t.Error(err)
				}
				if i%5 == 0 {
					if err := j.Send(func(r Record) error { mu.Lock(); got[r.ID]++; mu.Unlock(); return nil }); err != nil {
						t.Error(err)
					}
				}
			}
		}()
	}
	wg.Wait()
	must(t, j.Send(func(r Record) error { got[r.ID]++; return nil }))
	if len(got) != 100 {
		t.Fatalf("%d of 100 records", len(got))
	}
}
