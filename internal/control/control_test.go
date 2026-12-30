package control_test

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BluestemIS/rhizod/internal/control"
	"github.com/BluestemIS/rhizod/internal/control/controltest"
)

type entry struct {
	data []byte
	rev  uint64
}

// store is a mesh of one map. before runs once ahead of the next write.
type store struct {
	m      map[string]entry
	rev    uint64
	before func()
}

func newStore() *store { return &store{m: map[string]entry{}} }
func (s *store) ReadControl(k string) ([]byte, uint64, error) {
	return s.m[k].data, s.m[k].rev, nil
}
func (s *store) WriteControl(k string, d []byte, rev uint64) error {
	if f := s.before; f != nil {
		s.before = nil
		f()
	}
	if s.m[k].rev != rev {
		return errors.New("wrong revision")
	}
	s.rev++
	s.m[k] = entry{d, s.rev}
	return nil
}
func (s *store) copy() *store {
	c := newStore()
	c.rev = s.rev
	for k, v := range s.m {
		c.m[k] = v
	}
	return c
}

func memory(t *testing.T, c control.Config) *control.Memory {
	t.Helper()
	m, err := control.NewMemory(c)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// look returns "runs", "paused" or the start of the reason why nothing is certain.
func look(m *control.Memory, s *store, host string) string {
	v, err := m.Observe(s.m[control.KeyRelease].data, s.m[control.KeyStop].data)
	if err != nil {
		return err.Error()
	}
	if p, _ := v.Paused(host); p {
		return "paused"
	}
	return "runs"
}

func expect(t *testing.T, what, got, want string) {
	t.Helper()
	if !strings.Contains(got, want) {
		t.Errorf("%s: got %q, want %q", what, got, want)
	}
}

func ok(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestLifecycle(t *testing.T) {
	sw, s := controltest.New(t), newStore()
	m := memory(t, sw.Host())
	expect(t, "empty mesh", look(m, s, "node1"), "missing")
	if err := sw.Pause(s, control.All); err == nil {
		t.Error("stop written without a set up switch")
	}
	ok(t, sw.Init(s))
	expect(t, "after init", look(m, s, "node1"), "paused")
	ok(t, sw.Release(s, control.All))
	expect(t, "released", look(m, s, "node1"), "runs")
	ok(t, sw.Pause(s, "node1"))
	expect(t, "node1", look(m, s, "node1"), "paused")
	expect(t, "node1 in other case", look(m, s, "NODE1"), "paused")
	expect(t, "node3", look(m, s, "node3"), "runs")
	expect(t, "mesh as a whole", look(m, s, ""), "runs")
	ok(t, sw.Pause(s, control.All))
	expect(t, "all", look(m, s, "node3"), "paused")
	ok(t, sw.Release(s, control.All))
	expect(t, "node1 stays paused", look(m, s, "node1"), "paused")
	expect(t, "node3 runs", look(m, s, "node3"), "runs")
	if err := sw.Release(s, control.All); err == nil {
		t.Error("released what is not paused")
	}
	ok(t, sw.Release(s, "node1"))
	expect(t, "node1 runs", look(m, s, "node1"), "runs")
	for _, bad := range []string{"", "a b", "De", "x*"} {
		if err := sw.Pause(s, bad); err == nil {
			t.Errorf("paused %q", bad)
		}
	}
}

// Whatever a broker puts back, removes or damages, a host that has seen more stays paused.
func TestOldRecordsNeverRelease(t *testing.T) {
	sw, s := controltest.New(t), newStore()
	sw.Start(t, s)
	running := s.copy()
	ok(t, sw.Pause(s, control.All))
	cfg := sw.Host()
	m := memory(t, cfg)
	expect(t, "paused", look(m, s, "node1"), "paused")

	mix := func(rel, stop *store) *store {
		c := s.copy()
		c.m[control.KeyRelease], c.m[control.KeyStop] = rel.m[control.KeyRelease], stop.m[control.KeyStop]
		return c
	}
	empty := newStore()
	for _, again := range []string{"same process", "after a restart"} {
		expect(t, again+": all old", look(m, running, "node1"), "older")
		expect(t, again+": old stop", look(m, mix(s, running), "node1"), "older")
		expect(t, again+": no stop", look(m, mix(s, empty), "node1"), "missing")
		expect(t, again+": no release", look(m, mix(empty, s), "node1"), "missing")
		expect(t, again+": nothing", look(m, empty, "node1"), "missing")
		expect(t, again+": the real one", look(m, s, "node1"), "paused")
		m = memory(t, cfg)
	}
	ok(t, sw.Release(s, control.All))
	expect(t, "released", look(m, s, "node1"), "runs")
	ok(t, sw.Pause(s, "node1"))
	paused2 := s.copy()
	ok(t, sw.Release(s, "node1"))
	expect(t, "released again", look(m, s, "node1"), "runs")
	expect(t, "old release, new stop", look(m, mix(paused2, s), "node1"), "older")

	// A host that has seen nothing still notices a release that is newer than its stop record.
	fresh := memory(t, sw.Host())
	expect(t, "fresh host, stop record from before", look(fresh, mix(s, running), "node1"), "older than")

	// The brokers were restored from a backup. Nothing runs until the operator sets the switch up again.
	restored := running.copy()
	expect(t, "restored", look(m, restored, "node1"), "older")
	if err := sw.Release(restored, control.All); err == nil {
		t.Error("released on restored records")
	}
	ok(t, sw.Init(restored))
	expect(t, "set up again", look(m, restored, "node1"), "paused")
	ok(t, sw.Release(restored, control.All))
	expect(t, "released after restore", look(m, restored, "node1"), "runs")
}

func edit(t *testing.T, s *store, key string, f func(body string) string) *store {
	t.Helper()
	c := s.copy()
	var r struct {
		Body string `json:"body"`
		Sig  string `json:"sig"`
	}
	ok(t, json.Unmarshal(c.m[key].data, &r))
	r.Body = f(r.Body)
	d, _ := json.Marshal(r)
	c.m[key] = entry{d, c.m[key].rev}
	return c
}

func TestForgedRecords(t *testing.T) {
	sw, s := controltest.New(t), newStore()
	sw.Start(t, s)
	m := memory(t, sw.Host())
	expect(t, "real", look(m, s, "node1"), "runs")
	for _, k := range []string{control.KeyRelease, control.KeyStop} {
		expect(t, k+" altered", look(m, edit(t, s, k, func(b string) string { return strings.Replace(b, ":", ": ", 1) }), "node1"), "signature")
		junk := s.copy()
		for _, d := range []string{"x", "{}", `{"paused":false,"ts":"2026-01-01T00:00:00Z"}`, `{"stream":"KV_mesh_state","seq":7}`, strings.Repeat(" ", 70000)} {
			junk.m[k] = entry{[]byte(d), 1}
			if got := look(m, junk, "node1"); got == "runs" || got == "paused" {
				t.Errorf("%s = %.40q: %s", k, d, got)
			}
		}
		// Each record in the place of the other one.
		swapped := s.copy()
		swapped.m[control.KeyRelease], swapped.m[control.KeyStop] = s.m[control.KeyStop], s.m[control.KeyRelease]
		expect(t, "swapped", look(m, swapped, "node1"), "signature")
	}
	// The keys of another mesh.
	other, o := controltest.New(t), newStore()
	other.Start(t, o)
	expect(t, "other keys", look(m, o, "node1"), "signature")
}

// The stop key can stop, and nothing else.
func TestStopKeyCannotRelease(t *testing.T) {
	sw, s := controltest.New(t), newStore()
	ok(t, sw.Init(s))
	keys, err := control.LoadKeys(filepath.Join(sw.Dir, "control_keys.yaml"))
	ok(t, err)
	stop := sw.StopKey
	m := memory(t, sw.Host())
	p, err := control.PlanRelease(s, m, control.All, "", "thief")
	ok(t, err)
	if err := p.Commit(s, m, stop); err == nil {
		t.Fatal("released with the stop key")
	}
	if _, err := control.Init(s, m, stop, 0, "thief"); err == nil {
		t.Fatal("set up with the stop key")
	}
	expect(t, "still", look(m, s, "node1"), "paused")

	// With the stop key a thief can drop a stop from the record. Hosts that saw it stay paused.
	ok(t, sw.Release(s, control.All))
	ok(t, sw.Pause(s, "node1"))
	witness := memory(t, sw.Host())
	expect(t, "witness", look(witness, s, "node1"), "paused")
	without := s.copy()
	forged := control.SealStop(t, stop, control.StopRecord{Seq: 1 << 50})
	without.m[control.KeyStop] = entry{forged, 99}
	expect(t, "witness after the theft", look(witness, without, "node1"), "paused")
	_, err = control.Pause(without, keys, stop, "node3", "", "x")
	ok(t, err)
	expect(t, "witness after more", look(witness, without, "node1"), "paused")
	ok(t, sw.Release(without, "node3"))
	expect(t, "a release clears what the operator saw", look(witness, without, "node3"), "runs")
}

// Two different records with one number mean that somebody else signs with the key.
func TestConflict(t *testing.T) {
	sw, s := controltest.New(t), newStore()
	sw.Start(t, s)
	a, b := s.copy(), s.copy()
	ok(t, sw.Pause(a, "node1"))
	ok(t, sw.Pause(b, "node3"))
	m := memory(t, sw.Host())
	expect(t, "a", look(m, a, "node1"), "paused")
	expect(t, "b", look(m, b, "node1"), "two different")

	// The same with two releases.
	ok(t, sw.Pause(s, control.All))
	a, b = s.copy(), s.copy()
	for reason, c := range map[string]*store{"one": a, "two": b} {
		op := memory(t, sw.Host())
		p, err := control.PlanRelease(c, op, control.All, reason, "op")
		ok(t, err)
		ok(t, p.Commit(c, op, sw.ReleaseKey))
	}
	m = memory(t, sw.Host())
	expect(t, "a", look(m, a, "node1"), "runs")
	expect(t, "b", look(m, b, "node1"), "two different releases")
}

// A stop that comes while the operator types the passphrase is not cleared.
func TestStopDuringRelease(t *testing.T) {
	sw, s := controltest.New(t), newStore()
	ok(t, sw.Init(s))
	s.before = func() { ok(t, sw.Pause(s, control.All)) }
	ok(t, sw.Release(s, control.All))
	m := memory(t, sw.Host())
	expect(t, "after the release", look(m, s, "node1"), "paused")
	ok(t, sw.Release(s, control.All))
	expect(t, "after a second release", look(m, s, "node1"), "runs")

	// Two stops at once are both kept.
	s.before = func() { ok(t, sw.Pause(s, "node1")) }
	ok(t, sw.Pause(s, "node3"))
	expect(t, "first", look(m, s, "node1"), "paused")
	expect(t, "second", look(m, s, "node3"), "paused")

	// Two releases at once: the second one fails.
	s.before = func() { ok(t, sw.Release(s, "node1")) }
	if err := sw.Release(s, "node3"); err == nil {
		t.Error("two releases from one state")
	}
}

func TestMemoryFile(t *testing.T) {
	sw, s := controltest.New(t), newStore()
	sw.Start(t, s)
	old := s.copy()
	cfg := sw.Host()
	a, b := memory(t, cfg), memory(t, cfg) // two programs on one host
	expect(t, "b", look(b, s, "node1"), "runs")
	ok(t, sw.Pause(s, "node1"))
	expect(t, "a", look(a, s, "node1"), "paused")
	// b still remembers the first record. A record between that and what a has seen is old for the whole host.
	middle := s.copy()
	ok(t, sw.Pause(s, "node3"))
	expect(t, "a", look(a, s, "node3"), "paused")
	expect(t, "b in the middle", look(b, middle, "node3"), "older")
	// A new start of b knows what only a has seen.
	expect(t, "b later", look(memory(t, cfg), old, "node1"), "older")

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if m, err := control.NewMemory(cfg); err != nil || look(m, s, "node1") != "paused" {
				t.Error("parallel use", err)
			}
		}()
	}
	wg.Wait()

	ok(t, os.WriteFile(cfg.SeenFile, []byte(`{"gen":`), 0o600))
	if _, err := control.NewMemory(cfg); err == nil {
		t.Error("damaged memory accepted")
	}
	// Without a place to remember, a new record is not accepted.
	cfg.SeenFile = filepath.Join(cfg.KeysFile, "x")
	if m, err := control.NewMemory(cfg); err == nil {
		if got := look(m, s, "node3"); got == "runs" || got == "paused" {
			t.Error("used a record without remembering it")
		}
	}
}

// The brokers were restored, and the operator has not seen the last stops. Init must still be above them.
func TestInitAfterUnseenStops(t *testing.T) {
	sw, s := controltest.New(t), newStore()
	control.SetClock(t, time.Now().Add(-time.Hour))
	sw.Start(t, s)
	old := s.copy()
	host := memory(t, sw.Host())
	for i := 0; i < 20; i++ {
		ok(t, sw.Pause(s, "node1"))
		expect(t, "node1", look(host, s, "node1"), "paused")
	}
	control.SetClock(t, time.Now())
	ok(t, sw.Init(old))
	expect(t, "host", look(host, old, "node1"), "paused")
	ok(t, sw.Release(old, control.All))
	expect(t, "host", look(host, old, "node1"), "runs")
}

// As before, but the clock was wrong. Hosts tell the number.
func TestInitAbove(t *testing.T) {
	control.SetClock(t, time.UnixMilli(1))
	sw, s := controltest.New(t), newStore()
	sw.Start(t, s)
	for i := 0; i < 5; i++ {
		ok(t, sw.Pause(s, control.All))
		ok(t, sw.Release(s, control.All))
	}
	host := memory(t, sw.Host())
	expect(t, "host", look(host, s, "node1"), "runs")
	key, lost := sw.ReleaseKey, newStore()
	_, err := control.Init(lost, memory(t, sw.Host()), key, 0, "op")
	ok(t, err)
	expect(t, "too low", look(host, lost, "node1"), "older than release 7")
	_, err = control.Init(lost, memory(t, sw.Host()), key, 7, "op")
	ok(t, err)
	expect(t, "high enough", look(host, lost, "node1"), "paused")
	// Init keeps what was paused.
	ok(t, sw.Pause(s, "node1"))
	ok(t, sw.Init(s))
	ok(t, sw.Release(s, control.All))
	expect(t, "node1 after init", look(host, s, "node1"), "paused")
}

func TestKeyFiles(t *testing.T) {
	d := t.TempDir()
	if err := control.CreateKeys(d, "short"); err == nil {
		t.Error("short passphrase")
	}
	ok(t, control.CreateKeys(d, "long enough pass"))
	if err := control.CreateKeys(d, "long enough pass"); err == nil {
		t.Error("keys replaced")
	}
	rel := filepath.Join(d, "release.key")
	if _, err := control.LoadReleaseKey(rel, "long enough pasS"); err == nil || err.Error() != "wrong passphrase" {
		t.Error(err)
	}
	key, err := control.LoadReleaseKey(rel, "long enough pass")
	ok(t, err)
	data, _ := os.ReadFile(rel)
	if strings.Contains(string(data), string(key.Seed())) {
		t.Error("seed in clear")
	}
	for _, f := range []string{"release.key", "stop.key"} {
		if i, _ := os.Stat(filepath.Join(d, f)); i.Mode().Perm() != 0o600 {
			t.Error(f, i.Mode())
		}
	}
	pub := filepath.Join(d, "control_keys.yaml")
	good, _ := os.ReadFile(pub)
	k, err := control.LoadKeys(pub)
	ok(t, err)
	if !k.Release[0].Equal(key.Public().(ed25519.PublicKey)) {
		t.Error("wrong public key")
	}
	line := strings.TrimSpace(strings.Split(strings.Split(string(good), "release:")[1], "stop:")[0])
	for name, text := range map[string]string{"no release": "stop: []\n", "unknown": string(good) + "x: 1\n", "bad key": "release: [abc]\n", "one key for both": "release:\n    " + line + "\nstop:\n    " + line + "\n"} {
		ok(t, os.WriteFile(pub, []byte(text), 0o600))
		if _, err := control.LoadKeys(pub); err == nil {
			t.Error(name, "accepted")
		}
	}
}
