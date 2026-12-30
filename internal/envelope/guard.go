package envelope

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/BluestemIS/rhizod/internal/durable"
	"github.com/nats-io/nats.go"
)

// Keys gives the public key with which a host signs in one role. known says whether the host is trusted at all.
type Keys interface {
	Key(host, role string) (key ed25519.PublicKey, known bool)
}

const (
	maxPerSender = 512  // unexpired messages remembered for one sender
	compactAfter = 4096 // lines in the file
)

// Refused says why a message was not accepted. Reason is one of a fixed set of words.
type Refused struct{ Reason, Detail string }

func (r *Refused) Error() string { return "message refused (" + r.Reason + "): " + r.Detail }

// record is one line of the file: a message that was used, and when.
type record struct {
	ID      string `json:"id,omitempty"`
	From    string `json:"from,omitempty"`
	Type    string `json:"type,omitempty"`
	Issued  int64  `json:"iat,omitempty"`
	Expires int64  `json:"exp,omitempty"`
	At      int64  `json:"at"`
}

// Guard accepts each valid message once. It writes a message to its file before the caller
// may act on it, so a restart does not make old messages new again.
type Guard struct {
	name, path string
	keys       Keys
	now        func() time.Time

	mu      sync.Mutex
	file    *os.File
	lines   int
	seen    map[string]record // by ID
	last    map[string]record // newest message of an ordered type, by type and sender
	high    int64             // latest time at which a message was used
	refused map[string]uint64
}

// NewGuard opens the memory of used messages at path. With an empty path it only remembers
// until the process ends, which is enough for a command that waits for one answer on a new subject.
func NewGuard(name, path string, keys Keys) (*Guard, error) {
	return newGuard(name, path, keys, time.Now)
}

func newGuard(name, path string, keys Keys, now func() time.Time) (*Guard, error) {
	g := &Guard{name: name, path: path, keys: keys, now: now,
		seen: map[string]record{}, last: map[string]record{}, refused: map[string]uint64{}}
	if path == "" {
		return g, nil
	}
	if err := g.load(); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, err
	}
	if err := g.compact(); err != nil {
		return nil, err
	}
	return g, nil
}

// CheckMemory tells whether NewGuard could open the memory at path. It changes nothing.
func CheckMemory(path string) error {
	g := &Guard{path: path, seen: map[string]record{}, last: map[string]record{}}
	if err := g.load(); err != nil {
		return err
	}
	return durable.Writable(path, path+".tmp")
}

func (g *Guard) load() error {
	data, err := os.ReadFile(g.path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	for n := 1; sc.Scan(); n++ {
		var r record
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			// A crash can cut off the last line. Nobody acted on that message.
			if !sc.Scan() && !bytes.HasSuffix(data, []byte("\n")) {
				break
			}
			return fmt.Errorf("%s line %d is damaged: %w", g.path, n, err)
		}
		g.remember(r)
	}
	if err := sc.Err(); err != nil {
		return fmt.Errorf("%s: %w", g.path, err)
	}
	return nil
}

func (g *Guard) remember(r record) {
	g.high = max(g.high, r.At)
	if r.ID == "" {
		return
	}
	g.seen[r.ID] = r
	if key := r.Type + " " + r.From; kinds[r.Type].ordered && r.Issued >= g.last[key].Issued {
		g.last[key] = r
	}
}

// forget drops messages that can never be valid again. It counts from the last recorded use and not from
// the clock: open refuses every time before high-Skew, so a clock that steps back cannot revive a dropped one.
func (g *Guard) forget() {
	for id, r := range g.seen {
		if r.Expires < g.high-Skew.Milliseconds() {
			delete(g.seen, id)
		}
	}
}

// compact replaces the file with what must be remembered.
func (g *Guard) compact() error {
	g.forget()
	keep := []record{{At: g.high}}
	for _, r := range g.seen {
		keep = append(keep, r)
	}
	var b bytes.Buffer
	for _, r := range keep {
		line, _ := json.Marshal(r)
		b.Write(append(line, '\n'))
	}
	tmp := g.path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	if _, err = f.Write(b.Bytes()); err == nil {
		err = f.Sync()
	}
	if err == nil {
		err = os.Rename(tmp, g.path)
	}
	if err == nil {
		err = syncDir(filepath.Dir(g.path))
	}
	if err != nil {
		f.Close()
		return err
	}
	if g.file != nil {
		g.file.Close()
	}
	g.file, g.lines = f, len(keep)
	return nil
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func (g *Guard) store(r record) error {
	if g.path == "" {
		return nil
	}
	if g.file == nil {
		return fmt.Errorf("%s is closed", g.path)
	}
	if g.lines >= compactAfter && g.lines > 2*len(g.seen) {
		if err := g.compact(); err != nil {
			return err
		}
	}
	line, _ := json.Marshal(r)
	if _, err := g.file.Write(append(line, '\n')); err != nil {
		// Half a line may be in the file. Do not write behind it.
		g.file.Close()
		g.file = nil
		return err
	}
	g.lines++
	return g.file.Sync()
}

// Close closes the file. The guard refuses every message afterwards.
func (g *Guard) Close() {
	if g == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.file != nil {
		g.file.Close()
		g.file = nil
	}
}

func (g *Guard) refuse(reason, format string, args ...any) error {
	if g != nil {
		g.mu.Lock()
		defer g.mu.Unlock()
		return g.refuseLocked(reason, format, args...)
	}
	return &Refused{reason, fmt.Sprintf(format, args...)}
}

func (g *Guard) refuseLocked(reason, format string, args ...any) error {
	g.refused[reason]++
	return &Refused{reason, fmt.Sprintf(format, args...)}
}

func (g *Guard) open(typ string, m *nats.Msg) (Envelope, error) {
	var e Envelope
	k, known := kinds[typ]
	if g == nil || g.keys == nil || !known || m == nil {
		return e, g.refuse("setup", "no guard for %q", typ)
	}
	// Limits come first, then the signature. Nothing from an unproven sender is remembered.
	if len(m.Data) > k.max {
		return e, g.refuse("size", "%s has %d bytes, the limit is %d", typ, len(m.Data), k.max)
	}
	h := m.Header.Values(Header)
	if len(h) == 0 {
		return e, g.refuse("unsigned", "%s on %s has no envelope", typ, m.Subject)
	}
	if len(h) > 1 || len(h[0]) > maxHeader {
		return e, g.refuse("envelope", "%s on %s: more than one envelope, or too long", typ, m.Subject)
	}
	var v struct{ V int }
	if json.Unmarshal([]byte(h[0]), &v) == nil && v.V != Version {
		return e, g.refuse("version", "%s on %s has version %d", typ, m.Subject, v.V)
	}
	if err := strict([]byte(h[0]), &e); err != nil {
		return e, g.refuse("envelope", "%s on %s: %v", typ, m.Subject, err)
	}
	key, trusted := g.keys.Key(e.From, e.Role)
	if !trusted {
		return e, g.refuse("sender", "%q is not a trusted host", e.From)
	}
	if key == nil {
		return e, g.refuse("role", "%s may not sign as %q", e.From, e.Role)
	}
	sig, err := base64.StdEncoding.DecodeString(e.Sig)
	if err != nil || !ed25519.Verify(key, e.signed(m.Data), sig) {
		return e, g.refuse("signature", "%s that claims to be from %s", typ, e.From)
	}
	if e.Type != typ {
		return e, g.refuse("type", "%s from %s, expected %s", e.Type, e.From, typ)
	}
	if e.Role != k.role {
		return e, g.refuse("role", "%s may not send a %s as %q", e.From, typ, e.Role)
	}
	if e.Subject != m.Subject || !k.allows(e.From, m.Subject) {
		return e, g.refuse("subject", "%s from %s was signed for %q and came on %q", typ, e.From, e.Subject, m.Subject)
	}
	if len(e.ID) != 36 {
		return e, g.refuse("envelope", "%s from %s has no usable ID", typ, e.From)
	}

	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now().UnixMilli()
	skew := Skew.Milliseconds()
	switch {
	case now < g.high-skew:
		return e, g.refuseLocked("clock", "the clock of this host went back by %d s. Messages wait until it is right again", (g.high-now)/1000)
	case e.Expires <= e.Issued || e.Expires-e.Issued > TTL.Milliseconds():
		return e, g.refuseLocked("lifetime", "%s from %s may live at most %s", typ, e.From, TTL)
	case e.Issued > now+skew:
		return e, g.refuseLocked("future", "%s from %s is from %d s in the future", typ, e.From, (e.Issued-now)/1000)
	case now >= e.Expires:
		return e, g.refuseLocked("expired", "%s from %s expired %d s ago", typ, e.From, (now-e.Expires)/1000)
	}
	if _, used := g.seen[e.ID]; used {
		return e, g.refuseLocked("replay", "%s %s from %s was used before", typ, e.ID, e.From)
	}
	if k.ordered && e.Issued < g.last[typ+" "+e.From].Issued {
		return e, g.refuseLocked("older", "%s from %s is older than the last one", typ, e.From)
	}
	g.forget()
	n := 0
	for _, r := range g.seen {
		if r.From == e.From && r.Expires > now {
			n++
		}
	}
	if n >= maxPerSender {
		return e, g.refuseLocked("flood", "%s sent more than %d messages in %s", e.From, maxPerSender, TTL)
	}
	r := record{ID: e.ID, From: e.From, Type: typ, Issued: e.Issued, Expires: e.Expires, At: now}
	if err := g.store(r); err != nil {
		return e, g.refuseLocked("storage", "cannot record the use of %s: %v", e.ID, err)
	}
	g.remember(r)
	return e, nil
}

// Metrics counts refused messages. One textfile may hold a metric only once, so all guards of a process go together.
func Metrics(guards ...*Guard) string {
	var lines []string
	for _, g := range guards {
		if g == nil {
			continue
		}
		g.mu.Lock()
		for reason, n := range g.refused {
			lines = append(lines, fmt.Sprintf("rhizod_messages_refused_total{receiver=%q,reason=%q} %d\n", g.name, reason, n))
		}
		g.mu.Unlock()
	}
	if len(lines) == 0 {
		return ""
	}
	sort.Strings(lines)
	return "# HELP rhizod_messages_refused_total Messages that were not accepted, by reason.\n# TYPE rhizod_messages_refused_total counter\n" + strings.Join(lines, "")
}
