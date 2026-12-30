// Package control is the pause switch of the mesh.
//
// Two signed records are kept in the mesh. The stop record lists what was paused; its key needs no
// passphrase, so a stop is always quick. The release record says up to which stop the operator has
// cleared; its key is encrypted with a passphrase. Every host remembers the highest numbers it has seen.
// The mesh runs only if both records are present, valid and not older than that. Anything else is a pause.
package control

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/BluestemIS/rhizod/internal/durable"
	"github.com/BluestemIS/rhizod/internal/envelope"
	"gopkg.in/yaml.v3"
)

const (
	KeyStop    = "control.stop"
	KeyRelease = "control.release"

	// All is the scope of the whole mesh. Every other scope is a host.
	All = "*"

	maxRecord = 64 << 10
	maxNumber = 1 << 53
)

var hostName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)

func validScope(s string) bool { return s == All || hostName.MatchString(s) }

// Config is part of the connection settings of every role.
type Config struct {
	KeysFile string `yaml:"keys_file"` // public keys, default /etc/rhizod/control_keys.yaml
	SeenFile string `yaml:"seen_file"` // memory of this host, default /var/lib/rhizod/control.json
}

// WithDefaults fills in the usual paths.
func (c Config) WithDefaults() Config {
	if c.KeysFile == "" {
		c.KeysFile = "/etc/rhizod/control_keys.yaml"
	}
	if c.SeenFile == "" {
		c.SeenFile = "/var/lib/rhizod/control.json"
	}
	return c
}

// Stop is one pause of one scope. Seq counts over all scopes.
type Stop struct {
	Seq    uint64    `json:"seq"`
	Reason string    `json:"reason"`
	By     string    `json:"by"`
	At     time.Time `json:"at"`
}

// StopRecord holds every stop that was not cleared when it was written.
type StopRecord struct {
	Seq   uint64          `json:"seq"`
	Stops map[string]Stop `json:"stops"`
}

// Release lets the mesh run, except for the scopes in Keep and for every stop after Cleared.
type Release struct {
	Gen     uint64          `json:"gen"`
	Cleared uint64          `json:"cleared"`
	Keep    map[string]Stop `json:"keep"`
	By      string          `json:"by"`
	Reason  string          `json:"reason"`
	At      time.Time       `json:"at"`
}

func (r StopRecord) check() error {
	if r.Seq == 0 || r.Seq > maxNumber {
		return errors.New("bad number")
	}
	for scope, s := range r.Stops {
		if !validScope(scope) || s.Seq == 0 || s.Seq > r.Seq {
			return fmt.Errorf("bad stop of %q", scope)
		}
	}
	return nil
}

func (r Release) check() error {
	if r.Gen == 0 || r.Gen > maxNumber || r.At.IsZero() {
		return errors.New("bad generation or time")
	}
	for scope := range r.Keep {
		if !validScope(scope) {
			return fmt.Errorf("bad scope %q", scope)
		}
	}
	return nil
}

// Keys are the public keys that may sign the records.
type Keys struct{ Stop, Release []ed25519.PublicKey }

func LoadKeys(path string) (Keys, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Keys{}, err
	}
	var doc struct {
		Stop    []string `yaml:"stop"`
		Release []string `yaml:"release"`
	}
	d := yaml.NewDecoder(bytes.NewReader(data))
	d.KnownFields(true)
	if err := d.Decode(&doc); err != nil {
		return Keys{}, fmt.Errorf("%s: %w", path, err)
	}
	parse := func(in []string) ([]ed25519.PublicKey, error) {
		var out []ed25519.PublicKey
		for i, s := range in {
			b, err := base64.StdEncoding.DecodeString(s)
			if err != nil || len(b) != ed25519.PublicKeySize {
				return nil, fmt.Errorf("%s: public key %d is damaged", path, i+1) // it could be a private one
			}
			out = append(out, b)
		}
		return out, nil
	}
	var k Keys
	if k.Stop, err = parse(doc.Stop); err != nil {
		return Keys{}, err
	}
	if k.Release, err = parse(doc.Release); err != nil {
		return Keys{}, err
	}
	if len(k.Release) == 0 {
		return Keys{}, fmt.Errorf("%s: no release key", path)
	}
	for _, s := range k.Stop {
		for _, r := range k.Release {
			if s.Equal(r) {
				return Keys{}, fmt.Errorf("%s: one key for stop and release", path)
			}
		}
	}
	return k, nil
}

// signed is the form in which a record is stored. Body is the JSON text that was signed.
type signed struct {
	Body string `json:"body"`
	Sig  string `json:"sig"`
}

func seal(name string, key ed25519.PrivateKey, body any) ([]byte, error) {
	b, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	out, err := json.Marshal(signed{string(b), base64.StdEncoding.EncodeToString(ed25519.Sign(key, envelope.Canonical("rhizod/"+name, string(b))))})
	if err == nil && len(out) > maxRecord {
		err = errors.New("record too large")
	}
	return out, err
}

func strict(data []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("data after the record")
	}
	return nil
}

// open checks and decodes a record. With keys == nil it does not check the signature; that is for display only.
func open(name string, data []byte, keys []ed25519.PublicKey, display bool, body interface{ check() error }) (sum string, err error) {
	if len(data) == 0 {
		return "", fmt.Errorf("%s is missing", name)
	}
	if len(data) > maxRecord {
		return "", fmt.Errorf("%s is too large", name)
	}
	var s signed
	if err := strict(data, &s); err != nil {
		return "", fmt.Errorf("%s is damaged: %w", name, err)
	}
	sig, err := base64.StdEncoding.DecodeString(s.Sig)
	ok := display
	for _, k := range keys {
		ok = ok || err == nil && ed25519.Verify(k, envelope.Canonical("rhizod/"+name, s.Body), sig)
	}
	if !ok {
		return "", fmt.Errorf("%s has no valid signature", name)
	}
	if err := strict([]byte(s.Body), body); err != nil {
		return "", fmt.Errorf("%s is damaged: %w", name, err)
	}
	if err := body.check(); err != nil {
		return "", fmt.Errorf("%s: %w", name, err)
	}
	h := sha256.Sum256([]byte(s.Body))
	return hex.EncodeToString(h[:]), nil
}

func (k Keys) openRelease(data []byte) (r Release, sum string, err error) {
	sum, err = open(KeyRelease, data, k.Release, false, &r)
	return r, sum, err
}

// openStop also accepts the release key, because Init writes both records.
func (k Keys) openStop(data []byte) (r StopRecord, sum string, err error) {
	sum, err = open(KeyStop, data, append(append([]ed25519.PublicKey(nil), k.Stop...), k.Release...), false, &r)
	return r, sum, err
}

// View is what is paused.
type View struct {
	Gen, Seq uint64
	Stops    map[string]Stop
}

func view(rel Release, seq uint64, stops map[string]Stop) View {
	v := View{Gen: rel.Gen, Seq: seq, Stops: map[string]Stop{}}
	for scope, s := range rel.Keep {
		v.Stops[scope] = s
	}
	for scope, s := range stops {
		if s.Seq > rel.Cleared {
			v.Stops[scope] = s
		}
	}
	return v
}

// Paused reports whether host may not act, and why. An empty host asks for the whole mesh only.
func (v View) Paused(host string) (bool, string) {
	for _, scope := range []string{All, strings.ToLower(host)} {
		if s, ok := v.Stops[scope]; ok {
			if s.Reason == "" {
				return true, "paused: " + scope
			}
			return true, s.Reason
		}
	}
	return false, ""
}

// Scopes lists what is paused, sorted.
func (v View) Scopes() []string {
	var out []string
	for s := range v.Stops {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// Peek reads the records without checking signatures or age, for display only.
func Peek(release, stop []byte) (View, error) {
	var rel Release
	var st StopRecord
	if _, err := open(KeyRelease, release, nil, true, &rel); err != nil {
		return View{}, err
	}
	if _, err := open(KeyStop, stop, nil, true, &st); err != nil {
		return View{}, err
	}
	return view(rel, st.Seq, st.Stops), nil
}

// seen is what a host remembers: the newest records and all stops after the last release.
type seen struct {
	Gen     uint64          `json:"gen"`
	GenSum  string          `json:"gen_sum"`
	Cleared uint64          `json:"cleared"`
	Seq     uint64          `json:"seq"`
	SeqSum  string          `json:"seq_sum"`
	Stops   map[string]Stop `json:"stops,omitempty"`
}

func (s seen) behind(o seen) bool { return s.Gen < o.Gen || s.Seq < o.Seq }

// merge takes over newer records and refuses older or conflicting ones.
func (s seen) merge(rel Release, relSum string, st StopRecord, stSum string) (seen, error) {
	switch {
	case rel.Gen < s.Gen:
		return s, fmt.Errorf("release %d is older than release %d, which this host has seen", rel.Gen, s.Gen)
	case rel.Gen == s.Gen && relSum != s.GenSum:
		return s, fmt.Errorf("there are two different releases %d", rel.Gen)
	case st.Seq < s.Seq:
		return s, fmt.Errorf("stop record %d is older than %d, which this host has seen", st.Seq, s.Seq)
	case st.Seq == s.Seq && stSum != s.SeqSum:
		return s, fmt.Errorf("there are two different stop records %d", st.Seq)
	case st.Seq < rel.Cleared:
		return s, fmt.Errorf("stop record %d is older than %d, which the release has cleared", st.Seq, rel.Cleared)
	}
	next := seen{Gen: rel.Gen, GenSum: relSum, Cleared: rel.Cleared, Seq: st.Seq, SeqSum: stSum, Stops: map[string]Stop{}}
	// A stop counts until a release clears it, also when it is missing from a later stop record.
	for _, from := range []map[string]Stop{s.Stops, st.Stops} {
		for scope, x := range from {
			if x.Seq > rel.Cleared && x.Seq > next.Stops[scope].Seq {
				next.Stops[scope] = x
			}
		}
	}
	return next, nil
}

// Memory checks records against what this host has seen. All programs of a host can share one file.
type Memory struct {
	path string
	keys Keys

	mu    sync.Mutex
	state seen
}

func NewMemory(c Config) (*Memory, error) {
	c = c.WithDefaults()
	keys, err := LoadKeys(c.KeysFile)
	if err != nil {
		return nil, err
	}
	m := &Memory{path: c.SeenFile, keys: keys}
	m.state, err = m.load()
	return m, err
}

// Check tells whether the files of the pause switch can be used. It changes nothing.
func Check(c Config) error {
	m, err := NewMemory(c)
	if err != nil {
		return err
	}
	return durable.Writable(m.path, m.path+".lock")
}

func (m *Memory) load() (s seen, err error) {
	data, err := os.ReadFile(m.path)
	if os.IsNotExist(err) {
		return seen{}, nil
	}
	if err != nil {
		return seen{}, err
	}
	if err := strict(data, &s); err != nil {
		return seen{}, fmt.Errorf("%s is damaged: %w", m.path, err)
	}
	return s, nil
}

// Observe checks the records and returns what is paused. New numbers are on disk before it returns.
func (m *Memory) Observe(release, stop []byte) (View, error) {
	rel, relSum, err := m.keys.openRelease(release)
	if err != nil {
		return View{}, err
	}
	st, stSum, err := m.keys.openStop(stop)
	if err != nil {
		return View{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	next, err := m.state.merge(rel, relSum, st, stSum)
	if err != nil {
		return View{}, err
	}
	if m.state.behind(next) {
		if next, err = m.store(rel, relSum, st, stSum); err != nil {
			return View{}, err
		}
	}
	m.state = next
	return view(rel, st.Seq, next.Stops), nil
}

// store merges with the file, which another program may have moved on.
func (m *Memory) store(rel Release, relSum string, st StopRecord, stSum string) (seen, error) {
	unlock, err := durable.Lock(m.path)
	if err != nil {
		return seen{}, err
	}
	defer unlock()
	base, err := m.load()
	if err != nil {
		return seen{}, err
	}
	if base.behind(m.state) { // the file was lost or replaced by an older one
		base = m.state
	}
	next, err := base.merge(rel, relSum, st, stSum)
	if err != nil {
		return seen{}, err
	}
	data, _ := json.Marshal(next)
	return next, durable.Replace(m.path, append(data, '\n'), 0o600)
}
