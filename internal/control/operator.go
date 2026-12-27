package control

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/crypto/scrypt"
	"gopkg.in/yaml.v3"
)

// Store reads and writes the records in the mesh. Write fails if the record is no longer at revision rev
// (0: it must not exist). Read returns no data and revision 0 or the revision of the deletion for a missing record.
type Store interface {
	ReadControl(key string) (data []byte, rev uint64, err error)
	WriteControl(key string, data []byte, rev uint64) error
}

// Pause stops scope. It needs only the stop key.
func Pause(st Store, keys Keys, key ed25519.PrivateKey, scope, reason, by string) (uint64, error) {
	if !validScope(scope) {
		return 0, fmt.Errorf("%q is not a host name", scope)
	}
	for try := 0; ; try++ {
		data, rev, err := st.ReadControl(KeyStop)
		if err != nil {
			return 0, err
		}
		rec, _, err := keys.openStop(data)
		if err != nil {
			return 0, fmt.Errorf("nothing written, because the whole mesh is paused already: %w", err)
		}
		// Stops that a release has cleared are left out. An unreadable release clears nothing.
		var cleared uint64
		if data, _, err := st.ReadControl(KeyRelease); err == nil {
			if rel, _, err := keys.openRelease(data); err == nil {
				cleared = rel.Cleared
			}
		}
		next := StopRecord{Seq: rec.Seq + 1, Stops: map[string]Stop{}}
		for s, x := range rec.Stops {
			if x.Seq > cleared {
				next.Stops[s] = x
			}
		}
		next.Stops[scope] = Stop{Seq: next.Seq, Reason: reason, By: by, At: time.Now().UTC()}
		if err := next.check(); err != nil {
			return 0, err
		}
		out, err := seal(KeyStop, key, next)
		if err != nil {
			return 0, err
		}
		if _, _, err := keys.openStop(out); err != nil {
			return 0, fmt.Errorf("the stop key is not in the list of public keys: %w", err)
		}
		if err = st.WriteControl(KeyStop, out, rev); err == nil {
			return next.Seq, nil
		} else if try == 4 {
			return 0, err
		}
	}
}

// Plan is a release that is not signed yet. It clears exactly what Before shows.
type Plan struct {
	Before, After View
	release       Release
	rev           uint64
}

// PlanRelease prepares the end of the pause of scope. Other scopes stay paused.
func PlanRelease(st Store, m *Memory, scope, reason, by string) (*Plan, error) {
	relData, rev, err := st.ReadControl(KeyRelease)
	if err != nil {
		return nil, err
	}
	stopData, _, err := st.ReadControl(KeyStop)
	if err != nil {
		return nil, err
	}
	before, err := m.Observe(relData, stopData)
	if err != nil {
		return nil, fmt.Errorf("the records cannot be released: %w", err)
	}
	if _, ok := before.Stops[scope]; !ok {
		return nil, fmt.Errorf("%q is not paused. Paused: %v", scope, before.Scopes())
	}
	r := Release{Gen: before.Gen + 1, Cleared: before.Seq, Keep: map[string]Stop{}, By: by, Reason: reason, At: time.Now().UTC()}
	for s, x := range before.Stops {
		if s != scope {
			r.Keep[s] = x
		}
	}
	return &Plan{Before: before, After: view(r, before.Seq, nil), release: r, rev: rev}, nil
}

// Commit signs and writes the release. It fails if somebody else released in the meantime.
func (p *Plan) Commit(st Store, m *Memory, key ed25519.PrivateKey) error {
	out, err := seal(KeyRelease, key, p.release)
	if err != nil {
		return err
	}
	if _, _, err := m.keys.openRelease(out); err != nil {
		return fmt.Errorf("the release key is not in the list of public keys: %w", err)
	}
	if err := st.WriteControl(KeyRelease, out, p.rev); err != nil {
		return err
	}
	return m.remember(st)
}

func (m *Memory) remember(st Store) error {
	rel, _, err := st.ReadControl(KeyRelease)
	if err != nil {
		return err
	}
	stop, _, err := st.ReadControl(KeyStop)
	if err != nil {
		return err
	}
	_, err = m.Observe(rel, stop)
	return err
}

// Init writes both records anew: for a new mesh, or after the brokers lost or restored their data.
// The whole mesh is paused afterwards. The numbers go on from the time in milliseconds. Single stops and releases
// count by one, so this is above every number from before, also above those that nobody here knows of.
// above is only needed if the clock was wrong: a number that some host has seen.
func Init(st Store, m *Memory, key ed25519.PrivateKey, above uint64, by string) (View, error) {
	m.mu.Lock()
	gen, seq, stops := max(m.state.Gen, above), max(m.state.Seq, above), m.state.Stops
	m.mu.Unlock()
	keep := map[string]Stop{}
	for s, x := range stops {
		keep[s] = x
	}
	relData, relRev, err := st.ReadControl(KeyRelease)
	if err != nil {
		return View{}, err
	}
	stopData, stopRev, err := st.ReadControl(KeyStop)
	if err != nil {
		return View{}, err
	}
	// Whatever is readable stays paused and is never counted below.
	var cleared uint64
	if r, _, err := m.keys.openRelease(relData); err == nil {
		gen, cleared = max(gen, r.Gen), r.Cleared
		for s, x := range r.Keep {
			keep[s] = x
		}
	}
	if r, _, err := m.keys.openStop(stopData); err == nil {
		seq = max(seq, r.Seq)
		for s, x := range r.Stops {
			if x.Seq > cleared {
				keep[s] = x
			}
		}
	}
	now := clock().UTC()
	if s := now.UnixMilli() - 1; s > 0 {
		gen, seq = max(gen, uint64(s)), max(seq, uint64(s))
	}
	keep[All] = Stop{Seq: seq + 1, Reason: "pause switch was set up, not released yet", By: by, At: now}
	stop := StopRecord{Seq: seq + 1, Stops: map[string]Stop{}}
	rel := Release{Gen: gen + 1, Cleared: seq + 1, Keep: keep, By: by, Reason: "init", At: now}
	for _, c := range []error{stop.check(), rel.check()} {
		if c != nil {
			return View{}, c
		}
	}
	// Both records are checked before the first one is written.
	stopOut, err := seal(KeyStop, key, stop)
	if err != nil {
		return View{}, err
	}
	relOut, err := seal(KeyRelease, key, rel)
	if err != nil {
		return View{}, err
	}
	if _, _, err := m.keys.openRelease(relOut); err != nil {
		return View{}, fmt.Errorf("the release key is not in the list of public keys: %w", err)
	}
	if err := st.WriteControl(KeyStop, stopOut, stopRev); err != nil {
		return View{}, err
	}
	if err := st.WriteControl(KeyRelease, relOut, relRev); err != nil {
		return View{}, err
	}
	return view(rel, stop.Seq, nil), m.remember(st)
}

var clock = time.Now

// minPassphrase is short enough to remember and long enough against guessing with scrypt.
const minPassphrase = 12

type lockedKey struct {
	KDF   string `json:"kdf"`
	Salt  []byte `json:"salt"`
	Nonce []byte `json:"nonce"`
	Box   []byte `json:"box"`
}

const kdf = "scrypt-65536-8-1/aes-256-gcm"

func boxCipher(pass string, salt []byte) (cipher.AEAD, error) {
	k, err := scrypt.Key([]byte(pass), salt, 1<<16, 8, 1, 32)
	if err != nil {
		return nil, err
	}
	b, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

// LoadReleaseKey decrypts the release key.
func LoadReleaseKey(path, pass string) (ed25519.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var l lockedKey
	if err := strict(data, &l); err != nil || l.KDF != kdf {
		return nil, fmt.Errorf("%s is not a release key", path)
	}
	c, err := boxCipher(pass, l.Salt)
	if err != nil {
		return nil, err
	}
	if len(l.Nonce) != c.NonceSize() {
		return nil, fmt.Errorf("%s is damaged", path)
	}
	seed, err := c.Open(nil, l.Nonce, l.Box, []byte(kdf))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("wrong passphrase")
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// LoadStopKey reads the stop key, which is not encrypted.
func LoadStopKey(path string) (ed25519.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	seed := make([]byte, base64.StdEncoding.DecodedLen(len(data)))
	n, err := base64.StdEncoding.Decode(seed, data)
	if err != nil || n != ed25519.SeedSize {
		return nil, fmt.Errorf("%s is not a stop key", path)
	}
	return ed25519.NewKeyFromSeed(seed[:n]), nil
}

// CreateKeys writes stop.key, release.key and control_keys.yaml to dir. It never replaces a file.
func CreateKeys(dir, pass string) error {
	if len(pass) < minPassphrase {
		return fmt.Errorf("the passphrase needs at least %d characters", minPassphrase)
	}
	stopPub, stop, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	relPub, rel, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	l := lockedKey{KDF: kdf, Salt: make([]byte, 16), Nonce: make([]byte, 12)}
	_, _ = rand.Read(l.Salt)
	_, _ = rand.Read(l.Nonce)
	c, err := boxCipher(pass, l.Salt)
	if err != nil {
		return err
	}
	l.Box = c.Seal(nil, l.Nonce, rel.Seed(), []byte(kdf))
	box, _ := json.Marshal(l)
	pub, _ := yaml.Marshal(map[string][]string{
		"stop": {base64.StdEncoding.EncodeToString(stopPub)}, "release": {base64.StdEncoding.EncodeToString(relPub)}})
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	for _, f := range []struct {
		name string
		data []byte
		mode os.FileMode
	}{{"release.key", append(box, '\n'), 0o600}, {"stop.key", []byte(base64.StdEncoding.EncodeToString(stop.Seed())), 0o600}, {"control_keys.yaml", pub, 0o644}} {
		w, err := os.OpenFile(filepath.Join(dir, f.name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, f.mode)
		if err != nil {
			return err
		}
		_, err = w.Write(f.data)
		if cerr := w.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return err
		}
	}
	return nil
}
