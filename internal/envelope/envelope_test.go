package envelope

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats.go"
)

type keyring map[string]struct {
	key   ed25519.PublicKey
	roles []string
}

func (k keyring) Key(h, role string) (ed25519.PublicKey, bool) {
	v, ok := k[h]
	if !slices.Contains(v.roles, role) {
		return nil, ok
	}
	return v.key, ok
}

type fixture struct {
	t    testing.TB
	now  time.Time
	priv map[string]ed25519.PrivateKey
	keys keyring
	path string
}

func setup(t testing.TB) *fixture {
	f := &fixture{t: t, now: time.UnixMilli(1_800_000_000_000), priv: map[string]ed25519.PrivateKey{}, keys: keyring{}, path: filepath.Join(t.TempDir(), "seen.log")}
	for host, role := range map[string]string{"node1": Node, "node3": Node, "hv1": Warden, "mgmt1": Steward} {
		pub, priv, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		f.priv[host] = priv
		f.keys[host] = struct {
			key   ed25519.PublicKey
			roles []string
		}{pub, []string{role}}
	}
	return f
}

func (f *fixture) clock() time.Time { return f.now }

func (f *fixture) guard() *Guard {
	f.t.Helper()
	g, err := newGuard("test", f.path, f.keys, f.clock)
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(g.Close)
	return g
}

func (f *fixture) seal(host, role, typ, subject string, body any) *nats.Msg {
	f.t.Helper()
	s := NewSigner(host, role, f.priv[host])
	s.now = f.clock
	m, err := s.Seal(typ, subject, body)
	if err != nil {
		f.t.Fatal(err)
	}
	return m
}

type payload struct {
	N int `json:"n"`
}

const pullNode1 = "mesh.proposals.node1.pull"

func (f *fixture) pull() *nats.Msg { return f.seal("node1", Node, Pull, pullNode1, payload{1}) }

// change edits the envelope. With a key it signs the result again, as an insider could.
func change(m *nats.Msg, key ed25519.PrivateKey, edit func(*Envelope)) *nats.Msg {
	var e Envelope
	_ = json.Unmarshal([]byte(m.Header.Get(Header)), &e)
	edit(&e)
	if key != nil {
		e.Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(key, e.signed(m.Data)))
	}
	h, _ := json.Marshal(e)
	return &nats.Msg{Subject: m.Subject, Data: m.Data, Header: nats.Header{Header: []string{string(h)}}}
}

func want(t *testing.T, g *Guard, typ string, m *nats.Msg, reason string) {
	t.Helper()
	_, _, err := Receive[payload](g, typ, m)
	var r *Refused
	switch {
	case reason == "" && err != nil:
		t.Fatalf("refused: %v", err)
	case reason != "" && (!errors.As(err, &r) || r.Reason != reason):
		t.Fatalf("got %v, want %s", err, reason)
	}
}

func TestRefusals(t *testing.T) {
	f := setup(t)
	g := f.guard()
	node1, node3 := f.priv["node1"], f.priv["node3"]
	raw := func(m *nats.Msg, h ...string) *nats.Msg {
		return &nats.Msg{Subject: m.Subject, Data: m.Data, Header: nats.Header{Header: h}}
	}
	good := f.pull()
	head := good.Header.Get(Header)
	for _, c := range []struct {
		name, reason string
		msg          *nats.Msg
	}{
		{"no envelope", "unsigned", raw(good)},
		{"two envelopes", "envelope", raw(good, head, head)},
		{"long envelope", "envelope", raw(good, head+strings.Repeat(" ", maxHeader))},
		{"not JSON", "envelope", raw(good, "x")},
		{"data behind the envelope", "envelope", raw(good, head+"{}")},
		{"unknown field", "envelope", raw(good, strings.Replace(head, "{", `{"extra":1,`, 1))},
		{"other version, signed", "version", change(good, node1, func(e *Envelope) { e.V = 2 })},
		{"no version", "version", raw(good, `{}`)},
		{"large body", "size", &nats.Msg{Subject: pullNode1, Header: good.Header, Data: make([]byte, kinds[Pull].max+1)}},
		{"altered body", "signature", &nats.Msg{Subject: pullNode1, Header: good.Header, Data: []byte(`{"n":2}`)}},
		{"space added to the body", "signature", &nats.Msg{Subject: pullNode1, Header: good.Header, Data: []byte(`{"n":1} `)}},
		{"longer life, not signed", "signature", change(good, nil, func(e *Envelope) { e.Expires++ })},
		{"new ID, not signed", "signature", change(good, nil, func(e *Envelope) { e.ID = strings.Repeat("a", 36) })},
		{"no signature", "signature", change(good, nil, func(e *Envelope) { e.Sig = "" })},
		{"signed by another host", "signature", change(good, node3, func(e *Envelope) {})},
		{"unknown host", "sender", change(good, node1, func(e *Envelope) { e.From = "mars" })},
		{"other type", "type", f.seal("node1", Node, Proposal, "mesh.proposals.node1.submit", payload{1})},
		{"role the host does not have", "role", change(good, node1, func(e *Envelope) { e.Role = Steward })},
		{"role of this type, but not for this host", "role", f.seal("mgmt1", Node, Pull, "mesh.proposals.mgmt1.pull", payload{1})},
		{"role of this host, but not for this type", "role", func() *nats.Msg {
			m := f.seal("mgmt1", Node, Pull, "mesh.proposals.mgmt1.pull", payload{1})
			return change(m, f.priv["mgmt1"], func(e *Envelope) { e.Role = Steward })
		}()},
		{"no role", "role", change(good, node1, func(e *Envelope) { e.Role = "" })},
		{"moved to another subject", "subject", &nats.Msg{Subject: "mesh.proposals.node3.pull", Header: good.Header, Data: good.Data}},
		{"signed for the subject of another host", "subject", func() *nats.Msg {
			m := change(good, node1, func(e *Envelope) { e.Subject = "mesh.proposals.node3.pull" })
			m.Subject = "mesh.proposals.node3.pull"
			return m
		}()},
		{"no ID", "envelope", change(good, node1, func(e *Envelope) { e.ID = "" })},
		{"too long a life", "lifetime", change(good, node1, func(e *Envelope) { e.Expires++ })},
		{"ends before it starts", "lifetime", change(good, node1, func(e *Envelope) { e.Expires = e.Issued - 1 })},
		{"from the future", "future", change(good, node1, func(e *Envelope) { e.Issued += Skew.Milliseconds() + 1; e.Expires = e.Issued + 1000 })},
	} {
		t.Run(c.name, func(t *testing.T) { want(t, g, Pull, c.msg, c.reason) })
	}
	if len(g.seen) != 0 {
		t.Fatal("a refused message was remembered")
	}
	// The answer to one request must not pass as the answer to another one.
	grant := f.seal("hv1", Warden, SnapshotGrant, "mesh.host.hv1.warden.grant.r1", payload{1})
	want(t, g, SnapshotGrant, &nats.Msg{Subject: "mesh.host.hv1.warden.grant.r2", Header: grant.Header, Data: grant.Data}, "subject")
	if len(g.seen) != 0 {
		t.Fatal("a refused message was remembered")
	}
	// None of the attempts used up the real one.
	want(t, g, Pull, good, "")
	want(t, g, Pull, good, "replay")
	m := f.seal("node1", Node, Pull, pullNode1, map[string]int{"n": 1, "surprise": 2})
	want(t, g, Pull, m, "body")

	text := Metrics(g, nil)
	if !strings.Contains(text, `rhizod_messages_refused_total{receiver="test",reason="replay"} 1`) || strings.Count(text, "# TYPE") != 1 {
		t.Fatal(text)
	}
	if Metrics(nil) != "" {
		t.Fatal("metrics without a guard")
	}
	// A missing guard refuses.
	want(t, nil, Pull, f.pull(), "setup")
}

func TestLife(t *testing.T) {
	f := setup(t)
	g := f.guard()
	m := f.pull()
	f.now = f.now.Add(TTL - time.Millisecond)
	want(t, g, Pull, m, "")
	m = f.pull()
	f.now = f.now.Add(TTL)
	want(t, g, Pull, m, "expired")
	f.now = f.now.Add(Skew)
	m = f.pull()
	f.now = f.now.Add(-Skew)
	want(t, g, Pull, m, "")
}

func TestReplayAfterRestart(t *testing.T) {
	f := setup(t)
	g := f.guard()
	m := f.pull()
	want(t, g, Pull, m, "")
	g.Close()
	want(t, g, Pull, f.pull(), "storage")
	g = f.guard()
	want(t, g, Pull, m, "replay")
	g.Close()

	// A crash cut off the last line. That message was never acted on.
	data, _ := os.ReadFile(f.path)
	if err := os.WriteFile(f.path, append(data, `{"id":"cut`...), 0o600); err != nil {
		t.Fatal(err)
	}
	g = f.guard()
	want(t, g, Pull, m, "replay")
	want(t, g, Pull, f.pull(), "")
	g.Close()
	g = f.guard()
	want(t, g, Pull, m, "replay")
	g.Close()

	// Damage anywhere else stops the start.
	if err := os.WriteFile(f.path, append([]byte("junk\n"), data...), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := newGuard("test", f.path, f.keys, f.clock); err == nil {
		t.Fatal("damaged file accepted")
	}
	if err := os.WriteFile(f.path, append(data, "junk\n"...), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := newGuard("test", f.path, f.keys, f.clock); err == nil {
		t.Fatal("damaged last line accepted")
	}
}

func TestStorageFailureRefuses(t *testing.T) {
	f := setup(t)
	g := f.guard()
	g.file.Close() // as if the disk were gone
	want(t, g, Pull, f.pull(), "storage")
	want(t, g, Pull, f.pull(), "storage")
	if _, err := NewGuard("test", filepath.Join(f.path, "below-a-file"), f.keys); err == nil {
		t.Fatal("guard without a usable path")
	}
}

// Whatever the clock does, a used message stays used.
func TestClockGoesBack(t *testing.T) {
	f := setup(t)
	g := f.guard()
	start := f.now
	m := f.pull()
	want(t, g, Pull, m, "")
	f.now = start.Add(TTL + 5*time.Second)
	want(t, g, Pull, f.pull(), "")
	f.now = start.Add(TTL - 4*time.Second) // back by 9 s, within the allowance
	want(t, g, Pull, m, "replay")
	f.now = start.Add(time.Hour)
	want(t, g, Pull, f.pull(), "")
	want(t, g, Pull, f.pull(), "") // forgets m: the use before it moved the time on
	if len(g.seen) > 2 {
		t.Fatalf("%d messages kept", len(g.seen))
	}
	f.now = start.Add(time.Second)
	want(t, g, Pull, m, "clock")
	want(t, g, Pull, f.pull(), "clock")
	g.Close()
	g = f.guard()
	want(t, g, Pull, m, "clock")
	f.now = start.Add(time.Hour)
	want(t, g, Pull, f.pull(), "")
}

func TestOlderState(t *testing.T) {
	f := setup(t)
	g := f.guard()
	const s = "mesh.proposals.state.node1"
	held := f.seal("mgmt1", Steward, State, s, payload{1})
	f.now = f.now.Add(time.Second)
	want(t, g, State, f.seal("mgmt1", Steward, State, s, payload{2}), "")
	want(t, g, State, held, "older")
	g.Close()
	want(t, f.guard(), State, held, "older")
}

func TestFloodAndCompaction(t *testing.T) {
	f := setup(t)
	g := f.guard()
	for i := 0; i < maxPerSender; i++ {
		want(t, g, Pull, f.pull(), "")
	}
	want(t, g, Pull, f.pull(), "flood")
	want(t, g, Pull, f.pull(), "flood")
	// Another host is not affected.
	want(t, g, Pull, f.seal("node3", Node, Pull, "mesh.proposals.node3.pull", payload{1}), "")
	f.now = f.now.Add(TTL + 2*Skew)
	want(t, g, Pull, f.pull(), "")
	g.lines = compactAfter
	f.now = f.now.Add(time.Second)
	last := f.pull()
	want(t, g, Pull, last, "")
	if g.lines > 10 {
		t.Fatalf("%d lines after compaction", g.lines)
	}
	g.Close()
	want(t, f.guard(), Pull, last, "replay")
}

func TestSealRefusesWhatReceiversRefuse(t *testing.T) {
	f := setup(t)
	s := NewSigner("node1", Node, f.priv["node1"])
	for name, c := range map[string]struct {
		typ, subject string
		body         any
	}{
		"type":    {"order", pullNode1, 1},
		"role":    {State, "mesh.pull.node1.x", 1},
		"subject": {Pull, "mesh.proposals.node3.pull", 1},
		"empty":   {SnapshotRequest, "mesh.host..warden.snapshot_req", 1},
		"size":    {Pull, pullNode1, strings.Repeat("x", kinds[Pull].max)},
	} {
		if _, err := s.Seal(c.typ, c.subject, c.body); err == nil {
			t.Errorf("%s: sealed", name)
		}
	}
	if _, err := NewSigner("node1", Node, nil).Seal(Pull, pullNode1, 1); err == nil {
		t.Error("sealed without a key")
	}
	var none *Signer
	if _, err := none.Seal(Pull, pullNode1, 1); err == nil {
		t.Error("sealed without a signer")
	}
}

// The signed bytes are part of the protocol. A change here needs a new Version.
func TestCanonical(t *testing.T) {
	if got := fmt.Sprintf("%x", Canonical("p", "ab", "")); got != "0000000000000001"+"70"+"0000000000000002"+"6162"+"0000000000000000" {
		t.Fatal(got)
	}
	if string(Canonical("p", "a\x00b")) == string(Canonical("p", "a", "b")) || string(Canonical("p", "ab", "c")) == string(Canonical("p", "a", "bc")) {
		t.Fatal("fields run together")
	}
}

func FuzzOpen(f *testing.F) {
	fx := setup(f)
	fx.path = ""
	m := fx.pull()
	f.Add(m.Header.Get(Header), m.Data)
	f.Add(`{"v":1}`, []byte("{}"))
	f.Fuzz(func(t *testing.T, head string, body []byte) {
		g, _ := newGuard("fuzz", "", fx.keys, fx.clock)
		_, _, err := Receive[payload](g, Pull, &nats.Msg{Subject: pullNode1, Data: body, Header: nats.Header{Header: []string{head}}})
		if err != nil {
			return
		}
		var a, b Envelope
		if json.Unmarshal([]byte(head), &a) != nil || json.Unmarshal([]byte(m.Header.Get(Header)), &b) != nil || a != b || string(body) != string(m.Data) {
			t.Fatalf("accepted %q %q", head, body)
		}
	})
}
