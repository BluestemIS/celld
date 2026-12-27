package envelope

import (
	"errors"
	"testing"
	"time"
)

func TestFileApproval(t *testing.T) {
	f := setup(t)
	s := NewSigner("mgmt1", Steward, f.priv["mgmt1"])
	s.now = f.clock
	content := []byte("a\n")
	a, err := s.ApproveFile("node1", "hosts/node1/a", "c0ffee", content)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewSigner("node1", Cell, f.priv["node1"]).ApproveFile("node1", "hosts/node1/a", "c0ffee", content); err == nil {
		t.Fatal("a cell approved a file")
	}
	verify := func(a FileApproval, after time.Duration) string {
		err := a.Verify(f.keys, "node1", "hosts/node1/a", content, f.now.Add(after))
		var r *Refused
		if errors.As(err, &r) {
			return r.Reason
		}
		return ""
	}
	for after, want := range map[time.Duration]string{
		0: "", -Skew: "", -Skew - time.Millisecond: "future", ApprovalTTL - time.Millisecond: "", ApprovalTTL: "expired",
	} {
		if got := verify(a, after); got != want {
			t.Errorf("after %s: got %q, want %q", after, got, want)
		}
	}
	// Every field is signed.
	for name, change := range map[string]func(*FileApproval){
		"host":    func(a *FileApproval) { a.Host = "node3" },
		"path":    func(a *FileApproval) { a.RepoPath = "hosts/node1/b" },
		"content": func(a *FileApproval) { a.SHA256 = "00" },
		"commit":  func(a *FileApproval) { a.Commit = "c0ffef" },
		"time":    func(a *FileApproval) { a.Issued++ },
		"from":    func(a *FileApproval) { a.From = "hv1" },
		"sig":     func(a *FileApproval) { a.Sig = "" },
	} {
		b := a
		change(&b)
		want := "signature"
		if name == "from" {
			want = "role" // this host has no key as a Steward
		}
		if got := verify(b, 0); got != want {
			t.Errorf("%s changed: got %q", name, got)
		}
	}
	b := a
	b.V++
	if got := verify(b, 0); got != "version" {
		t.Errorf("version changed: got %q", got)
	}
}

func TestPeerFileApproval(t *testing.T) {
	f := setup(t)
	reviewerKey := f.priv["node3"]
	r := f.keys["node3"]
	r.roles = []string{Cell, Reviewer}
	f.keys["node3"] = r
	rs := NewSigner("node3", Reviewer, reviewerKey)
	rs.now = f.clock
	content := []byte("b\n")
	p, err := rs.ApproveFilePeer("node1", "hosts/node1/a", "c0ffee", content)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewSigner("mgmt1", Steward, f.priv["mgmt1"]).ApproveFilePeer("node1", "hosts/node1/a", "c0ffee", content); err == nil {
		t.Fatal("a steward co-signed a file as peer reviewer")
	}
	if _, err := NewSigner("node1", Cell, f.priv["node1"]).ApproveFilePeer("node1", "hosts/node1/a", "c0ffee", content); err == nil {
		t.Fatal("a cell co-signed a file as peer reviewer")
	}
	verify := func(p PeerApproval, after time.Duration) string {
		err := p.Verify(f.keys, "node1", "hosts/node1/a", content, f.now.Add(after))
		var r *Refused
		if errors.As(err, &r) {
			return r.Reason
		}
		return ""
	}
	for after, want := range map[time.Duration]string{
		0: "", -Skew: "", -Skew - time.Millisecond: "peer_future", ApprovalTTL - time.Millisecond: "", ApprovalTTL: "peer_expired",
	} {
		if got := verify(p, after); got != want {
			t.Errorf("after %s: got %q, want %q", after, got, want)
		}
	}
	for name, change := range map[string]func(*PeerApproval){
		"host":    func(p *PeerApproval) { p.Host = "node3" },
		"path":    func(p *PeerApproval) { p.RepoPath = "hosts/node1/b" },
		"content": func(p *PeerApproval) { p.SHA256 = "00" },
		"commit":  func(p *PeerApproval) { p.Commit = "c0ffef" },
		"time":    func(p *PeerApproval) { p.Issued++ },
		"from":    func(p *PeerApproval) { p.From = "mgmt1" },
		"sig":     func(p *PeerApproval) { p.Sig = "" },
	} {
		b := p
		change(&b)
		want := "peer_signature"
		if name == "from" {
			want = "peer_role"
		}
		if got := verify(b, 0); got != want {
			t.Errorf("%s changed: got %q, want %q", name, got, want)
		}
	}
}
