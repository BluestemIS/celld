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
	if _, err := NewSigner("node1", Node, f.priv["node1"]).ApproveFile("node1", "hosts/node1/a", "c0ffee", content); err == nil {
		t.Fatal("a node approved a file")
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
	r.roles = []string{Node, Reviewer}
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
	if _, err := NewSigner("node1", Node, f.priv["node1"]).ApproveFilePeer("node1", "hosts/node1/a", "c0ffee", content); err == nil {
		t.Fatal("a node co-signed a file as peer reviewer")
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
		0: "", -Skew: "", -Skew - time.Millisecond: "peer_future", PeerApprovalTTL - time.Millisecond: "", PeerApprovalTTL: "peer_expired",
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
		"undoes":  func(p *PeerApproval) { p.Undoes = "00" }, // not made for taking back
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

// The Reviewer signs both contents of a change, and which is which cannot be changed afterwards.
func TestApproveChangePeer(t *testing.T) {
	f := setup(t)
	r := f.keys["node3"]
	r.roles = []string{Reviewer}
	f.keys["node3"] = r
	s := NewSigner("node3", Reviewer, f.priv["node3"])
	s.now = f.clock
	before, after := []byte("a\n"), []byte("b\n")
	p, u, err := s.ApproveChangePeer("node1", "hosts/node1/a", "c0ffee", before, after)
	if err != nil {
		t.Fatal(err)
	}
	reason := func(p PeerApproval, content []byte) string {
		var r *Refused
		if errors.As(p.Verify(f.keys, "node1", "hosts/node1/a", content, f.now), &r) {
			return r.Reason
		}
		return ""
	}
	if reason(p, after) != "" || reason(u, before) != "" || reason(p, before) != "peer_content" || reason(u, after) != "peer_content" {
		t.Fatal("the two are not for their own content")
	}
	plain, other := u, u
	plain.Undoes, other.Undoes = "", "00"
	if reason(plain, before) != "peer_signature" || reason(other, before) != "peer_signature" {
		t.Fatal("an undo can be made a change, or be for another one")
	}
	if u.Undoes != p.SHA256 || !p.Older(u.Issued, true) || u.Older(p.Issued, false) || p.Older(p.Issued, false) || !u.Older(p.Issued+1, false) {
		t.Fatal("order")
	}
	none, err := s.ApproveFilePeer("node1", "hosts/node1/a", "", after)
	if err != nil || reason(none, after) != "peer_commit" {
		t.Fatal("no commit", err)
	}
}
