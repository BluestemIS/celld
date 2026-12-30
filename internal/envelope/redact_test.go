package envelope

import (
	"strings"
	"testing"
)

func TestSealAndSecrets(t *testing.T) {
	f := setup(t)
	body := map[string]string{"reason": "token=s3cr3t99"}
	seal := func(host, role, typ, subject string) (string, error) {
		m, err := NewSigner(host, role, f.priv[host]).Seal(typ, subject, body)
		if err != nil {
			return "", err
		}
		return string(m.Data), nil
	}
	if data, err := seal("node1", Node, SnapshotRequest, "mesh.host.node1.warden.snapshot_req"); err != nil || strings.Contains(data, "s3cr3t99") {
		t.Errorf("masked type: %s %v", data, err)
	}
	for typ, subject := range map[string]string{Proposal: "mesh.proposals.node1.submit", Verdict: "mesh.proposals.node1.verdict"} {
		if data, err := seal("node1", kinds[typ].role, typ, subject); err == nil {
			t.Errorf("%s was sealed: %s", typ, data)
		}
	}
	// The files of a host reach it unchanged. Their approvals would not fit any other content.
	if data, err := seal("mgmt1", Steward, State, "mesh.proposals.state.node1"); err != nil || !strings.Contains(data, "s3cr3t99") {
		t.Errorf("state: %s %v", data, err)
	}
}
