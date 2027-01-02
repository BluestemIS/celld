package memory

import (
	"strings"
	"testing"
)

func TestExtractErrorSigFromEvidence(t *testing.T) {
	evA := map[string]string{
		"journal.txt": strings.Join([]string{
			"Jan 01 10:00:01 node1 demo-db[1234]: starting server",
			"Jan 01 10:00:02 node1 demo-db[1234]: fatal: lock file already exists pid=1234 addr=0x7fff1234 req=550e8400-e29b-41d4-a716-446655440000",
			"Jan 01 10:00:02 node1 systemd[1]: demo-db.service: Main process exited, code=exited, status=1/FAILURE",
		}, "\n"),
	}
	evB := map[string]string{
		"journal.txt": strings.Join([]string{
			"Feb 14 22:15:09 node2 demo-db[9876]: starting server",
			"Feb 14 22:15:10 node2 demo-db[9876]: fatal: lock file already exists pid=9876 addr=0xdeadbeef req=123e4567-e89b-12d3-a456-426614174000",
			"Feb 14 22:15:10 node2 systemd[1]: demo-db.service: Main process exited, code=exited, status=1/FAILURE",
		}, "\n"),
	}
	sigA := ExtractErrorSig("state=failed", evA)
	sigB := ExtractErrorSig("state=failed", evB)
	if !strings.Contains(sigA, "fatal: lock file already exists") {
		t.Fatalf("expected fatal line in sigA, got %q", sigA)
	}
	if strings.Contains(sigA, "1234") || strings.Contains(sigA, "550e8400") || strings.Contains(sigA, "0x7fff1234") {
		t.Fatalf("expected noisy tokens normalized, got %q", sigA)
	}
	// Replace host name differences to verify normalization parity.
	normA := strings.ReplaceAll(sigA, "node1", "HOST")
	normB := strings.ReplaceAll(sigB, "node2", "HOST")
	if normA != normB {
		t.Fatalf("signatures diverged after normalization:\nA=%q\nB=%q", normA, normB)
	}
}

func TestExtractErrorSigFallbackAndRedaction(t *testing.T) {
	sig := ExtractErrorSig("state=failed", map[string]string{
		"status.txt": "all quiet\nnothing matching",
	})
	if sig != "state=failed" {
		t.Fatalf("expected fallback to detail, got %q", sig)
	}

	secretSig := ExtractErrorSig("state=failed", map[string]string{
		"journal.txt": "fatal: auth failed password=supersecretvalue123",
	})
	if strings.Contains(secretSig, "supersecretvalue123") {
		t.Fatalf("secret leaked in error sig: %q", secretSig)
	}
	if !strings.Contains(secretSig, "[REDACTED:") {
		t.Fatalf("expected redaction marker in error sig: %q", secretSig)
	}
}

func TestExtractErrorSigLengthCap(t *testing.T) {
	longLine := "fatal: " + strings.Repeat("x", 900)
	sig := ExtractErrorSig("state=failed", map[string]string{"journal.txt": longLine})
	if len(sig) > maxErrorSigBytes+3 { // allow "..." suffix from probe.Clip
		t.Fatalf("expected clipped sig <= %d, got len=%d", maxErrorSigBytes+3, len(sig))
	}
}
