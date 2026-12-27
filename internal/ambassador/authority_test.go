package ambassador

import (
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type recordAttempts struct{ calls int }

func (r *recordAttempts) RoundTrip(*http.Request) (*http.Response, error) {
	r.calls++
	return nil, http.ErrServerClosed
}

func TestShutdownWithoutAuthority(t *testing.T) {
	path := filepath.Join(t.TempDir(), "digest")
	a := New(Config{Host: "fixture", DigestLogFile: path, NtfyURL: "https://invalid.example", NtfyTopic: "test", CoalesceWindowSec: 60}, nil)
	recorder := &recordAttempts{}
	a.http.Transport = recorder
	a.record("pending", DigestEvent{Timestamp: time.Now(), Host: "fixture", Event: "symptom"})
	a.shutdownFlush()
	if data, err := os.ReadFile(path); err != nil || len(data) == 0 || recorder.calls != 0 {
		t.Fatalf("expected local digest only: %v, attempts=%d", err, recorder.calls)
	}
}
