package node

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BluestemIS/rhizod/internal/authority"
	"github.com/BluestemIS/rhizod/internal/executor"
	"github.com/BluestemIS/rhizod/internal/selfcare"
)

func TestCheckApps(t *testing.T) {
	for want, apps := range map[string][]AppConfig{
		"":        {{"a", "http://127.0.0.1:1/x?y=1"}, {"b", "https://b/"}},
		"name":    {{"", "http://a/"}},
		"own":     {{"a", "http://a/"}, {"a", "http://b/"}},
		"address": {{"a", "file:///etc/passwd"}},
		"http":    {{"a", "127.0.0.1:80"}},
	} {
		if err := checkApps(apps); (err == nil) != (want == "") || err != nil && !strings.Contains(err.Error(), want) {
			t.Errorf("%v: %v", apps, err)
		}
	}
	c, _, _, _ := newDurabilityTestNode(t, &stubSys{state: "active"}, authority.Observe)
	c.cfg.Apps = []AppConfig{{Name: "a"}}
	if err := c.Run(context.Background()); err == nil {
		t.Error("a node with wrong settings runs")
	}
}

// All are asked at once, through the real probe, and the answer says what is wrong without the address.
func TestAskApps(t *testing.T) {
	ill := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) }))
	defer ill.Close()
	well := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer well.Close()
	gone := httptest.NewServer(nil)
	gone.Close()
	c, _, _, _ := newDurabilityTestNode(t, &stubSys{state: "active"}, authority.Observe)
	if c.askApps(context.Background()) != nil || c.appMetrics() != "" {
		t.Error("answers without apps")
	}
	c.cfg.Apps = []AppConfig{{"ill", ill.URL}, {"well", well.URL}, {"gone", gone.URL}}
	c.apps = c.askApps(context.Background())
	if c.apps[1] != nil || c.apps[0] == nil || c.apps[0].Error() != "http 502" || c.apps[2] == nil ||
		!strings.Contains(c.apps[2].Error(), "refused") || strings.Contains(c.apps[2].Error(), "http://") {
		t.Error(c.apps)
	}
	if m := c.appMetrics(); !strings.Contains(m, `{app="ill"} 0`) || !strings.Contains(m, `{app="well"} 1`) || !strings.Contains(m, `{app="gone"} 0`) {
		t.Error(m)
	}
	c.cfg.Apps = make([]AppConfig, 8)
	c.probeFn = func(_ context.Context, _ string, d time.Duration) (int, error) {
		if d != appTimeout {
			t.Error(d)
		}
		time.Sleep(200 * time.Millisecond)
		return 0, errors.New("hangs")
	}
	if began := time.Now(); len(c.askApps(context.Background())) != 8 || time.Since(began) > time.Second {
		t.Error("one after the other:", time.Since(began))
	}
}

// Nothing is installed while an app is down. As soon as it answers, the update runs.
func TestAppHoldsTheUpdate(t *testing.T) {
	if n := time.Now(); n.Hour() == 23 && n.Minute() >= 10 {
		t.Skip("no update starts at the end of the window")
	}
	sys := &stubSys{state: "active"}
	c, _, _, _ := newDurabilityTestNode(t, sys, authority.Enforce)
	dir := t.TempDir()
	scan := filepath.Join(dir, "scan")
	text := fmt.Sprintf("patch_scan_timestamp_seconds %d\npatch_scan_success 1\npatch_collector_success{collector=\"updates\"} 1\npatch_reboot_required 0\n"+
		"patch_updates_pending 1\npatch_updates_held 0\npatch_package_update_available{package=\"a\",current=\"1\",available=\"2\",security=\"false\",held=\"false\"} 1\n", time.Now().Unix())
	if err := os.WriteFile(scan, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	u := updatingSys{sys, make(chan struct{}, 9), make(chan struct{})}
	defer close(u.release)
	c.hands = executor.Hands{Host: c.cfg.Host, Caller: startUpdater(t, c.cfg, u)}
	cfg := selfcare.Config{ScanFile: scan, StateFile: filepath.Join(dir, "care"), WindowStart: "00:00", WindowEnd: "23:54", Act: true}
	c.care = selfcare.New(cfg, nil)
	c.cfg.Units, c.cfg.Dependencies = nil, nil
	c.cfg.Apps = []AppConfig{{Name: "opik", URL: "http://opik"}}
	var up atomic.Bool
	c.probeFn = func(context.Context, string, time.Duration) (int, error) {
		if up.Load() {
			return 200, nil
		}
		return 502, errors.New("http 502")
	}
	c.Tick(context.Background())
	select {
	case <-u.calls:
		t.Fatal("updated although an app is down")
	case <-time.After(time.Second):
	}
	if s := c.care.Text(); !strings.Contains(s, "app opik does not answer: http 502") {
		t.Error(s)
	}
	up.Store(true)
	c.care = selfcare.New(cfg, nil) // the next look, without the minute between
	c.Tick(context.Background())
	select {
	case <-u.calls:
	case <-time.After(2 * time.Second):
		t.Fatal("no update: " + c.care.Text())
	}
}
