package probe

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/BluestemIS/rhizod/internal/durable"
)

// Unknown is the state of a unit that nobody could read. It is no reason to do anything to the unit.
const Unknown = "unknown"

// SystemdRunner asks systemd. It changes nothing: that is the work of the executor.
type SystemdRunner interface {
	// IsActive gives the state. An error is only for a state that could not be read: a unit that is down has a state.
	IsActive(ctx context.Context, unit string) (string, error)
}

// ExecSystemd invokes the real systemctl binary.
type ExecSystemd struct{}

func (ExecSystemd) IsActive(ctx context.Context, unit string) (string, error) {
	c, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(c, "systemctl", "is-active", unit).Output()
	// systemctl also fails for a unit that is down, but then it says so.
	if state := strings.TrimSpace(string(out)); state != "" && state != Unknown {
		return state, nil
	}
	if err == nil {
		err = errors.New("systemctl gave no state")
	}
	return Unknown, fmt.Errorf("state of %s: %w", unit, err)
}

// maxEvidence is how much of a text is kept, from its end.
const maxEvidence = 64 << 10

// Tail gives the end of data, from the start of a line on.
func Tail(data []byte) string {
	if len(data) <= maxEvidence {
		return string(data)
	}
	data = data[len(data)-maxEvidence:]
	if i := bytes.IndexByte(data, '\n'); i >= 0 {
		data = data[i+1:]
	}
	return "[beginning left out]\n" + string(data)
}

// Clip shortens a text to n bytes, without half a character at the end.
func Clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "") + "..."
}

// Describer is a SystemdRunner that can tell more about a unit, for a diagnosis.
type Describer interface {
	Describe(ctx context.Context, unit string) map[string]string // by name
}

// Describe collects the state, the settings and the last messages of unit. It only reads.
func (ExecSystemd) Describe(ctx context.Context, unit string) map[string]string {
	out := map[string]string{}
	for name, args := range map[string][]string{
		"status.txt":  {"systemctl", "status", "--no-pager", "--full", "--lines=0", "--", unit},
		"unit.txt":    {"systemctl", "cat", "--no-pager", "--", unit},
		"journal.txt": {"journalctl", "--no-pager", "--lines=200", "--unit=" + unit},
	} {
		c, cancel := context.WithTimeout(ctx, 10*time.Second)
		data, err := exec.CommandContext(c, args[0], args[1:]...).CombinedOutput() // status fails for a unit that is down
		cancel()
		if len(data) == 0 && err != nil {
			data = []byte(err.Error())
		}
		out[name] = Tail(data)
	}
	return out
}

// ProbeHTTP performs a fast HTTP GET probe and considers status < 400 healthy.
func ProbeHTTP(ctx context.Context, url string, timeout time.Duration) (int, error) {
	return ProbeHTTPExpect(ctx, url, timeout, "", 0)
}

// ProbeHTTPExpect performs an HTTP GET probe and optionally enforces a body substring
// assertion (expectBody) and a latency ceiling in milliseconds (maxLatencyMs).
func ProbeHTTPExpect(ctx context.Context, url string, timeout time.Duration, expectBody string, maxLatencyMs int) (int, error) {
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, url, nil)
	if err != nil {
		return 0, err
	}
	start := time.Now()
	client := &http.Client{Timeout: timeout}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return resp.StatusCode, fmt.Errorf("http %d", resp.StatusCode)
	}
	if maxLatencyMs > 0 {
		if elapsed := time.Since(start); elapsed > time.Duration(maxLatencyMs)*time.Millisecond {
			return resp.StatusCode, fmt.Errorf("probe latency %dms exceeds max %dms", elapsed.Milliseconds(), maxLatencyMs)
		}
	}
	if expectBody != "" {
		raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		if err != nil {
			return resp.StatusCode, fmt.Errorf("read probe body: %w", err)
		}
		if !strings.Contains(string(raw), expectBody) {
			return resp.StatusCode, fmt.Errorf("probe body missing expected substring %q", expectBody)
		}
	}
	return resp.StatusCode, nil
}

type actionKey struct {
	unit   string
	result string
}

type inhibitKey struct {
	unit     string
	upstream string
}

// Metrics tracks Prometheus textfile gauges/counters and writes them atomically.
type Metrics struct {
	mu          sync.Mutex
	path        string
	connected   bool
	paused      bool
	safeIsland  bool
	actions     map[actionKey]uint64
	inhibited   map[inhibitKey]uint64
	unitHealthy map[string]bool
}

// NewMetrics creates a Metrics writer targeting path (empty disables disk writes).
func NewMetrics(path string) *Metrics {
	return &Metrics{
		path:        path,
		actions:     make(map[actionKey]uint64),
		inhibited:   make(map[inhibitKey]uint64),
		unitHealthy: make(map[string]bool),
	}
}

func (m *Metrics) SetStatus(connected, paused, safeIsland bool, units map[string]bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.connected = connected
	m.paused = paused
	m.safeIsland = safeIsland
	m.unitHealthy = make(map[string]bool, len(units))
	for k, v := range units {
		m.unitHealthy[k] = v
	}
}

func (m *Metrics) IncAction(unit, result string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.actions[actionKey{unit: unit, result: result}]++
}

func (m *Metrics) IncInhibited(unit, upstream string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.inhibited[inhibitKey{unit: unit, upstream: upstream}]++
}

func boolVal(b bool) int {
	if b {
		return 1
	}
	return 0
}

// Flush atomically writes the Prometheus textfile exposition format.
func (m *Metrics) Flush(extra ...string) error {
	if m.path == "" {
		return nil
	}
	m.mu.Lock()
	var b strings.Builder
	b.WriteString("# HELP rhizod_up Always 1 when rhizod is running.\n")
	b.WriteString("# TYPE rhizod_up gauge\n")
	b.WriteString("rhizod_up 1\n")
	b.WriteString("# HELP rhizod_nats_connected 1 when connected to NATS JetStream over mTLS.\n")
	b.WriteString("# TYPE rhizod_nats_connected gauge\n")
	fmt.Fprintf(&b, "rhizod_nats_connected %d\n", boolVal(m.connected))
	b.WriteString("# HELP rhizod_paused 1 when global or host kill-switch is active.\n")
	b.WriteString("# TYPE rhizod_paused gauge\n")
	fmt.Fprintf(&b, "rhizod_paused %d\n", boolVal(m.paused))
	b.WriteString("# HELP rhizod_safe_island 1 when rhizod is failing closed due to lost quorum.\n")
	b.WriteString("# TYPE rhizod_safe_island gauge\n")
	fmt.Fprintf(&b, "rhizod_safe_island %d\n", boolVal(m.safeIsland))

	if len(m.unitHealthy) > 0 {
		b.WriteString("# HELP rhizod_unit_healthy 1 when watched unit and probe are healthy.\n")
		b.WriteString("# TYPE rhizod_unit_healthy gauge\n")
		keys := make([]string, 0, len(m.unitHealthy))
		for k := range m.unitHealthy {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(&b, "rhizod_unit_healthy{unit=%q} %d\n", k, boolVal(m.unitHealthy[k]))
		}
	}
	if len(m.actions) > 0 {
		b.WriteString("# HELP rhizod_actions_total T1 reflex actions executed by rhizod.\n")
		b.WriteString("# TYPE rhizod_actions_total counter\n")
		for k, v := range m.actions {
			fmt.Fprintf(&b, "rhizod_actions_total{unit=%q,result=%q} %d\n", k.unit, k.result, v)
		}
	}
	if len(m.inhibited) > 0 {
		b.WriteString("# HELP rhizod_inhibited_total Times lateral inhibition suppressed a local restart.\n")
		b.WriteString("# TYPE rhizod_inhibited_total counter\n")
		for k, v := range m.inhibited {
			fmt.Fprintf(&b, "rhizod_inhibited_total{unit=%q,upstream=%q} %d\n", k.unit, k.upstream, v)
		}
	}
	m.mu.Unlock()

	if err := os.MkdirAll(filepath.Dir(m.path), 0o755); err != nil {
		return err
	}
	for _, text := range extra {
		b.WriteString(text)
	}
	return durable.Publish(m.path, []byte(b.String()))
}

// FailedLister lists the units that have failed.
type FailedLister interface {
	FailedUnits(ctx context.Context) ([]string, error)
}

func (ExecSystemd) FailedUnits(ctx context.Context) ([]string, error) {
	c, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(c, "systemctl", "list-units", "--state=failed", "--plain", "--no-legend", "--no-pager").Output()
	if err != nil {
		return nil, fmt.Errorf("systemctl list-units: %w", err)
	}
	var l []string
	for _, line := range strings.Split(string(out), "\n") {
		if f := strings.Fields(line); len(f) > 0 {
			l = append(l, f[0])
		}
	}
	return l, nil
}
