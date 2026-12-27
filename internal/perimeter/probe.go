package perimeter

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var (
	safeIdentRe    = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)
	pfStateCountRe = regexp.MustCompile(`current entries\s+(\d+)`)
)

// IsValidIdentifier validates service and interface names before passing them directly to exec.
func IsValidIdentifier(s string) bool {
	return safeIdentRe.MatchString(s)
}

// PFStatus captures read-only PF state summary from `pfctl -s info`. If Unknown is set, nobody could tell, and Enabled and
// States say nothing.
type PFStatus struct {
	Enabled bool   `json:"enabled"`
	States  int    `json:"states"`
	Detail  string `json:"detail"`
	Unknown bool   `json:"unknown,omitempty"`
}

// ProbeRunner exposes strictly read-only perimeter health checks.
// By design it contains NO start, stop, restart, or firewall mutation methods.
type ProbeRunner interface {
	CheckPF(ctx context.Context) (PFStatus, error)
	CheckService(ctx context.Context, name string) (bool, string)
	CheckInterface(ctx context.Context, iface string) (bool, string)
	CheckDNS(ctx context.Context, serverAddr, queryName string) (bool, string)
}

// ExecProbe executes read-only FreeBSD/POSIX inspection binaries (never via a shell).
type ExecProbe struct {
	// PFStatusFile has the output of `pfctl -s info`, written every minute by root. pfctl itself needs root, also for
	// reading, so a sensor with a user of its own reads this file instead. Empty: call pfctl.
	PFStatusFile string
}

// pfStatusMaxAge allows for two missed runs of the job that writes PFStatusFile.
const pfStatusMaxAge = 3 * time.Minute

func (p ExecProbe) CheckPF(ctx context.Context) (PFStatus, error) {
	if p.PFStatusFile != "" {
		return readPFStatus(p.PFStatusFile, time.Now())
	}
	out, err := exec.CommandContext(ctx, "pfctl", "-s", "info").CombinedOutput()
	st := parsePFStatus(string(out))
	if st.Unknown && err != nil {
		if st.Detail == "" {
			st.Detail = err.Error()
		}
		return st, err
	}
	return st, nil
}

func readPFStatus(path string, now time.Time) (PFStatus, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return PFStatus{Unknown: true, Detail: err.Error()}, err
	}
	// A time in the future is no better than an old one: the file would look current for as long.
	if age := now.Sub(fi.ModTime()); age > pfStatusMaxAge || age < -pfStatusMaxAge {
		err := fmt.Errorf("%s is from %s", path, fi.ModTime().UTC().Format(time.RFC3339))
		return PFStatus{Unknown: true, Detail: err.Error()}, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return PFStatus{Unknown: true, Detail: err.Error()}, err
	}
	return parsePFStatus(string(data)), nil
}

// parsePFStatus reads the output of `pfctl -s info`. Without a status line it is an error message or nothing, which does
// not mean that PF is off.
func parsePFStatus(text string) PFStatus {
	st := PFStatus{}
	switch {
	case strings.Contains(text, "Status: Enabled"):
		st.Enabled = true
	case strings.Contains(text, "Status: Disabled"):
	default:
		return PFStatus{Unknown: true, Detail: firstLine(text)}
	}
	if m := pfStateCountRe.FindStringSubmatch(text); len(m) == 2 {
		if n, err := strconv.Atoi(m[1]); err == nil {
			st.States = n
		}
	}
	st.Detail = "disabled"
	if st.Enabled {
		st.Detail = fmt.Sprintf("enabled (states=%d)", st.States)
	}
	return st
}

func (ExecProbe) CheckService(ctx context.Context, name string) (bool, string) {
	if !IsValidIdentifier(name) {
		return false, "invalid service identifier"
	}
	cmd := exec.CommandContext(ctx, "service", name, "status")
	out, err := cmd.CombinedOutput()
	line := firstLine(string(out))
	if line == "" && err != nil {
		line = err.Error()
	}
	return err == nil, line
}

func (ExecProbe) CheckInterface(ctx context.Context, iface string) (bool, string) {
	if !IsValidIdentifier(iface) {
		return false, "invalid interface identifier"
	}
	cmd := exec.CommandContext(ctx, "ifconfig", iface)
	out, err := cmd.CombinedOutput()
	text := string(out)
	if err != nil {
		return false, firstLine(text)
	}
	flagsUp := strings.Contains(text, "<") && strings.Contains(text, "UP") && strings.Contains(text, "RUNNING")
	statusOK := true
	statusNote := "up"
	for _, ln := range strings.Split(text, "\n") {
		trim := strings.TrimSpace(ln)
		if strings.HasPrefix(trim, "status:") {
			st := strings.TrimSpace(strings.TrimPrefix(trim, "status:"))
			statusNote = st
			if st != "active" && st != "associated" {
				statusOK = false
			}
			break
		}
	}
	if !flagsUp {
		return false, "flags not UP,RUNNING"
	}
	if !statusOK {
		return false, "status=" + statusNote
	}
	return true, statusNote
}

func (ExecProbe) CheckDNS(ctx context.Context, serverAddr, queryName string) (bool, string) {
	if serverAddr == "" || queryName == "" {
		return true, "skipped"
	}
	dialer := &net.Dialer{Timeout: 3 * time.Second}
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(dctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(dctx, network, serverAddr)
		},
	}
	qctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	addrs, err := resolver.LookupHost(qctx, queryName)
	if err != nil {
		return false, err.Error()
	}
	if len(addrs) == 0 {
		return false, "no records"
	}
	return true, addrs[0]
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if idx := strings.IndexByte(s, '\n'); idx >= 0 {
		return strings.TrimSpace(s[:idx])
	}
	return s
}
