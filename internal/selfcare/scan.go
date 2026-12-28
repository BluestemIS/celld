package selfcare

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Package is one pending update.
type Package struct {
	Name     string `json:"name"`
	From     string `json:"from"`
	To       string `json:"to"`
	Security bool   `json:"security,omitempty"`
}

// Scan is what the host knows about its own packages. A job of the operator writes it (docs/configuration.md, "Package scan").
type Scan struct {
	At          time.Time // when it was written
	Began       time.Time // zero if the agent does not say so yet
	OK          bool      // the package list is complete
	Updates     []Package
	Held        int // excluded on purpose, never planned
	Reboot      bool
	Container   bool
	OldLists    bool // the repositories could not be asked, so updates may be missing
	Boot        time.Time
	LastChange  time.Time
	hasRebooted bool
}

var (
	sample = regexp.MustCompile(`^([a-zA-Z_:][a-zA-Z0-9_:]*)(?:\{(.*)\})? (\S+)$`)
	label  = regexp.MustCompile(`([a-zA-Z_][a-zA-Z0-9_]*)="((?:[^"\\]|\\.)*)"`)
	unesc  = strings.NewReplacer(`\\`, `\`, `\"`, `"`, `\n`, "\n")
)

// after reports whether all that the scan says is from after t. One that had begun before can have listed the packages
// before they were installed.
func (s Scan) after(t time.Time) bool {
	if s.Began.IsZero() {
		return s.At.After(t)
	}
	return s.Began.After(t)
}

// left names the packages of a plan that are still as old as they were.
func (s Scan) left(planned []Package) (l []string) {
	for _, p := range planned {
		for _, now := range s.Updates {
			if now.Name == p.Name && now.From == p.From {
				l = append(l, p.Name)
			}
		}
	}
	return l
}

// ReadScan reads the metrics file of the package scan.
func ReadScan(path string) (Scan, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Scan{}, err
	}
	return ParseScan(data)
}

// ParseScan refuses a file without the values a plan depends on. Missing data must not look like "nothing to do".
func ParseScan(data []byte) (Scan, error) {
	var s Scan
	pending, held := -1, -1
	success, updates := false, false
	when := func(v float64) time.Time { return time.Unix(int64(v), 0).UTC() }
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		m := sample.FindStringSubmatch(strings.TrimSpace(sc.Text()))
		if m == nil || !strings.HasPrefix(m[1], "patch_") {
			continue
		}
		v, err := strconv.ParseFloat(m[3], 64)
		if err != nil {
			return s, fmt.Errorf("%s: %w", m[1], err)
		}
		l := map[string]string{}
		for _, p := range label.FindAllStringSubmatch(m[2], -1) {
			l[p[1]] = unesc.Replace(p[2])
		}
		switch m[1] {
		case "patch_scan_timestamp_seconds":
			s.At = when(v)
		case "patch_scan_started_timestamp_seconds":
			s.Began = when(v)
		case "patch_scan_success":
			success = v == 1
		case "patch_collector_success":
			switch l["collector"] {
			case "updates":
				updates = v == 1
			case "metadata":
				s.OldLists = v != 1
			}
		case "patch_updates_pending":
			pending = int(v)
		case "patch_updates_held":
			held = int(v)
		case "patch_reboot_required":
			s.Reboot, s.hasRebooted = v == 1, true
		case "patch_boot_time_seconds":
			s.Boot = when(v)
		case "patch_last_package_change_timestamp_seconds":
			s.LastChange = when(v)
		case "patch_scan_info":
			s.Container = l["role"] == "container"
		case "patch_package_update_available":
			if l["held"] == "true" {
				s.Held++
			} else {
				s.Updates = append(s.Updates, Package{Name: l["package"], From: l["current"], To: l["available"], Security: l["security"] == "true"})
			}
		}
	}
	if err := sc.Err(); err != nil {
		return s, err
	}
	if s.At.IsZero() || pending < 0 || held < 0 {
		return s, errors.New("not a complete package scan")
	}
	// The counts and the list come from the same scan. If they differ, the list is cut off.
	s.OK = (success || updates) && len(s.Updates)+s.Held == pending && s.Held == held
	sort.Slice(s.Updates, func(i, j int) bool { return s.Updates[i].Name < s.Updates[j].Name })
	return s, nil
}

// BootTime tells when this system has started. In a container that is the start of the container.
func BootTime() (time.Time, error) {
	data, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return time.Time{}, err
	}
	first, _, _ := strings.Cut(string(data), " ")
	up, err := strconv.ParseFloat(first, 64)
	if err != nil {
		return time.Time{}, fmt.Errorf("/proc/uptime: %w", err)
	}
	return time.Now().Add(-time.Duration(up * float64(time.Second))), nil
}
