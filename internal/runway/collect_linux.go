//go:build linux

package runway

import (
	"bufio"
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// SystemCollector collects disk/inode stats, loadavg, unit RSS/FDs, and TLS cert expiries on Linux.
type SystemCollector struct{}

// NewCollector returns the default read-only collector for Linux.
func NewCollector() Collector {
	return SystemCollector{}
}

func (SystemCollector) Collect(ctx context.Context, diskPaths, tlsEndpoints, watchedUnits []string) (Snapshot, error) {
	now := time.Now().UTC()
	var snap Snapshot

	for _, p := range diskPaths {
		if err := ctx.Err(); err != nil {
			return snap, err
		}
		var st syscall.Statfs_t
		if err := syscall.Statfs(p, &st); err != nil {
			continue
		}
		bsize := float64(st.Bsize)
		total := float64(st.Blocks) * bsize
		free := float64(st.Bfree) * bsize
		inTotal := float64(st.Files)
		inFree := float64(st.Ffree)
		if total > 0 {
			snap.Disks = append(snap.Disks, DiskSample{
				Path:        p,
				BytesUsed:   total - free,
				BytesTotal:  total,
				InodesUsed:  inTotal - inFree,
				InodesTotal: inTotal,
			})
		}
	}

	if data, err := os.ReadFile("/proc/loadavg"); err == nil {
		if fields := strings.Fields(string(data)); len(fields) > 0 {
			if v, err := strconv.ParseFloat(fields[0], 64); err == nil {
				snap.Load1 = v
				snap.HasLoad = true
			}
		}
	}

	if len(watchedUnits) > 0 {
		snap.Units = collectUnitResources(ctx, "/proc", watchedUnits)
	}

	for _, ep := range tlsEndpoints {
		if err := ctx.Err(); err != nil {
			return snap, err
		}
		snap.Certs = append(snap.Certs, probeTLSCert(ctx, ep, now))
	}
	return snap, nil
}

func collectUnitResources(ctx context.Context, procRoot string, watched []string) []UnitSample {
	want := make(map[string]bool, len(watched))
	for _, u := range watched {
		want[u] = true
	}
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return nil
	}
	agg := make(map[string]*UnitSample)
	for _, e := range entries {
		if !e.IsDir() || !isDigits(e.Name()) {
			continue
		}
		if ctx.Err() != nil {
			break
		}
		pdir := filepath.Join(procRoot, e.Name())
		cg, err := os.ReadFile(filepath.Join(pdir, "cgroup"))
		if err != nil {
			continue
		}
		unit := parseSystemdUnit(string(cg))
		if unit == "" || !want[unit] {
			continue
		}
		us := agg[unit]
		if us == nil {
			us = &UnitSample{Unit: unit}
			agg[unit] = us
		}
		if rss := readVmRSS(filepath.Join(pdir, "status")); rss > 0 {
			us.RSSBytes += rss
		}
		if fds, err := os.ReadDir(filepath.Join(pdir, "fd")); err == nil {
			us.OpenFDs += float64(len(fds))
		}
	}
	out := make([]UnitSample, 0, len(agg))
	for _, u := range agg {
		out = append(out, *u)
	}
	return out
}

func readVmRSS(path string) float64 {
	f, err := os.Open(path)
	if err != nil {
		return 0
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if val, ok := strings.CutPrefix(line, "VmRSS:"); ok {
			fields := strings.Fields(val)
			if len(fields) > 0 {
				if kb, err := strconv.ParseFloat(fields[0], 64); err == nil {
					return kb * 1024.0
				}
			}
			return 0
		}
	}
	return 0
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func parseSystemdUnit(cgroup string) string {
	for _, line := range strings.Split(cgroup, "\n") {
		line = strings.TrimSpace(line)
		parts := strings.SplitN(line, ":", 3)
		if len(parts) != 3 {
			continue
		}
		if parts[1] != "" && !strings.Contains(parts[1], "systemd") {
			continue
		}
		segs := strings.Split(parts[2], "/")
		for i := len(segs) - 1; i >= 0; i-- {
			if strings.HasSuffix(segs[i], ".service") {
				return segs[i]
			}
		}
	}
	return ""
}
