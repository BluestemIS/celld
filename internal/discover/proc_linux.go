//go:build linux

package discover

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// ProcScanner passively reads /proc on Linux without spawning external binaries or requiring elevated privileges.
type ProcScanner struct {
	ProcRoot string
	AddrsFn  func() ([]string, error)
}

// NewScanner returns the default read-only host scanner for Linux.
func NewScanner() Scanner {
	return &ProcScanner{ProcRoot: "/proc", AddrsFn: localAddresses}
}

type procMeta struct {
	unit string
	comm string
}

type procSocket struct {
	proto      string
	localIP    netip.Addr
	localPort  uint16
	remoteIP   netip.Addr
	remotePort uint16
	state      uint8
	inode      string
}

const (
	tcpEstablished = 0x01
	tcpListen      = 0x0A
)

// Scan reads local addresses, /proc/net/tcp{,6}, and /proc/<pid>/{cgroup,comm,fd}.
func (s *ProcScanner) Scan(ctx context.Context) (RawScan, error) {
	root := s.ProcRoot
	if root == "" {
		root = "/proc"
	}
	addrsFn := s.AddrsFn
	if addrsFn == nil {
		addrsFn = localAddresses
	}
	addrs, _ := addrsFn()

	if err := ctx.Err(); err != nil {
		return RawScan{}, err
	}

	var sockets []procSocket
	for _, spec := range []struct {
		file  string
		proto string
		v6    bool
	}{
		{filepath.Join(root, "net", "tcp"), "tcp", false},
		{filepath.Join(root, "net", "tcp6"), "tcp6", true},
	} {
		parsed, err := parseProcNetTCP(spec.file, spec.proto, spec.v6)
		if err == nil {
			sockets = append(sockets, parsed...)
		}
	}

	if err := ctx.Err(); err != nil {
		return RawScan{}, err
	}

	inodeMap, units := scanProcs(ctx, root)

	listenPorts := make(map[uint16]bool)
	var listeners []RawListener
	seenListen := make(map[listenKey]bool)
	for _, sk := range sockets {
		if sk.state != tcpListen {
			continue
		}
		listenPorts[sk.localPort] = true
		meta := inodeMap[sk.inode]
		addrStr := sk.localIP.String()
		if sk.localIP.IsUnspecified() {
			if sk.proto == "tcp6" {
				addrStr = "::"
			} else {
				addrStr = "0.0.0.0"
			}
		}
		k := listenKey{proto: sk.proto, addr: addrStr, port: sk.localPort, unit: meta.unit, proc: meta.comm}
		if seenListen[k] {
			continue
		}
		seenListen[k] = true
		listeners = append(listeners, RawListener{
			Proto:    sk.proto,
			Addr:     addrStr,
			Port:     sk.localPort,
			Loopback: sk.localIP.IsLoopback(),
			Unit:     meta.unit,
			Process:  meta.comm,
		})
	}

	localAddrSet := make(map[string]bool, len(addrs))
	for _, a := range addrs {
		localAddrSet[a] = true
	}

	var outbound []RawOutbound
	seenOut := make(map[outKey]bool)
	for _, sk := range sockets {
		if sk.state != tcpEstablished {
			continue
		}
		// Skip inbound connections terminating on one of our local listening ports.
		if listenPorts[sk.localPort] {
			continue
		}
		// Ignore loopback, unspecified, and self-IP connections for remote peer dependency inference.
		if !sk.remoteIP.IsValid() || sk.remoteIP.IsLoopback() || sk.remoteIP.IsUnspecified() || localAddrSet[sk.remoteIP.String()] {
			continue
		}
		meta := inodeMap[sk.inode]
		k := outKey{unit: meta.unit, proc: meta.comm, remoteIP: sk.remoteIP.String(), remotePort: sk.remotePort}
		if seenOut[k] {
			continue
		}
		seenOut[k] = true
		outbound = append(outbound, RawOutbound{
			LocalUnit:    meta.unit,
			LocalProcess: meta.comm,
			RemoteIP:     sk.remoteIP.String(),
			RemotePort:   sk.remotePort,
		})
	}

	slices.Sort(units)
	units = slices.Compact(units)

	return RawScan{
		Addresses: addrs,
		Units:     units,
		Listeners: listeners,
		Outbound:  outbound,
	}, nil
}

type listenKey struct {
	proto string
	addr  string
	port  uint16
	unit  string
	proc  string
}

type outKey struct {
	unit       string
	proc       string
	remoteIP   string
	remotePort uint16
}

func parseProcNetTCP(path, proto string, v6 bool) ([]procSocket, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var out []procSocket
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue // header line
		}
		fields := strings.Fields(sc.Text())
		// Format: sl local_address rem_address st tx_queue:rx_queue tr:tm->when retrnsmt uid timeout inode ...
		if len(fields) < 10 {
			continue
		}
		st, err := strconv.ParseUint(fields[3], 16, 8)
		if err != nil || (st != tcpListen && st != tcpEstablished) {
			continue
		}
		lip, lport, ok := parseHexAddrPort(fields[1], v6)
		if !ok {
			continue
		}
		rip, rport, ok := parseHexAddrPort(fields[2], v6)
		if !ok {
			continue
		}
		out = append(out, procSocket{
			proto:      proto,
			localIP:    lip,
			localPort:  lport,
			remoteIP:   rip,
			remotePort: rport,
			state:      uint8(st),
			inode:      fields[9],
		})
	}
	return out, sc.Err()
}

func parseHexAddrPort(s string, v6 bool) (netip.Addr, uint16, bool) {
	ipHex, portHex, ok := strings.Cut(s, ":")
	if !ok {
		return netip.Addr{}, 0, false
	}
	p64, err := strconv.ParseUint(portHex, 16, 16)
	if err != nil {
		return netip.Addr{}, 0, false
	}
	raw, err := hex.DecodeString(ipHex)
	if err != nil {
		return netip.Addr{}, 0, false
	}
	if !v6 {
		if len(raw) != 4 {
			return netip.Addr{}, 0, false
		}
		// /proc/net/tcp encodes each 32-bit IPv4 word in host byte order (printed big-endian hex).
		w := binary.BigEndian.Uint32(raw)
		var b [4]byte
		binary.NativeEndian.PutUint32(b[:], w)
		return netip.AddrFrom4(b), uint16(p64), true
	}
	if len(raw) != 16 {
		return netip.Addr{}, 0, false
	}
	var b [16]byte
	for i := 0; i < 16; i += 4 {
		w := binary.BigEndian.Uint32(raw[i : i+4])
		binary.NativeEndian.PutUint32(b[i:i+4], w)
	}
	return netip.AddrFrom16(b).Unmap(), uint16(p64), true
}

func scanProcs(ctx context.Context, root string) (map[string]procMeta, []string) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, nil
	}
	inodes := make(map[string]procMeta)
	var units []string
	for _, e := range entries {
		if !e.IsDir() || !isDigits(e.Name()) {
			continue
		}
		if ctx.Err() != nil {
			break
		}
		pdir := filepath.Join(root, e.Name())
		commBytes, err := os.ReadFile(filepath.Join(pdir, "comm"))
		if err != nil {
			continue
		}
		comm := strings.TrimSpace(string(commBytes))
		cgBytes, _ := os.ReadFile(filepath.Join(pdir, "cgroup"))
		unit := parseSystemdUnit(string(cgBytes))
		if unit != "" {
			units = append(units, unit)
		}
		// /proc/<pid>/fd is unreadable for other users without CAP_DAC_READ_SEARCH; skip quietly.
		fds, err := os.ReadDir(filepath.Join(pdir, "fd"))
		if err != nil {
			continue
		}
		meta := procMeta{unit: unit, comm: comm}
		for _, fd := range fds {
			target, err := os.Readlink(filepath.Join(pdir, "fd", fd.Name()))
			if err != nil {
				continue
			}
			if inner, ok := strings.CutPrefix(target, "socket:["); ok {
				if inode, ok := strings.CutSuffix(inner, "]"); ok && inode != "" {
					if _, exists := inodes[inode]; !exists {
						inodes[inode] = meta
					}
				}
			}
		}
	}
	return inodes, units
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

// parseSystemdUnit extracts the systemd .service unit name from a /proc/<pid>/cgroup file.
// Supports cgroup v2 ("0::/system.slice/caddy.service") and v1 ("1:name=systemd:/system.slice/caddy.service").
func parseSystemdUnit(cgroup string) string {
	for _, line := range strings.Split(cgroup, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, ":", 3)
		if len(parts) != 3 {
			continue
		}
		controller, path := parts[1], parts[2]
		if controller != "" && !strings.Contains(controller, "systemd") {
			continue
		}
		segs := strings.Split(path, "/")
		// Walk from leaf to root to find the most specific .service unit, ignoring user session slices.
		inUserSlice := false
		for _, seg := range segs {
			if strings.HasPrefix(seg, "user.slice") || strings.HasPrefix(seg, "user-") {
				inUserSlice = true
				break
			}
		}
		if inUserSlice {
			continue
		}
		for i := len(segs) - 1; i >= 0; i-- {
			if strings.HasSuffix(segs[i], ".service") {
				return segs[i]
			}
		}
	}
	return ""
}
