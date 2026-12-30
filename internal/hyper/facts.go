// Package hyper tells whether a hypervisor can go down now, and whether everything is back afterwards. It asks and compares
// and changes nothing: its only programs are in readers, and it asks Incus with GET. The Warden and the executor both use it.
package hyper

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/BluestemIS/rhizod/internal/sensor"
)

// Guest is an instance of this hypervisor.
type Guest struct {
	Name      string
	Status    string
	Autostart string // boot.autostart, also from its profiles. Empty: Incus starts it again if it ran
	Ephemeral bool   // Incus deletes it when it stops
}

func (g Guest) runs() bool { return strings.EqualFold(g.Status, "running") }

// Facts is what a hypervisor knows about itself. Whoever could not be asked is in Unknown, and that is a reason to stay up.
type Facts struct {
	BootID string
	Boot   time.Time
	Kernel string // runs
	Next   string // starts next

	Tools   string            // version of the ZFS programs
	Loaded  string            // version of the module that runs
	Modules map[string]string // kernel -> version of the ZFS module that is built for it
	Lacks   map[string][]string

	Pools    map[string]string // name -> health
	PoolsIll string            // what `zpool status -x` says, empty if all is well
	PoolWork []string          // a scrub or a resilver
	Backup   string            // state of the backup unit if it is at work
	Work     []string          // what Incus is doing
	Guests   []Guest
	Failed   []string // units
	Packages map[string]string
	Half     string // what dpkg says about packages that are not completely installed

	Unknown []string
}

// Reader gives the facts. *System is one.
type Reader interface {
	Read(ctx context.Context) Facts
}

// readers is all that this package runs. None of them changes anything.
var readers = map[string][]string{
	"pools":    {"zpool", "list", "-H", "-o", "name,health"},
	"ill":      {"zpool", "status", "-x"},
	"status":   {"zpool", "status"},
	"tools":    {"zfs", "version"},
	"backup":   {"systemctl", "show", "-p", "LoadState", "-p", "ActiveState", "--"},
	"packages": {"dpkg-query", "-W", "-f", `${db:Status-Abbrev}|${Package}|${Version}\n`},
	"audit":    {"dpkg", "--audit"},
	"module":   {"modinfo", "-F", "version", "-k"}, // and the kernel, and the module
}

// System reads from the machine.
type System struct {
	backup string // unit that copies the guests, for example to the other hypervisor. Empty: there is none
	root   string // in tests
	run    func(ctx context.Context, argv ...string) (string, error)
	get    func(ctx context.Context, path string, into any) error
	failed func(ctx context.Context) ([]string, error)
}

// NewSystem reads this machine. backup is the unit that copies its guests, or empty.
func NewSystem(backup string) *System {
	return &System{backup: backup, run: run, get: get, failed: sensor.ExecSystemd{}.FailedUnits}
}

func run(ctx context.Context, argv ...string) (string, error) {
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("%s: %w (%s)", strings.Join(argv[:min(2, len(argv))], " "), err, strings.TrimSpace(stderr.String()))
	}
	return string(out), nil
}

var incus = &http.Client{Transport: &http.Transport{DisableKeepAlives: true,
	DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", "/var/lib/incus/unix.socket")
	}}}

func get(ctx context.Context, path string, into any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://incus"+path, nil)
	if err != nil {
		return err
	}
	resp, err := incus.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return err
	}
	return answer(resp.StatusCode, data, into)
}

func answer(code int, data []byte, into any) error {
	var a struct {
		Error    string          `json:"error"`
		Metadata json.RawMessage `json:"metadata"`
	}
	if err := json.Unmarshal(data, &a); err != nil {
		return err
	}
	if code != http.StatusOK || a.Error != "" || len(a.Metadata) == 0 || string(a.Metadata) == "null" {
		return fmt.Errorf("status %d %s", code, a.Error)
	}
	return json.Unmarshal(a.Metadata, into)
}

// Read asks everybody, and goes on if one does not answer.
func (s *System) Read(ctx context.Context) Facts {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	f := Facts{Modules: map[string]string{}, Lacks: map[string][]string{}, Pools: map[string]string{}, Packages: map[string]string{}}
	unknown := func(what string, err error) bool {
		if err != nil {
			f.Unknown = append(f.Unknown, what+": "+err.Error())
		}
		return err != nil
	}
	ask := func(what, reader string, more ...string) (string, bool) {
		out, err := s.run(ctx, append(slices.Clone(readers[reader]), more...)...)
		return out, !unknown(what, err)
	}
	file := func(what, path string) (string, bool) {
		data, err := os.ReadFile(s.root + path)
		return strings.TrimSpace(string(data)), !unknown(what, err)
	}

	f.BootID, _ = file("start of the machine", "/proc/sys/kernel/random/boot_id")
	if up, ok := file("start of the machine", "/proc/uptime"); ok {
		first, _, _ := strings.Cut(up, " ")
		sec, err := strconv.ParseFloat(first, 64)
		if !unknown("start of the machine", err) {
			f.Boot = time.Now().Add(-time.Duration(sec * float64(time.Second)))
		}
	}
	f.Kernel, _ = file("kernel", "/proc/sys/kernel/osrelease")
	if menu, ok := file("start menu", "/boot/grub/grub.cfg"); ok {
		env, err := os.ReadFile(s.root + "/boot/grub/grubenv")
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			unknown("start menu", err)
		} else {
			f.Next, err = nextKernel(menu, string(env))
			unknown("start menu", err)
		}
	}
	for _, k := range slices.Compact([]string{f.Next, f.Kernel}) {
		if k == "" {
			continue
		}
		for _, p := range []string{"/boot/vmlinuz-" + k, "/boot/initrd.img-" + k} {
			if st, err := os.Stat(s.root + p); errors.Is(err, os.ErrNotExist) || err == nil && st.Size() == 0 {
				f.Lacks[k] = append(f.Lacks[k], p)
			} else {
				unknown("kernel", err)
			}
		}
		// It finds a module only if depmod has listed it, like the kernel does.
		for _, m := range []string{"zfs", "spl"} {
			out, err := s.run(ctx, append(slices.Clone(readers["module"]), k, m)...)
			v := strings.TrimSpace(out)
			if err != nil || v == "" {
				f.Lacks[k] = append(f.Lacks[k], "module "+m)
			} else if m == "zfs" {
				f.Modules[k] = v
			}
		}
	}

	if out, ok := ask("ZFS", "tools"); ok {
		if f.Tools = strings.TrimPrefix(strings.TrimSpace(strings.SplitN(out, "\n", 2)[0]), "zfs-"); f.Tools == "" {
			unknown("ZFS", errors.New("no version"))
		}
	}
	f.Loaded, _ = file("ZFS", "/sys/module/zfs/version")
	if out, ok := ask("pools", "pools"); ok {
		for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
			if name, health, ok := strings.Cut(strings.TrimSpace(l), "\t"); ok {
				f.Pools[name] = health
			}
		}
	}
	if out, ok := ask("pools", "ill"); ok {
		if out = strings.TrimSpace(out); out != "all pools are healthy" {
			f.PoolsIll = strings.SplitN(out+"\n", "\n", 2)[0]
			if f.PoolsIll == "" {
				f.PoolsIll = "zpool status says nothing"
			}
		}
	}
	if out, ok := ask("pools", "status"); ok {
		f.PoolWork = poolWork(out)
	}

	if s.backup == "" {
		// Nothing to wait for.
	} else if out, ok := ask("backup", "backup", s.backup); ok {
		has := func(l string) bool { return slices.Contains(strings.Split(strings.TrimSpace(out), "\n"), l) }
		switch {
		case !has("LoadState=loaded"):
			unknown("backup", fmt.Errorf("%s is not there", s.backup))
		case !has("ActiveState=inactive") && !has("ActiveState=failed"):
			f.Backup = s.backup + " is at work"
		}
	}

	var list []struct {
		Name      string            `json:"name"`
		Status    string            `json:"status"`
		Ephemeral bool              `json:"ephemeral"`
		Config    map[string]string `json:"expanded_config"`
	}
	if !unknown("guests", s.get(ctx, "/1.0/instances?recursion=1&all-projects=true", &list)) {
		for _, i := range list {
			if i.Name == "" || i.Status == "" || i.Config == nil {
				unknown("guests", fmt.Errorf("incus cannot describe %q at the moment", i.Name))
				continue
			}
			f.Guests = append(f.Guests, Guest{Name: i.Name, Status: i.Status, Autostart: i.Config["boot.autostart"], Ephemeral: i.Ephemeral})
		}
	}
	var ops map[string][]operation
	if !unknown("work of Incus", s.get(ctx, "/1.0/operations?recursion=1&all-projects=true", &ops)) {
		f.Work = work(ops)
	}

	var err error
	f.Failed, err = s.failed(ctx)
	unknown("failed units", err)
	if out, ok := ask("packages", "packages"); ok {
		for _, l := range strings.Split(out, "\n") {
			if p := strings.Split(l, "|"); len(p) == 3 && strings.HasPrefix(p[0], "ii") {
				f.Packages[p[1]] = p[2]
			}
		}
	}
	if out, ok := ask("packages", "audit"); ok {
		f.Half = strings.SplitN(strings.TrimSpace(out), "\n", 2)[0]
	}
	return f
}

type operation struct {
	Class       string `json:"class"`
	Description string `json:"description"`
	StatusCode  int    `json:"status_code"`
}

// work gives the operations that are not over. A shell in a guest is no task.
func work(byState map[string][]operation) (out []string) {
	for _, l := range byState {
		for _, o := range l {
			if o.Class == "task" && o.StatusCode < 200 {
				out = append(out, o.Description)
			}
		}
	}
	slices.Sort(out)
	return out
}

// poolWork finds what ZFS is doing. A paused scrub goes on by itself after a start, so it counts too.
func poolWork(status string) (out []string) {
	pool := ""
	for _, l := range strings.Split(status, "\n") {
		l = strings.TrimSpace(l)
		if p, ok := strings.CutPrefix(l, "pool: "); ok {
			pool = p
		}
		if strings.Contains(l, " in progress") || strings.Contains(l, "scrub paused") {
			_, what, ok := strings.Cut(l, ": ")
			if !ok {
				what = l
			}
			out = append(out, pool+": "+what)
		}
	}
	return out
}

var (
	setDefault = regexp.MustCompile(`(?m)^\s*set\s+default=(\S*)`)
	entry      = regexp.MustCompile(`(?m)^\s*(menuentry|submenu)\s`)
	image      = regexp.MustCompile(`(?m)^\s*linux(?:16|efi)?\s+(\S+)`)
	nextEntry  = regexp.MustCompile(`(?m)^(next_entry)=(\S.*)$`)
)

// nextKernel reads from the menu of GRUB which kernel it starts. It knows only the usual case, the first entry.
func nextKernel(menu, env string) (string, error) {
	if m := nextEntry.FindStringSubmatch(env); m != nil {
		return "", fmt.Errorf("GRUB was told to start another entry (%s)", m[1])
	}
	zero := false
	for _, m := range setDefault.FindAllStringSubmatch(menu, -1) {
		switch strings.Trim(m[1], `"'`) {
		case "0":
			zero = true
		case "${next_entry}":
		default:
			return "", fmt.Errorf("GRUB starts the entry %s, not the first one", m[1])
		}
	}
	first := entry.FindStringSubmatchIndex(menu)
	if !zero || first == nil || menu[first[2]:first[3]] != "menuentry" {
		return "", errors.New("cannot tell which entry GRUB starts")
	}
	body := menu[first[1]:]
	if n := entry.FindStringIndex(body); n != nil {
		body = body[:n[0]]
	}
	m := image.FindStringSubmatch(body)
	if m == nil {
		return "", errors.New("the first entry of GRUB names no kernel")
	}
	k, ok := strings.CutPrefix(filepath.Base(m[1]), "vmlinuz-")
	if !ok || k == "" {
		return "", fmt.Errorf("the first entry of GRUB starts %s", m[1])
	}
	return k, nil
}
