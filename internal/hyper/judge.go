package hyper

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/BluestemIS/rhizod/internal/durable"
	"github.com/BluestemIS/rhizod/internal/protocol"
)

const (
	// DownTime is how long a hypervisor may take to go down. Incus waits up to 10 minutes for its guests.
	DownTime = 20 * time.Minute
	// LeaseTime is the term of the leases for a restart. Nobody renews them once the shutdown has begun, and the last
	// renewal can be a third of the term ago then. More than this nobody believes (package lease).
	LeaseTime = 30 * time.Minute
	// Purpose stands in the leases on the guests. The executor looks for it.
	Purpose = "the hypervisor restarts"

	beatAge = 2 * time.Minute
	listAge = 10 * time.Minute
)

// Codes of reasons, for metrics.
const (
	Unknown  = "unknown" // it could not be read
	Pools    = "pools"
	Backup   = "backup"
	Kernel   = "kernel"
	Guests   = "guests"
	Replicas = "replicas"
	Recovery = "recovery"
	Brokers  = "brokers"
	Peer     = "peer"
	Saved    = "list"
)

func Codes() []string {
	return []string{Unknown, Pools, Backup, Kernel, Guests, Replicas, Recovery, Brokers, Peer, Saved}
}

// Reason is something that is in the way, or that is not as it must be.
type Reason struct{ Code, Text string }

type reasons []Reason

func (r *reasons) add(code, format string, a ...any) {
	*r = append(*r, Reason{code, fmt.Sprintf(format, a...)})
}

// Texts gives them for people.
func Texts(l []Reason) (out []string) {
	for _, r := range l {
		out = append(out, r.Text)
	}
	return out
}

// View is what the mesh knows, and what the Warden has open.
type View struct {
	Host    string
	Group   []string // the hypervisors that must not be down together, in the order of their turns
	Replica string   // prefix of the names of replicas

	Beats       []protocol.Heartbeat
	BeatsErr    error
	Brokers     [][]string // for each stream, the names of the servers that hold it
	BrokersErr  error      // also when one is away or behind
	Recoveries  []string   // guests with an open recovery, that is also an armed snapshot
	RecoveryErr error
}

// Mesh is what View needs of the connection. *nervous.Client is one.
type Mesh interface {
	ListHeartbeats() ([]protocol.Heartbeat, error)
	Brokers() ([][]string, error)
	FullStrength() error
}

// Look asks the mesh and reads the recoveries in dir, which belongs to the Warden.
func Look(m Mesh, host, replica, dir string, group []string) View {
	v := View{Host: host, Group: group, Replica: replica}
	v.Beats, v.BeatsErr = m.ListHeartbeats()
	if v.BrokersErr = m.FullStrength(); v.BrokersErr == nil {
		v.Brokers, v.BrokersErr = m.Brokers()
	}
	v.Recoveries, v.RecoveryErr = recoveries(dir)
	return v
}

// recoveries needs only the names of the files: each open recovery has one, also a damaged one.
func recoveries(dir string) (out []string, err error) {
	list, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, e := range list {
		if name, ok := strings.CutPrefix(e.Name(), "recovery."); ok {
			if name, ok = strings.CutSuffix(name, ".json"); ok {
				out = append(out, name)
			}
		}
	}
	return out, nil
}

func (v View) replica(g Guest) bool { return strings.HasPrefix(g.Name, v.Replica) }

// nodes gives the last word of each guest that has a node.
func (v View) nodes() (out []protocol.Heartbeat) {
	for _, b := range v.Beats {
		if b.Hypervisor == v.Host && b.Host != v.Host {
			out = append(out, b)
		}
	}
	return out
}

func (v View) beat(host string) *protocol.Heartbeat {
	if i := slices.IndexFunc(v.Beats, func(b protocol.Heartbeat) bool { return b.Host == host }); i >= 0 {
		return &v.Beats[i]
	}
	return nil
}

// Running gives the guests that run, without replicas.
func (v View) Running(f Facts) (out []string) {
	for _, g := range f.Guests {
		if g.runs() && !v.replica(g) {
			out = append(out, g.Name)
		}
	}
	slices.Sort(out)
	return out
}

// Names gives all names under which somebody can work on a guest: a node can have another name than its instance.
func (v View) Names(f Facts) []string {
	out := v.Running(f)
	for _, b := range v.nodes() {
		out = append(out, b.Host)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// BrokerHosts gives the hosts with a broker that somebody knows.
func (v View) BrokerHosts(f Facts) (out []string) {
	for _, l := range v.Brokers {
		for _, b := range l {
			if h, _, ok := v.place(f, b); ok {
				out = append(out, h)
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// place tells on which host a broker is and whether that is a guest of this hypervisor. The server is called like its
// host, or rhizod-<host>.
func (v View) place(f Facts, broker string) (host string, here, ok bool) {
	is := func(h string) bool { return h == broker || "rhizod-"+h == broker }
	for _, g := range f.Guests {
		if is(g.Name) {
			return g.Name, true, true
		}
	}
	for _, b := range v.Beats {
		if is(b.Host) {
			return b.Host, b.Hypervisor == v.Host, true
		}
	}
	for _, b := range v.Beats {
		if b.Machine != nil {
			if i := slices.IndexFunc(b.Machine.Guests, is); i >= 0 {
				return b.Machine.Guests[i], b.Host == v.Host, true
			}
		}
	}
	return "", false, false
}

// Ill is what is wrong with the hypervisor itself, whether it restarts or not.
func Ill(f Facts, v View) []Reason {
	var r reasons
	if f.PoolsIll != "" {
		r.add(Pools, "pools are not healthy: %s", f.PoolsIll)
	}
	names := slices.Sorted(maps.Keys(f.Pools))
	for _, n := range names {
		if f.Pools[n] != "ONLINE" {
			r.add(Pools, "pool %s is %s", n, f.Pools[n])
		}
	}
	for _, g := range f.Guests {
		switch {
		case v.replica(g) && !strings.EqualFold(g.Status, "stopped"):
			r.add(Replicas, "replica %s is %s", g.Name, strings.ToLower(g.Status))
		case !v.replica(g) && g.Autostart == "true" && !g.runs():
			r.add(Guests, "guest %s should run and is %s", g.Name, strings.ToLower(g.Status))
		}
	}
	return r
}

// Busy is what must be over before one of the hypervisors goes down. The other one hears it in the heartbeat.
func Busy(f Facts) (out []string) {
	if f.Backup != "" {
		out = append(out, f.Backup)
	}
	out = append(out, f.PoolWork...)
	for _, w := range f.Work {
		out = append(out, "Incus: "+w)
	}
	for _, u := range f.Unknown {
		out = append(out, "unknown: "+u)
	}
	return out
}

// Before gives everything that speaks against a restart of the hypervisor now. Without a reason it may go down.
func Before(f Facts, v View, now time.Time) []Reason {
	var r reasons
	for _, u := range f.Unknown {
		r.add(Unknown, "cannot read %s", u)
	}
	r = append(r, Ill(f, v)...)
	if len(f.Pools) == 0 {
		r.add(Unknown, "no pool is known")
	}
	for _, w := range f.PoolWork {
		r.add(Pools, "pool %s", w)
	}
	if f.Backup != "" {
		r.add(Backup, "%s", f.Backup)
	}
	for _, w := range f.Work {
		r.add(Guests, "Incus is at work: %s", w)
	}
	kernel(&r, f)
	for _, g := range f.Guests {
		switch {
		case v.replica(g) && g.Autostart != "false":
			r.add(Replicas, "replica %s would start by itself", g.Name)
		case v.replica(g):
		case g.runs() && g.Autostart == "false":
			r.add(Guests, "guest %s runs and would not start again (boot.autostart)", g.Name)
		case g.runs() && g.Ephemeral:
			r.add(Guests, "guest %s would be deleted (ephemeral)", g.Name)
		case !g.runs() && !strings.EqualFold(g.Status, "stopped"):
			r.add(Guests, "guest %s is %s", g.Name, strings.ToLower(g.Status))
		}
	}

	if v.RecoveryErr != nil {
		r.add(Unknown, "cannot read the recoveries of the guests: %v", v.RecoveryErr)
	}
	for _, g := range v.Recoveries {
		r.add(Recovery, "guest %s has a snapshot that is armed, or an open recovery", g)
	}
	if v.BeatsErr != nil {
		r.add(Unknown, "cannot read who has reported: %v", v.BeatsErr)
		return r
	}
	for _, b := range v.nodes() {
		switch {
		case now.Sub(b.Timestamp) > beatAge:
			r.add(Guests, "guest %s is not heard", b.Host)
		case !b.Healthy:
			r.add(Guests, "guest %s is unhealthy", b.Host)
		case works(b.Care):
			r.add(Guests, "the update of guest %s is %s", b.Host, b.Care.Update)
		}
	}
	v.peers(&r, f, now)
	v.majority(&r, f)
	return r
}

// works tells whether the host may change itself at any moment. The words are those of package selfcare.
func works(c *protocol.Care) bool {
	return c != nil && slices.Contains([]string{"running", "checking", "restarting"}, c.Update)
}

func kernel(r *reasons, f Facts) {
	if f.Next == "" || f.Kernel == "" {
		r.add(Unknown, "nobody knows which kernel starts")
		return
	}
	for _, l := range f.Lacks[f.Next] {
		r.add(Kernel, "kernel %s, which starts next, has no %s", f.Next, l)
	}
	if m := f.Modules[f.Next]; m != "" && m != f.Tools {
		r.add(Kernel, "kernel %s has the ZFS module %s, but the programs are %s", f.Next, m, f.Tools)
	}
	if f.Next != f.Kernel {
		for _, l := range f.Lacks[f.Kernel] {
			r.add(Kernel, "there is no way back: kernel %s has no %s", f.Kernel, l)
		}
	}
	if f.Half != "" {
		r.add(Kernel, "packages are not completely installed: %s", f.Half)
	}
}

func (v View) peers(r *reasons, f Facts, now time.Time) {
	me := slices.Index(v.Group, v.Host)
	if me < 0 || len(v.Group) < 2 {
		r.add(Peer, "nobody knows the other hypervisor")
		return
	}
	for i, name := range v.Group {
		if i == me {
			continue
		}
		b := v.beat(name)
		if b == nil || now.Sub(b.Timestamp) > beatAge {
			r.add(Peer, "%s is not heard", name)
			continue
		}
		if !b.Healthy {
			r.add(Peer, "%s is unhealthy", name)
		}
		m := b.Machine
		if m == nil {
			r.add(Unknown, "%s does not say whether a backup or a scrub runs there. It needs the same release and own_update", name)
			continue
		}
		for _, w := range m.Busy {
			r.add(Peer, "%s is at work: %s", name, w)
		}
		switch {
		case m.Asked:
			r.add(Peer, "%s restarts", name)
		case b.Care != nil && b.Care.Update == "restarting" && me < i:
			// Both wait for their restart, and the first in the list goes. The leases still let only one of them go.
		case works(b.Care):
			r.add(Peer, "the update of %s is %s", name, b.Care.Update)
		}
		if b.Care != nil && (b.Care.Update == "failed" || b.Care.Update == "unhealthy") {
			r.add(Peer, "the update of %s went wrong", name)
		}
		if w := Same(m.Bad, f.Next, f.Packages); w != "" {
			r.add(Peer, "%s went wrong with %s: %s", name, w, m.Bad.Detail)
		}
	}
}

// Same names what of a bad target this host would get or has, or "".
func Same(bad *protocol.Target, kernel string, packages map[string]string) string {
	if bad == nil {
		return ""
	}
	if bad.Kernel != "" && bad.Kernel == kernel {
		return "kernel " + kernel
	}
	for _, p := range bad.Packages {
		if name, version, ok := strings.Cut(p, " "); ok && packages[name] == version {
			return p
		}
	}
	return ""
}

// majority counts the brokers among the guests. Those elsewhere are up, says BrokersErr, but one of them can be about to go.
func (v View) majority(r *reasons, f Facts) {
	if v.BrokersErr != nil {
		r.add(Brokers, "brokers: %v", v.BrokersErr)
		return
	}
	if len(v.Brokers) == 0 {
		r.add(Unknown, "nobody knows the brokers")
	}
	for _, l := range v.Brokers {
		var here []string
		for _, b := range l {
			_, mine, ok := v.place(f, b)
			if !ok {
				r.add(Unknown, "nobody knows where the broker %s runs", b)
				return
			}
			if mine {
				here = append(here, b)
			}
		}
		if left := len(l) - len(here); left < len(l)/2+1 {
			r.add(Brokers, "only %d of %d brokers would be left (here: %s)", left, len(l), strings.Join(here, ", "))
			return
		}
	}
	for _, h := range v.BrokerHosts(f) {
		if b := v.beat(h); b != nil && b.Hypervisor != v.Host && works(b.Care) {
			r.add(Brokers, "the update of %s, which has a broker, is %s", h, b.Care.Update)
		}
	}
}

// List is what the hypervisor must find again after its restart. It is on disk before the restart begins.
type List struct {
	Host   string            `json:"host"`
	BootID string            `json:"boot_id"` // of the start before
	At     time.Time         `json:"at"`
	Kernel string            `json:"kernel"` // that must start
	Pools  []string          `json:"pools"`
	Guests []string          `json:"guests"`
	Nodes  []string          `json:"nodes"`
	Leases map[string]string `json:"leases,omitempty"` // on the guests, by name
}

func NewList(f Facts, v View, now time.Time) List {
	l := List{Host: v.Host, BootID: f.BootID, At: now.UTC(), Kernel: f.Next, Pools: slices.Sorted(maps.Keys(f.Pools)), Guests: v.Running(f)}
	for _, b := range v.nodes() {
		l.Nodes = append(l.Nodes, b.Host)
	}
	slices.Sort(l.Nodes)
	return l
}

// Save returns when the list is on the disk.
func (l List) Save(path string) error {
	data, err := json.MarshalIndent(l, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	return durable.Replace(path, append(data, '\n'), 0o600)
}

func LoadList(path string) (List, error) {
	var l List
	data, err := os.ReadFile(path)
	if err != nil {
		return l, err
	}
	if err := json.Unmarshal(data, &l); err != nil {
		return l, fmt.Errorf("%s: %w", path, err)
	}
	if l.Host == "" || l.BootID == "" || l.Kernel == "" || len(l.Pools) == 0 {
		return l, fmt.Errorf("%s is not complete", path)
	}
	return l, nil
}

// Covers tells whether the restart that begins now can be checked with l.
func (l List) Covers(f Facts, v View, now time.Time) error {
	want := NewList(f, v, now)
	missing := func(have, need []string) []string {
		return slices.DeleteFunc(slices.Clone(need), func(n string) bool { return slices.Contains(have, n) })
	}
	switch {
	case l.Host != v.Host || l.BootID != f.BootID || now.Sub(l.At) > listAge || l.At.Sub(now) > time.Minute:
		return errors.New("the list of the guests is not from now")
	case l.Kernel != want.Kernel:
		return fmt.Errorf("the list of the guests is for kernel %s", l.Kernel)
	}
	if m := append(missing(l.Guests, want.Guests), append(missing(l.Nodes, want.Nodes), missing(l.Pools, want.Pools)...)...); len(m) > 0 {
		return fmt.Errorf("the list of the guests lacks %s", strings.Join(m, ", "))
	}
	return nil
}

// After gives everything that is not as it was before the restart. listErr is what LoadList said.
func After(f Facts, v View, l List, listErr error, now time.Time) []Reason {
	var r reasons
	for _, u := range f.Unknown {
		r.add(Unknown, "cannot read %s", u)
	}
	r = append(r, Ill(f, v)...)
	if f.Loaded != f.Tools || f.Loaded == "" {
		r.add(Pools, "the ZFS module is %q and the programs are %q", f.Loaded, f.Tools)
	}
	if v.BeatsErr != nil {
		r.add(Unknown, "cannot read who has reported: %v", v.BeatsErr)
	}
	if v.BrokersErr != nil {
		r.add(Brokers, "brokers: %v", v.BrokersErr)
	}
	if listErr != nil {
		r.add(Saved, "nobody knows which guests ran before: %v", listErr)
		return r
	}
	if l.Host != v.Host || l.BootID == f.BootID {
		r.add(Saved, "the list of the guests is not from before this restart")
		return r
	}
	if f.Kernel != l.Kernel {
		r.add(Kernel, "kernel %s runs and not %s", f.Kernel, l.Kernel)
	}
	for _, p := range l.Pools {
		if _, ok := f.Pools[p]; !ok {
			r.add(Pools, "pool %s is gone", p)
		}
	}
	running := v.Running(f)
	for _, g := range l.Guests {
		if !slices.Contains(running, g) {
			r.add(Guests, "guest %s ran before and does not run", g)
		}
	}
	if v.BeatsErr == nil {
		for _, c := range l.Nodes {
			switch b := v.beat(c); {
			case b == nil || !b.Timestamp.After(f.Boot) || now.Sub(b.Timestamp) > beatAge:
				r.add(Guests, "guest %s has not reported since the start", c)
			case !b.Healthy:
				r.add(Guests, "guest %s is unhealthy", c)
			}
		}
	}
	return r
}
