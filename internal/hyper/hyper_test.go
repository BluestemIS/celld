package hyper

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/BluestemIS/rhizod/internal/protocol"
)

var now = time.Date(2026, 12, 29, 12, 30, 0, 0, time.UTC)

const (
	oldKernel = "6.1.10-amd64"
	newKernel = "6.1.20-amd64"
)

// good is hv1 with nothing in the way: a broker of three, an app without a node, and a replica of a guest of hv2.
func good() (Facts, View) {
	f := Facts{BootID: "one", Boot: now.Add(-72 * time.Hour), Kernel: oldKernel, Next: newKernel, Tools: "2.2.2-1", Loaded: "2.2.2-1",
		Modules: map[string]string{oldKernel: "2.2.2-1", newKernel: "2.2.2-1"}, Lacks: map[string][]string{},
		Pools: map[string]string{"default": "ONLINE", "tank": "ONLINE"}, Packages: map[string]string{"incus": "1:6.0"},
		Guests: []Guest{{Name: "guest1", Status: "Running", Autostart: "true"}, {Name: "broker0", Status: "Running", Autostart: "true"},
			{Name: "guest3", Status: "Running"}, {Name: "old", Status: "Stopped", Autostart: "false"},
			{Name: "backup-node1", Status: "Stopped", Autostart: "false"}}}
	beat := func(host, hv string) protocol.Heartbeat {
		return protocol.Heartbeat{Host: host, Hypervisor: hv, Healthy: true, Timestamp: now.Add(-10 * time.Second)}
	}
	v := View{Host: "hv1", Group: []string{"hv1", "hv2"}, Replica: "backup-",
		Beats: []protocol.Heartbeat{beat("guest1", "hv1"), beat("hv1", "hv1"), beat("hv2", "hv2"), beat("node1", "hv2"), beat("node2", ""), beat("broker0", "hv1")}}
	v.Beats[2].Machine = &protocol.Machine{Kernel: oldKernel, Guests: []string{"node1"}}
	for range 3 {
		v.Brokers = append(v.Brokers, []string{"rhizod-node1", "rhizod-node2", "rhizod-broker0"})
	}
	return f, v
}

func (v View) at(host string) *protocol.Heartbeat { return v.beat(host) }

func TestMayGoDown(t *testing.T) {
	f, v := good()
	if r := Before(f, v, now); len(r) != 0 {
		t.Fatalf("a hypervisor in order must restart: %v", Texts(r))
	}
	if got := v.Names(f); !slices.Equal(got, []string{"broker0", "guest1", "guest3"}) {
		t.Errorf("guests %v", got)
	}
	if got := v.BrokerHosts(f); !slices.Equal(got, []string{"broker0", "node1", "node2"}) {
		t.Errorf("brokers %v", got)
	}
}

func TestMayNotGoDown(t *testing.T) {
	care := func(u string) *protocol.Care { return &protocol.Care{Update: u} }
	guest := func(name string, change func(*Guest)) func(*Facts, *View) {
		return func(f *Facts, _ *View) {
			change(&f.Guests[slices.IndexFunc(f.Guests, func(g Guest) bool { return g.Name == name })])
		}
	}
	beat := func(name string, change func(*protocol.Heartbeat)) func(*Facts, *View) {
		return func(_ *Facts, v *View) { change(v.at(name)) }
	}
	for name, c := range map[string]struct {
		change     func(*Facts, *View)
		code, text string
	}{
		"pool degraded":        {func(f *Facts, _ *View) { f.PoolsIll = "pool: default" }, Pools, "not healthy: pool: default"},
		"pool of two offline":  {func(f *Facts, _ *View) { f.Pools["tank"] = "SUSPENDED" }, Pools, "tank is SUSPENDED"},
		"no pool":              {func(f *Facts, _ *View) { f.Pools = nil }, Unknown, "no pool"},
		"scrub":                {func(f *Facts, _ *View) { f.PoolWork = []string{"default: scrub in progress"} }, Pools, "scrub"},
		"backup here":          {func(f *Facts, _ *View) { f.Backup = "guest-backup.service is at work" }, Backup, "guest-backup"},
		"backup there":         {beat("hv2", func(b *protocol.Heartbeat) { b.Machine.Busy = []string{"guest-backup.service is at work"} }), Peer, "hv2 is at work: guest-backup"},
		"incus copies":         {func(f *Facts, _ *View) { f.Work = []string{"Creating instance"} }, Guests, "Creating instance"},
		"no module":            {func(f *Facts, _ *View) { f.Lacks[newKernel] = []string{"module zfs"} }, Kernel, "has no module zfs"},
		"no initrd":            {func(f *Facts, _ *View) { f.Lacks[newKernel] = []string{"/boot/initrd.img-x"} }, Kernel, "has no /boot/initrd"},
		"module of before":     {func(f *Facts, _ *View) { f.Tools = "2.3.10-1" }, Kernel, "ZFS module 2.2.2-1, but the programs are 2.3.10-1"},
		"no way back":          {func(f *Facts, _ *View) { f.Lacks[oldKernel] = []string{"module zfs"} }, Kernel, "no way back"},
		"half installed":       {func(f *Facts, _ *View) { f.Half = "The following packages" }, Kernel, "not completely installed"},
		"kernel unknown":       {func(f *Facts, _ *View) { f.Next = "" }, Unknown, "which kernel"},
		"something unread":     {func(f *Facts, _ *View) { f.Unknown = []string{"guests: no answer"} }, Unknown, "cannot read guests: no answer"},
		"guest stopped":        {guest("guest1", func(g *Guest) { g.Status = "Stopped" }), Guests, "guest1 should run and is stopped"},
		"guest frozen":         {guest("guest3", func(g *Guest) { g.Status = "Frozen" }), Guests, "guest3 is frozen"},
		"guest stays away":     {guest("guest3", func(g *Guest) { g.Autostart = "false" }), Guests, "would not start again"},
		"guest is thrown away": {guest("guest3", func(g *Guest) { g.Ephemeral = true }), Guests, "would be deleted"},
		"replica runs":         {guest("backup-node1", func(g *Guest) { g.Status = "Running" }), Replicas, "backup-node1 is running"},
		"replica would run":    {guest("backup-node1", func(g *Guest) { g.Autostart = "true" }), Replicas, "would start by itself"},
		"guest updates":        {beat("guest1", func(b *protocol.Heartbeat) { b.Care = care("running") }), Guests, "guest guest1 is running"},
		"guest checks":         {beat("guest1", func(b *protocol.Heartbeat) { b.Care = care("checking") }), Guests, "guest guest1 is checking"},
		"guest restarts":       {beat("guest1", func(b *protocol.Heartbeat) { b.Care = care("restarting") }), Guests, "guest guest1 is restarting"},
		"guest sick":           {beat("guest1", func(b *protocol.Heartbeat) { b.Healthy = false }), Guests, "guest guest1 is unhealthy"},
		"guest silent":         {beat("guest1", func(b *protocol.Heartbeat) { b.Timestamp = now.Add(-3 * time.Minute) }), Guests, "guest guest1 is not heard"},
		"snapshot armed":       {func(_ *Facts, v *View) { v.Recoveries = []string{"guest1"} }, Recovery, "guest1 has a snapshot"},
		"recoveries unread":    {func(_ *Facts, v *View) { v.RecoveryErr = errors.New("denied") }, Unknown, "recoveries of the guests: denied"},
		"heartbeats unread":    {func(_ *Facts, v *View) { v.BeatsErr = errors.New("no answer") }, Unknown, "who has reported"},

		"two brokers here": {beat("node1", func(b *protocol.Heartbeat) { b.Hypervisor = "hv1" }), Brokers, "only 1 of 3 brokers would be left (here: rhizod-node1, rhizod-broker0)"},
		"the only broker":  {func(_ *Facts, v *View) { v.Brokers = [][]string{{"rhizod-broker0"}} }, Brokers, "only 0 of 1"},
		"one of two":       {func(_ *Facts, v *View) { v.Brokers = [][]string{{"rhizod-broker0", "rhizod-node1"}} }, Brokers, "only 1 of 2"},
		"in one stream":    {func(_ *Facts, v *View) { v.Brokers[2] = []string{"rhizod-broker0", "rhizod-guest1", "rhizod-node1"} }, Brokers, "only 1 of 3"},
		"broker away":      {func(_ *Facts, v *View) { v.BrokersErr = errors.New("broker rhizod-node1 is away or behind") }, Brokers, "is away"},
		"broker somewhere": {func(_ *Facts, v *View) { v.Brokers[0][0] = "rhizod-new" }, Unknown, "where the broker rhizod-new runs"},
		"brokers unknown":  {func(_ *Facts, v *View) { v.Brokers = nil }, Unknown, "nobody knows the brokers"},
		"broker restarts":  {beat("node1", func(b *protocol.Heartbeat) { b.Care = care("restarting") }), Brokers, "the update of node1, which has a broker, is restarting"},

		"peer silent":      {beat("hv2", func(b *protocol.Heartbeat) { b.Timestamp = now.Add(-3 * time.Minute) }), Peer, "hv2 is not heard"},
		"peer never heard": {func(_ *Facts, v *View) { v.Beats = slices.Delete(v.Beats, 2, 3) }, Peer, "hv2 is not heard"},
		"peer sick":        {beat("hv2", func(b *protocol.Heartbeat) { b.Healthy = false }), Peer, "hv2 is unhealthy"},
		"peer updates":     {beat("hv2", func(b *protocol.Heartbeat) { b.Care = care("running") }), Peer, "update of hv2 is running"},
		"peer checks":      {beat("hv2", func(b *protocol.Heartbeat) { b.Care = care("checking") }), Peer, "update of hv2 is checking"},
		"peer failed":      {beat("hv2", func(b *protocol.Heartbeat) { b.Care = care("failed") }), Peer, "update of hv2 went wrong"},
		"peer unwell":      {beat("hv2", func(b *protocol.Heartbeat) { b.Care = care("unhealthy") }), Peer, "update of hv2 went wrong"},
		"peer goes down":   {beat("hv2", func(b *protocol.Heartbeat) { b.Care = care("restarting"); b.Machine.Asked = true }), Peer, "hv2 restarts"},
		"peer is old":      {beat("hv2", func(b *protocol.Heartbeat) { b.Machine = nil }), Unknown, "hv2 does not say"},
		"same kernel bad": {beat("hv2", func(b *protocol.Heartbeat) {
			b.Machine.Bad = &protocol.Target{Kernel: newKernel, Detail: "guest1 is away"}
		}), Peer, "hv2 went wrong with kernel " + newKernel + ": guest1 is away"},
		"same package bad": {beat("hv2", func(b *protocol.Heartbeat) { b.Machine.Bad = &protocol.Target{Packages: []string{"incus 1:6.0"}} }), Peer, "went wrong with incus 1:6.0"},
		"no other":         {func(_ *Facts, v *View) { v.Group = []string{"hv1"} }, Peer, "nobody knows the other"},
	} {
		t.Run(name, func(t *testing.T) {
			f, v := good()
			c.change(&f, &v)
			r := Before(f, v, now)
			if !slices.ContainsFunc(r, func(r Reason) bool { return r.Code == c.code && strings.Contains(r.Text, c.text) }) {
				t.Errorf("want %s %q, got %v", c.code, c.text, r)
			}
		})
	}
}

func TestWhatIsNotInTheWay(t *testing.T) {
	for name, change := range map[string]func(*Facts, *View){
		"another kernel went wrong": func(_ *Facts, v *View) {
			v.at("hv2").Machine.Bad = &protocol.Target{Kernel: "6.1.5", Packages: []string{"incus 1:7.8"}}
		},
		"guest with a bad update":    func(_ *Facts, v *View) { v.at("guest1").Care = &protocol.Care{Update: "failed"} },
		"a guest elsewhere is away":  func(_ *Facts, v *View) { v.Beats = append(v.Beats, protocol.Heartbeat{Host: "x", Hypervisor: "hv2"}) },
		"broker without a node":      func(_ *Facts, v *View) { v.Beats = slices.Delete(v.Beats, 3, 4) },
		"same kernel, restart of it": func(f *Facts, _ *View) { f.Next = oldKernel },
	} {
		f, v := good()
		change(&f, &v)
		if r := Before(f, v, now); len(r) != 0 {
			t.Errorf("%s: %v", name, Texts(r))
		}
	}
}

// Both have installed the same updates and are due. If each waited for the other, none would ever go.
func TestFirstOfTwoGoes(t *testing.T) {
	f, v := good()
	v.at("hv2").Care = &protocol.Care{Update: "restarting"}
	if r := Before(f, v, now); len(r) != 0 {
		t.Errorf("the first waits: %v", Texts(r))
	}
	v.Group = []string{"hv2", "hv1"}
	if r := Before(f, v, now); len(r) != 1 || r[0].Code != Peer {
		t.Errorf("the second goes: %v", Texts(r))
	}
}

func TestEverythingIsBack(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "list.json")
	f, v := good()
	l := NewList(f, v, now)
	if err := l.Save(path); err != nil {
		t.Fatal(err)
	}
	if err := l.Covers(f, v, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	later := now.Add(10 * time.Minute)
	back := func() (Facts, View, List) {
		f, v := good()
		f.BootID, f.Boot, f.Kernel = "two", now.Add(5*time.Minute), newKernel
		for i := range v.Beats {
			v.Beats[i].Timestamp = later.Add(-5 * time.Second)
		}
		l, err := LoadList(path)
		if err != nil {
			t.Fatal(err)
		}
		return f, v, l
	}
	f, v, l = back()
	if r := After(f, v, l, nil, later); len(r) != 0 {
		t.Fatalf("all is well: %v", Texts(r))
	}
	guest := func(f *Facts, name, status string) {
		f.Guests[slices.IndexFunc(f.Guests, func(g Guest) bool { return g.Name == name })].Status = status
	}
	for want, change := range map[string]func(*Facts, *View, *List){
		"kernel " + oldKernel + " runs":     func(f *Facts, _ *View, _ *List) { f.Kernel = oldKernel },
		"the ZFS module is":                 func(f *Facts, _ *View, _ *List) { f.Loaded = "2.3.8-1" },
		"pools are not healthy":             func(f *Facts, _ *View, _ *List) { f.PoolsIll = "x" },
		"pool tank is gone":                 func(f *Facts, _ *View, _ *List) { delete(f.Pools, "tank") },
		"guest guest3 ran before":           func(f *Facts, _ *View, _ *List) { guest(f, "guest3", "Stopped") },
		"guest guest1 should run":           func(f *Facts, _ *View, _ *List) { guest(f, "guest1", "Stopped") },
		"replica backup-node1 is running":   func(f *Facts, _ *View, _ *List) { guest(f, "backup-node1", "Running") },
		"guest guest1 is unhealthy":         func(_ *Facts, v *View, _ *List) { v.at("guest1").Healthy = false },
		"guest guest1 has not reported":     func(_ *Facts, v *View, _ *List) { v.at("guest1").Timestamp = now.Add(4 * time.Minute) },
		"the list of the guests is not":     func(f *Facts, _ *View, _ *List) { f.BootID = "one" },
		"cannot read guests":                func(f *Facts, _ *View, _ *List) { f.Unknown = []string{"guests: no"} },
		"brokers: node1 is away":            func(_ *Facts, v *View, _ *List) { v.BrokersErr = errors.New("node1 is away") },
		"cannot read who":                   func(_ *Facts, v *View, _ *List) { v.BeatsErr = errors.New("no") },
		"guest gone-guest ran before":       func(_ *Facts, _ *View, l *List) { l.Guests = append(l.Guests, "gone-guest") },
		"guest gone-node has not reported":  func(_ *Facts, _ *View, l *List) { l.Nodes = append(l.Nodes, "gone-node") },
		"list of the guests is not from be": func(_ *Facts, _ *View, l *List) { l.Host = "hv2" },
	} {
		f, v, l := back()
		change(&f, &v, &l)
		if r := After(f, v, l, nil, later); !strings.Contains(strings.Join(Texts(r), "; "), want) {
			t.Errorf("want %q, got %v", want, Texts(r))
		}
	}
	for _, bad := range []string{"", "{", `{"host":"hv1"}`} {
		if err := os.WriteFile(path, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := LoadList(path)
		if r := After(f, v, List{}, err, later); err == nil || !strings.Contains(strings.Join(Texts(r), "; "), "nobody knows which guests ran before") {
			t.Errorf("%q: %v %v", bad, err, Texts(r))
		}
	}
}

func TestListIsForThisRestart(t *testing.T) {
	for name, change := range map[string]func(*List, *Facts, *View){
		"old":          func(l *List, _ *Facts, _ *View) { l.At = now.Add(-time.Hour) },
		"other start":  func(l *List, _ *Facts, _ *View) { l.BootID = "zero" },
		"other kernel": func(l *List, _ *Facts, _ *View) { l.Kernel = oldKernel },
		"a new guest":  func(_ *List, f *Facts, _ *View) { f.Guests = append(f.Guests, Guest{Name: "new", Status: "Running"}) },
		"a new node": func(_ *List, _ *Facts, v *View) {
			v.Beats = append(v.Beats, protocol.Heartbeat{Host: "new", Hypervisor: "hv1"})
		},
		"a pool lost":   func(l *List, _ *Facts, _ *View) { l.Pools = l.Pools[:1] },
		"another host":  func(l *List, _ *Facts, _ *View) { l.Host = "hv2" },
		"in the future": func(l *List, _ *Facts, _ *View) { l.At = now.Add(time.Hour) },
	} {
		f, v := good()
		l := NewList(f, v, now)
		change(&l, &f, &v)
		if l.Covers(f, v, now) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

const menu = `
if [ -s $prefix/grubenv ]; then
  load_env
fi
if [ "${next_entry}" ] ; then
   set default="${next_entry}"
   set next_entry=
else
   set default="0"
fi
menuentry 'Debian GNU/Linux' --class debian $menuentry_id_option 'gnulinux-simple' {
	echo	'Loading'
	linux	/boot/vmlinuz-6.1.20-amd64 root=/dev/mapper/vg0-root ro  quiet
	initrd	/boot/initrd.img-6.1.20-amd64
}
submenu 'Advanced options for Debian GNU/Linux' $menuentry_id_option 'gnulinux-advanced' {
	menuentry 'Debian GNU/Linux, with Linux 6.1.10-amd64' {
		linux	/boot/vmlinuz-6.1.10-amd64 root=/dev/mapper/vg0-root ro  quiet
	}
}
`

func TestKernelThatStarts(t *testing.T) {
	if k, err := nextKernel(menu, "# GRUB Environment Block\n####\n"); err != nil || k != newKernel {
		t.Errorf("%q %v", k, err)
	}
	for name, c := range map[string][2]string{
		"once another":   {menu, "next_entry=1>2\n"},
		"a saved one":    {strings.Replace(menu, `set default="0"`, `set default="${saved_entry}"`, 1), ""},
		"the third":      {strings.Replace(menu, `set default="0"`, `set default="1>2"`, 1), ""},
		"submenu first":  {strings.Replace(menu, "menuentry 'Debian", "submenu 'Debian", 1), ""},
		"no kernel":      {strings.Replace(menu, "linux	/boot/vmlinuz-6.1.20-amd64", "chainloader x", 1), ""},
		"a memory test":  {strings.Replace(menu, "vmlinuz-6.1.20-amd64", "memtest86+x64.efi", 1), ""},
		"empty":          {"", ""},
		"nothing chosen": {strings.Replace(menu, `set default="0"`, "", 1), ""},
	} {
		if k, err := nextKernel(c[0], c[1]); err == nil {
			t.Errorf("%s: says %q", name, k)
		}
	}
}

// machine is a System whose programs give what a healthy Debian hypervisor with ZFS and Incus gives.
func machine(t *testing.T) (*System, map[string]string) {
	root := t.TempDir()
	for p, text := range map[string]string{"/proc/sys/kernel/random/boot_id": "one\n", "/proc/uptime": "3600.10 7000.00\n",
		"/proc/sys/kernel/osrelease": oldKernel + "\n", "/boot/grub/grub.cfg": menu, "/boot/grub/grubenv": "# GRUB\n",
		"/sys/module/zfs/version": "2.2.2-1\n", "/boot/vmlinuz-" + oldKernel: "x", "/boot/initrd.img-" + oldKernel: "x",
		"/boot/vmlinuz-" + newKernel: "x", "/boot/initrd.img-" + newKernel: "x"} {
		if err := errors.Join(os.MkdirAll(filepath.Dir(root+p), 0o755), os.WriteFile(root+p, []byte(text), 0o644)); err != nil {
			t.Fatal(err)
		}
	}
	said := map[string]string{
		"zpool list -H -o name,health": "tank\tONLINE\ndefault\tONLINE\n",
		"zpool status -x":              "all pools are healthy\n",
		"zpool status":                 "  pool: default\n state: ONLINE\n  scan: scrub repaired 0B in 00:10:00 with 0 errors on Sun Jan 11 00:34:00 2026\n",
		"zfs version":                  "zfs-2.2.2-1\nzfs-kmod-2.2.2-1\n",
		"systemctl show -p LoadState -p ActiveState -- guest-backup.service": "LoadState=loaded\nActiveState=inactive\n",
		`dpkg-query -W -f ${db:Status-Abbrev}|${Package}|${Version}\n`:       "ii |incus|1:6.0\nrc |old|1\n",
		"dpkg --audit": "",
		"modinfo -F version -k " + oldKernel + " zfs": "2.2.2-1\n", "modinfo -F version -k " + oldKernel + " spl": "2.2.2-1\n",
		"modinfo -F version -k " + newKernel + " zfs": "2.2.2-1\n", "modinfo -F version -k " + newKernel + " spl": "2.2.2-1\n",
		"/1.0/instances?recursion=1&all-projects=true":  `[{"name":"guest1","status":"Running","config":{},"expanded_config":{"boot.autostart":"true"}},{"name":"backup-node1","status":"Stopped","expanded_config":{"boot.autostart":"false"}}]`,
		"/1.0/operations?recursion=1&all-projects=true": `{"running":[{"class":"websocket","description":"Executing command","status_code":103}],"success":[{"class":"task","description":"Copied","status_code":200}]}`,
	}
	return &System{root: root, backup: "guest-backup.service",
		run: func(_ context.Context, argv ...string) (string, error) {
			out, ok := said[strings.Join(argv, " ")]
			if !ok {
				return "", errors.New("exit status 1")
			}
			return out, nil
		},
		get: func(_ context.Context, path string, into any) error {
			out, ok := said[path]
			if !ok {
				return errors.New("no answer")
			}
			return answer(200, []byte(`{"type":"sync","status_code":200,"error":"","metadata":`+out+`}`), into)
		},
		failed: func(context.Context) ([]string, error) { return []string{"a.service"}, nil }}, said
}

func TestRead(t *testing.T) {
	s, said := machine(t)
	f := s.Read(context.Background())
	if len(f.Unknown) != 0 || f.Kernel != oldKernel || f.Next != newKernel || f.Tools != "2.2.2-1" || f.Loaded != f.Tools ||
		f.Modules[newKernel] != f.Tools || len(f.Lacks) != 0 || len(f.Pools) != 2 || f.PoolsIll != "" || f.Backup != "" ||
		len(f.PoolWork)+len(f.Work) != 0 || len(f.Guests) != 2 || f.Guests[0].Autostart != "true" || f.Packages["incus"] != "1:6.0" ||
		len(f.Packages) != 1 || f.Half != "" || len(f.Failed) != 1 || time.Since(f.Boot) < 59*time.Minute {
		t.Fatalf("%+v", f)
	}
	check := func(name string, ok func(Facts) bool) {
		t.Helper()
		if f := s.Read(context.Background()); !ok(f) {
			t.Errorf("%s: %+v", name, f)
		}
	}
	with := func(key, text string, ok func(Facts) bool) {
		t.Helper()
		old := said[key]
		said[key] = text
		check(key+": "+text, ok)
		said[key] = old
	}
	with("zpool status -x", "  pool: default\n state: DEGRADED\n", func(f Facts) bool { return f.PoolsIll == "pool: default" })
	with("zpool status -x", "no pools available\n", func(f Facts) bool { return f.PoolsIll != "" })
	for _, w := range []string{"scan: scrub in progress since Sun", "scan: resilver in progress since Sun", "scan: scrub paused since Sun", "remove: Evacuation of sda in progress since Sun"} {
		with("zpool status", "  pool: default\n  "+w+"\n", func(f Facts) bool { return len(f.PoolWork) == 1 && strings.HasPrefix(f.PoolWork[0], "default: ") })
	}
	for _, st := range []string{"active", "activating", "deactivating", "reloading"} {
		with("systemctl show -p LoadState -p ActiveState -- guest-backup.service", "LoadState=loaded\nActiveState="+st+"\n", func(f Facts) bool { return f.Backup != "" })
	}
	with("systemctl show -p LoadState -p ActiveState -- guest-backup.service", "LoadState=not-found\nActiveState=inactive\n", func(f Facts) bool { return len(f.Unknown) == 1 })
	with("/1.0/operations?recursion=1&all-projects=true", `{"running":[{"class":"task","description":"Copying instance","status_code":103}]}`, func(f Facts) bool { return slices.Equal(f.Work, []string{"Copying instance"}) })
	with("/1.0/instances?recursion=1&all-projects=true", `[{"name":"guest1","status":"Error"}]`, func(f Facts) bool { return len(f.Unknown) == 1 })
	with("dpkg --audit", "The following packages are only half configured:\n x\n", func(f Facts) bool { return f.Half != "" })

	delete(said, "modinfo -F version -k "+newKernel+" spl")
	check("no module", func(f Facts) bool { return slices.Equal(f.Lacks[newKernel], []string{"module spl"}) })
	if err := errors.Join(os.Remove(s.root+"/boot/initrd.img-"+newKernel), os.WriteFile(s.root+"/boot/vmlinuz-"+newKernel, nil, 0o644)); err != nil {
		t.Fatal(err)
	}
	check("no image", func(f Facts) bool { return len(f.Lacks[newKernel]) == 3 })
}

// Whatever does not answer keeps the hypervisor up, one by one.
func TestReadFailsClosed(t *testing.T) {
	s, said := machine(t)
	_, v := good()
	closed := func(what string) {
		t.Helper()
		r := Before(s.Read(context.Background()), v, now)
		if !slices.ContainsFunc(r, func(r Reason) bool { return r.Code == Unknown || r.Code == Kernel }) {
			t.Errorf("without %s: %v", what, r)
		}
	}
	for key, old := range said {
		delete(said, key)
		closed(key)
		said[key] = old
	}
	for _, p := range []string{"/proc/sys/kernel/random/boot_id", "/proc/uptime", "/proc/sys/kernel/osrelease", "/boot/grub/grub.cfg", "/sys/module/zfs/version"} {
		data, _ := os.ReadFile(s.root + p)
		if err := os.Remove(s.root + p); err != nil {
			t.Fatal(err)
		}
		closed(p)
		if err := os.WriteFile(s.root+p, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, bad := range []string{`{"error":"x","metadata":[]}`, `{}`, `x`, `{"metadata":null}`} {
		var l []string
		if answer(200, []byte(bad), &l) == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	if answer(500, []byte(`{"metadata":[]}`), new([]string)) == nil {
		t.Error("accepted an error")
	}
}

// The programs only read. No word of a list below may ever stand in readers.
func TestReadersOnlyRead(t *testing.T) {
	allowed := []string{"zpool list", "zpool status", "zfs version", "systemctl show", "dpkg-query -W", "dpkg --audit", "modinfo -F"}
	for name, argv := range readers {
		if !slices.Contains(allowed, strings.Join(argv[:2], " ")) {
			t.Errorf("%s runs %v", name, argv)
		}
	}
	src, err := os.ReadFile("facts.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{"MethodPost", "MethodPut", "MethodDelete", "MethodPatch"} {
		if strings.Contains(string(src), w) {
			t.Errorf("facts.go has %s", w)
		}
	}
	if n := strings.Count(string(src), "exec.CommandContext"); n != 1 {
		t.Errorf("%d places start programs", n)
	}
}

func TestReadRecoveries(t *testing.T) {
	d := t.TempDir()
	for _, n := range []string{"recovery.guest2.json", "recovery.guest2.json.lock", "recovered.guest1.json", "lease.host.x.json"} {
		if err := os.WriteFile(filepath.Join(d, n), []byte("{"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if l, err := recoveries(d); err != nil || !slices.Equal(l, []string{"guest2"}) {
		t.Errorf("%v %v", l, err)
	}
	if _, err := recoveries(filepath.Join(d, "none")); err == nil {
		t.Error("no directory is no answer")
	}
}

// An older release has no idea of the new part of a heartbeat, and must still read the rest.
func TestOldReleasesReadTheHeartbeat(t *testing.T) {
	data, err := json.Marshal(protocol.Heartbeat{Host: "hv1", Healthy: true, Care: &protocol.Care{Update: "ok"}, Machine: &protocol.Machine{Kernel: "x", Busy: []string{"y"}}})
	if err != nil {
		t.Fatal(err)
	}
	var old struct {
		Host    string `json:"host"`
		Healthy bool   `json:"healthy"`
		Care    *struct {
			Update string `json:"update"`
		} `json:"care"`
	}
	if err := json.Unmarshal(data, &old); err != nil || old.Host != "hv1" || !old.Healthy || old.Care.Update != "ok" {
		t.Errorf("%+v %v", old, err)
	}
	if data, _ = json.Marshal(protocol.Heartbeat{Host: "node1"}); strings.Contains(string(data), "machine") {
		t.Errorf("a node sends %s", data)
	}
}

// The brokers of the fleet before and after one of them moves from node3 to the container rhizod-node4 on hv1. That
// one has no node, so hv2 knows of it only from the heartbeat of hv1.
func TestBrokersBeforeAndAfterTheMove(t *testing.T) {
	see := func(host string, moved bool) []Reason {
		_, v := good()
		guests := map[string][]string{"hv1": {"guest1"}, "hv2": {"node1", "node3"}}
		brokers := []string{"rhizod-node1", "rhizod-node3", "rhizod-node2"}
		if moved {
			guests["hv1"] = append(guests["hv1"], "rhizod-node4")
			brokers[1] = "rhizod-node4"
		}
		v.Host, v.Brokers, v.Beats = host, [][]string{brokers}, []protocol.Heartbeat{{Host: "node2"}, {Host: "node3", Hypervisor: "hv2"},
			{Host: "node1", Hypervisor: "hv2"}, {Host: "guest1", Hypervisor: "hv1"}, {Host: "hv1", Hypervisor: "hv1", Machine: &protocol.Machine{Guests: guests["hv1"]}}, {Host: "hv2", Hypervisor: "hv2"}}
		var f Facts
		for _, g := range guests[host] {
			f.Guests = append(f.Guests, Guest{Name: g, Status: "Running"})
		}
		var r reasons
		v.majority(&r, f)
		return r
	}
	for _, c := range []struct {
		host  string
		moved bool
		ok    bool
	}{{"hv1", false, true}, {"hv2", false, false}, {"hv1", true, true}, {"hv2", true, true}} {
		if r := see(c.host, c.moved); (len(r) == 0) != c.ok {
			t.Errorf("%+v: %v", c, Texts(r))
		}
	}
}
