// Package acl renders the broker's accounts from a list of mesh identities.
//
// Every identity gets a NATS account of its own. Subject permissions alone do not protect the mesh: the server writes
// replies, publish acknowledgements and consumer deliveries to a subject the client chooses, without checking that the
// client may publish there. In one shared account, any client that may publish one event could so overwrite the pause
// switch. Replies stay in the account of the caller, so an identity reaches the hub only through the channels below.
//
// The hub only stores: streams, leases, the pause switch. Listeners import every message straight from the account of
// its sender, so the channel itself proves who sent it. Going through the hub would also lose messages: the server does
// not pass a service import on to a stream import when sender and listener are connected to the same broker.
package acl

import (
	"bytes"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"

	"github.com/BluestemIS/rhizod/internal/control"
	"github.com/BluestemIS/rhizod/internal/protocol"
	"gopkg.in/yaml.v3"
)

// Roles. An identity has exactly one.
const (
	Node       = "node"
	Warden     = "warden"
	Steward    = "steward"
	Ambassador = "ambassador"
	Perimeter  = "perimeter"
	Dashboard  = "dashboard"
	Operator   = "operator"
	Executor   = "executor"
	Reviewer   = "reviewer"
)

// Identity is one certificate holder. Its certificate carries the single DNS name <role>.<host>.<domain>.
type Identity struct {
	Role string `yaml:"role"`
	Host string `yaml:"host"`
	// Hypervisor is the Warden host that may answer this node with snapshot grants.
	Hypervisor string `yaml:"hypervisor,omitempty"`
}

// Config lists everyone who may connect. Removing an identity and reloading the brokers revokes it.
type Config struct {
	Domain     string     `yaml:"domain"`
	Brokers    []string   `yaml:"brokers"` // certificate DNS names of the brokers, which only create streams
	Identities []Identity `yaml:"identities"`
}

var (
	token  = regexp.MustCompile(`^[a-z0-9]([a-z0-9_-]*[a-z0-9])?$`)
	domain = regexp.MustCompile(`^[a-z0-9-]+(\.[a-z0-9-]+)+$`)
)

// Load reads and validates an identity list. Unknown keys are an error.
func Load(path string) (Config, error) {
	var c Config
	data, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		return c, fmt.Errorf("parse %s: %w", path, err)
	}
	return c, c.Validate()
}

// Validate rejects names that could widen a permission, and duplicates.
func (c Config) Validate() error {
	if !domain.MatchString(c.Domain) {
		return fmt.Errorf("invalid domain %q", c.Domain)
	}
	if len(c.Brokers) == 0 {
		return fmt.Errorf("no brokers")
	}
	names := map[string]bool{}
	for _, b := range c.Brokers {
		if !domain.MatchString(b) || names[b] {
			return fmt.Errorf("invalid or repeated broker %q", b)
		}
		names[b] = true
	}
	hosts := map[string]string{}
	for _, id := range c.Identities {
		if !token.MatchString(id.Host) || (id.Hypervisor != "" && !token.MatchString(id.Hypervisor)) {
			return fmt.Errorf("invalid host in %+v", id)
		}
		if pub, _ := id.channels(); pub == nil {
			return fmt.Errorf("unknown role %q", id.Role)
		}
		if id.Role != Node && id.Hypervisor != "" {
			return fmt.Errorf("hypervisor is for nodes only: %+v", id)
		}
		n := id.Name(c.Domain)
		if names[n] {
			return fmt.Errorf("repeated identity %s", n)
		}
		names[n] = true
		// Two roles with one host name would share a heartbeat and could speak for each other.
		if id.speaks() {
			if other, ok := hosts[id.Host]; ok {
				return fmt.Errorf("%s and %s would both speak for host %s", other, id.Role, id.Host)
			}
			hosts[id.Host] = id.Role
		}
	}
	return nil
}

// Name is the DNS name in the identity's certificate, and its broker user.
func (id Identity) Name(domain string) string { return id.Role + "." + id.Host + "." + domain }

func (id Identity) account() string { return strings.ToUpper(id.Role) + "_" + id.Host }

// speaks reports whether the role publishes a heartbeat or symptoms for its host name.
func (id Identity) speaks() bool {
	return id.Role == Node || id.Role == Warden || id.Role == Ambassador || id.Role == Perimeter
}

const (
	kvState  = "$KV." + protocol.BucketState + "."
	kvLeases = "$KV." + protocol.BucketLeases + "."
	api      = "$JS.API."
)

// channels returns what the identity may send and what it hears from others. nil means an unknown role.
func (id Identity) channels() (send, hear []string) {
	h := id.Host
	own := func(names ...string) []string {
		var out []string
		for _, n := range names {
			switch n {
			case "heartbeat":
				out = append(out, protocol.HeartbeatSubject(h), kvState+protocol.KeyHeartbeat(h))
			case "symptoms":
				out = append(out, "mesh.symptoms."+h+".*")
			case "audit":
				out = append(out, protocol.AuditSubject(h))
			}
		}
		return out
	}
	everything := []string{"mesh.host.>", "mesh.symptoms.>", "mesh.inhibit.>", "mesh.audit.>", "mesh.proposals.>"}
	switch id.Role {
	case Node:
		send = append(own("heartbeat", "symptoms", "audit"),
			protocol.RecoveredSubject(h),
			"mesh.host."+h+".warden.snapshot_req",
			"mesh.host."+h+".warden.boot_verified",
			"mesh.inhibit."+h+".*",
			kvLeases+"inhibit."+h+".*",
			"mesh.proposals."+h+".submit",
			"mesh.proposals."+h+".pull",
		)
		hear = []string{"mesh.proposals.state." + h, protocol.PullReplyPrefix(h) + "*", "mesh.proposals.result.*"}
		if id.Hypervisor != "" {
			hear = append(hear, "mesh.host."+id.Hypervisor+".warden.grant.*")
		}
	case Warden:
		send = append(own("heartbeat", "symptoms", "audit"),
			"mesh.host."+h+".warden.grant.*",
			kvLeases+protocol.KeyLease("warden."+h)+".*",
		)
		hear = []string{"mesh.host.*.warden.snapshot_req", "mesh.host.*.warden.boot_verified"}
	case Steward:
		send = append(own("audit"), "mesh.proposals.review.*", "mesh.proposals.state.*", "mesh.proposals.result.*",
			protocol.PullReplyPrefix("*")+"*")
		hear = []string{"mesh.proposals.*.submit", "mesh.proposals.*.verdict", "mesh.proposals.*.pull"}
	case Ambassador:
		send = own("heartbeat")
		hear = []string{"mesh.audit.>", "mesh.symptoms.>", "mesh.inhibit.>", "mesh.host.*.recovered"}
	case Perimeter:
		send = own("heartbeat", "symptoms", "audit")
	case Dashboard:
		send = []string{
			api + "STREAM.INFO." + protocol.StreamProposals,
			api + "STREAM.MSG.GET." + protocol.StreamEvents,
			api + "STREAM.MSG.GET." + protocol.StreamProposals,
		}
		hear = everything
	case Operator:
		send = []string{kvState + control.KeyStop, kvState + control.KeyRelease}
		hear = everything
	case Executor:
		send = append(own("audit"), kvLeases+protocol.KeyLease("host."+h))
	case Reviewer:
		send = append(own("audit"), "mesh.proposals."+h+".verdict")
		hear = []string{"mesh.proposals.review.*"}
	default:
		return nil, nil
	}
	// Everyone reads the pause switch, leases, inhibits and heartbeats, and checks the quorum. Nobody gets a consumer.
	// Without the import of INFO the server gives the account its own "$JS.API.>", which answers "JetStream not enabled".
	send = append(send, api+"INFO", api+"STREAM.INFO."+protocol.StreamEvents)
	for _, b := range []string{protocol.BucketState, protocol.BucketLeases} {
		// MSG.GET is answered by the leader. The pause switch and the leases need that.
		send = append(send, api+"STREAM.MSG.GET.KV_"+b, api+"STREAM.INFO.KV_"+b, api+"DIRECT.GET.KV_"+b+".>")
	}
	sort.Strings(send)
	sort.Strings(hear)
	return send, hear
}

const hub = "HUB"

// Render returns the accounts section of the broker configuration. All brokers must have the same.
func (c Config) Render() (string, error) {
	if err := c.Validate(); err != nil {
		return "", err
	}
	type export struct{ kind, subject string }
	exports := map[string]map[export][]string{} // account -> export -> accounts that may import it
	allow := func(from string, e export, to string) {
		if exports[from] == nil {
			exports[from] = map[export][]string{}
		}
		exports[from][e] = append(exports[from][e], to)
	}
	imports := map[string][]string{}
	for _, id := range c.Identities {
		send, hear := id.channels()
		me := id.account()
		for _, s := range send {
			allow(hub, export{"service", s}, me)
			imports[me] = append(imports[me], fmt.Sprintf("{service: {account: %q, subject: %q}}", hub, s))
		}
		for _, from := range c.Identities {
			if from == id {
				continue
			}
			said, _ := from.channels()
			for _, h := range hear {
				for _, s := range said {
					if common := intersect(h, s); common != "" {
						allow(from.account(), export{"stream", common}, me)
						imports[me] = append(imports[me], fmt.Sprintf("{stream: {account: %q, subject: %q}}", from.account(), common))
					}
				}
			}
		}
	}

	var b strings.Builder
	b.WriteString("# Generated by `rhizod acl` from the identity list. Do not edit.\naccounts: {\n")
	account := func(name, extra string, users []string) {
		fmt.Fprintf(&b, "  %q: {\n%s    users: [\n", name, extra)
		for _, u := range users {
			fmt.Fprintf(&b, "      %s\n", u)
		}
		b.WriteString("    ]\n")
		if len(exports[name]) > 0 {
			var lines []string
			for e, to := range exports[name] {
				lines = append(lines, fmt.Sprintf("{%s: %q, accounts: %s}", e.kind, e.subject, list(to)))
			}
			sort.Strings(lines)
			fmt.Fprintf(&b, "    exports: [\n      %s\n    ]\n", strings.Join(lines, "\n      "))
		}
		if len(imports[name]) > 0 {
			fmt.Fprintf(&b, "    imports: [\n      %s\n    ]\n", strings.Join(imports[name], "\n      "))
		}
		b.WriteString("  }\n")
	}
	user := func(name string, publish, subscribe []string) string {
		return fmt.Sprintf("{user: %q, permissions: {publish: {allow: %s}, subscribe: {allow: %s}}}", name, list(publish), list(subscribe))
	}
	var brokers []string
	for _, n := range c.Brokers {
		brokers = append(brokers, user(n, []string{api + "INFO", api + "STREAM.CREATE.*", api + "STREAM.INFO.*", api + "STREAM.UPDATE.*"}, []string{"_INBOX.>"}))
	}
	account(hub, "    jetstream: enabled\n", brokers)
	for _, id := range c.Identities {
		send, hear := id.channels()
		listen := append([]string{"_INBOX.>"}, hear...)
		if id.Role == Dashboard || id.Role == Operator {
			listen = []string{"_INBOX.>", "mesh.>"} // one wildcard over all its imports
		}
		// The permissions repeat the imports so that a refused message is reported to the client and logged.
		account(id.account(), "", []string{user(id.Name(c.Domain), send, listen)})
	}
	b.WriteString("  \"SYS\": {}\n}\nsystem_account: \"SYS\"\n")
	return b.String(), nil
}

// intersect returns the subjects that match both patterns, or "" if there are none.
func intersect(a, b string) string {
	x, y := strings.Split(a, "."), strings.Split(b, ".")
	var out []string
	for i := 0; ; i++ {
		switch {
		case i == len(x) && i == len(y):
			return strings.Join(out, ".")
		case i == len(x) || i == len(y):
			return ""
		case x[i] == ">":
			return strings.Join(append(out, y[i:]...), ".")
		case y[i] == ">":
			return strings.Join(append(out, x[i:]...), ".")
		case x[i] == y[i] || y[i] == "*":
			out = append(out, x[i])
		case x[i] == "*":
			out = append(out, y[i])
		default:
			return ""
		}
	}
}

func list(items []string) string {
	q := make([]string, len(items))
	for i, s := range items {
		q[i] = fmt.Sprintf("%q", s)
	}
	return "[" + strings.Join(q, ", ") + "]"
}
