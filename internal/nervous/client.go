package nervous

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/BluestemIS/rhizod/internal/authority"
	"github.com/BluestemIS/rhizod/internal/control"
	"github.com/BluestemIS/rhizod/internal/journal"
	"github.com/BluestemIS/rhizod/internal/lease"
	"github.com/BluestemIS/rhizod/internal/protocol"
	"github.com/BluestemIS/rhizod/internal/redact"
	"github.com/nats-io/nats.go"
)

// Config holds mTLS connection settings for a NATS JetStream client.
type Config struct {
	Gate     *authority.Gate `yaml:"-"`
	URL      string          `yaml:"url"`
	CertFile string          `yaml:"cert_file"`
	KeyFile  string          `yaml:"key_file"`
	CAFile   string          `yaml:"ca_file"`
	Name     string          `yaml:"name"`
	Control  control.Config  `yaml:"control"`
}

// Client wraps a reconnecting mTLS NATS JetStream connection with fail-closed helpers.
type Client struct {
	gate      *authority.Gate
	nc        *nats.Conn
	js        nats.JetStreamContext
	leases    nats.KeyValue
	state     nats.KeyValue
	connected atomic.Bool

	control    *control.Memory
	controlCfg control.Config
	controlErr error // no usable pause switch: always paused
}

// Gate is fixed when this client is constructed. A missing gate denies effects.
func (c *Client) Gate() *authority.Gate {
	if c == nil {
		return nil
	}
	return c.gate
}

// Connect establishes an mTLS connection to NATS and opens the mesh KV buckets.
func Connect(cfg Config) (*Client, error) {
	tlsCfg, err := buildTLSConfig(cfg.CertFile, cfg.KeyFile, cfg.CAFile)
	if err != nil {
		return nil, err
	}
	c := &Client{gate: cfg.Gate, controlCfg: cfg.Control}
	c.control, c.controlErr = control.NewMemory(cfg.Control)
	if err := c.ControlUsable(); err != nil && c.gate != nil { // a command without a role may have no such files
		log.Printf("rhizod role=%s: the pause switch cannot be used, so this role may not act: %v", c.gate.Role(), err)
	}
	up, down := func() { c.connected.Store(true) }, func(error) { c.connected.Store(false) }
	nc, err := nats.Connect(cfg.URL, KeepTrying(tlsCfg, cfg.Name, up, down)...)
	if err != nil {
		return nil, fmt.Errorf("connect nats %s: %w", cfg.URL, err)
	}
	c.connected.Store(true)
	js, err := nc.JetStream(nats.MaxWait(3 * time.Second))
	if err != nil {
		nc.Close()
		return nil, fmt.Errorf("jetstream context: %w", err)
	}
	var leases, state nats.KeyValue
	var lastErr error
	for attempt := 0; attempt < 5; attempt++ {
		leases, lastErr = js.KeyValue(protocol.BucketLeases)
		if lastErr == nil {
			state, lastErr = js.KeyValue(protocol.BucketState)
		}
		if lastErr == nil {
			break
		}
		time.Sleep(1 * time.Second)
	}
	if lastErr != nil {
		nc.Close()
		return nil, fmt.Errorf("open mesh kv buckets: %w", lastErr)
	}
	c.nc = nc
	c.js = js
	c.leases = leases
	c.state = state
	return c, nil
}

func buildTLSConfig(certFile, keyFile, caFile string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("load client keypair: %w", err)
	}
	caPEM, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("read ca file %s: %w", caFile, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("failed to parse CA cert %s", caFile)
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
		RootCAs:      pool,
	}, nil
}

// Connected reports whether the underlying NATS link is currently live.
func (c *Client) Connected() bool {
	return c != nil && c.connected.Load() && c.nc != nil && c.nc.IsConnected()
}

// Close closes the NATS connection.
func (c *Client) Close() {
	if c != nil && c.nc != nil {
		c.nc.Close()
	}
}

// Conn exposes the underlying connection (for diagnostics/tests).
func (c *Client) Conn() *nats.Conn { return c.nc }

// ClusterStatus queries JetStream stream placement/replication metadata for MESH_EVENTS.
func (c *Client) ClusterStatus() (map[string]any, error) {
	if !c.Connected() {
		return nil, errors.New("nats disconnected")
	}
	info, err := c.js.StreamInfo("KV_" + protocol.BucketState) // the store that holds the pause switch
	if err != nil {
		return nil, err
	}
	if info.Cluster == nil {
		return map[string]any{
			"stream":   info.Config.Name,
			"replicas": info.Config.Replicas,
			"mode":     "standalone",
		}, nil
	}
	reps := make([]map[string]any, 0, len(info.Cluster.Replicas))
	for _, r := range info.Cluster.Replicas {
		reps = append(reps, map[string]any{
			"name":    r.Name,
			"current": r.Current,
			"offline": r.Offline,
			"lag":     r.Lag,
		})
	}
	return map[string]any{
		"stream":              info.Config.Name,
		"cluster":             info.Cluster.Name,
		"leader":              info.Cluster.Leader,
		"configured_replicas": info.Config.Replicas,
		"replicas":            reps,
	}, nil
}

// IsPaused reports whether host may not act: it or the whole mesh is paused, or that cannot be ruled out.
// The error is set in the second case. An empty host asks for the whole mesh only.
func (c *Client) IsPaused(ctx context.Context, host string) (bool, string, error) {
	v, err := c.PauseView()
	if err != nil {
		return true, err.Error() + " (safe island)", err
	}
	paused, reason := v.Paused(host)
	return paused, reason, nil
}

// ControlUsable tells whether this process can use the files of the pause switch, also when nobody asks for a pause.
// What was damaged at the start stays unusable until the process starts again.
func (c *Client) ControlUsable() error {
	if c == nil {
		return errors.New("no connection")
	}
	if c.controlErr != nil {
		return c.controlErr
	}
	return control.Check(c.controlCfg)
}

// ControlMetrics reports whether the pause switch can be used. If not, the role may not act.
func ControlMetrics(role string, err error) string {
	ok := 1
	if err != nil {
		ok = 0
	}
	return fmt.Sprintf("# HELP rhizod_control_usable 0 if the files of the pause switch cannot be used, which stops all changes.\n# TYPE rhizod_control_usable gauge\nrhizod_control_usable{role=%q} %d\n", role, ok)
}

// PauseView reads and checks the pause switch.
func (c *Client) PauseView() (control.View, error) {
	if !c.Connected() {
		return control.View{}, errors.New("nats disconnected")
	}
	if c.controlErr != nil {
		return control.View{}, fmt.Errorf("pause switch: %w", c.controlErr)
	}
	if err := c.checkQuorum(); err != nil {
		return control.View{}, err
	}
	// The release first: a stop that is read after it cannot be missed.
	rel, _, err := c.ReadControl(control.KeyRelease)
	if err != nil {
		return control.View{}, err
	}
	stop, _, err := c.ReadControl(control.KeyStop)
	if err != nil {
		return control.View{}, err
	}
	v, err := c.control.Observe(rel, stop)
	if err != nil {
		return control.View{}, fmt.Errorf("pause switch: %w", err)
	}
	return v, nil
}

// MayAct is the last check before a side effect: the authority of this process, then the pause switch for every host involved.
func (c *Client) MayAct(ctx context.Context, op, resource string, hosts ...string) error {
	if !c.Gate().Allow(op, resource) {
		return fmt.Errorf("authority denied %s", op)
	}
	for _, h := range hosts {
		if paused, reason, _ := c.IsPaused(ctx, h); paused {
			return fmt.Errorf("%s not started, %s is paused: %s", op, h, reason)
		}
	}
	return nil
}

var pausePoll = 5 * time.Second

// UntilPaused gives a context that ends when host is paused, for work that can be broken off.
func (c *Client) UntilPaused(ctx context.Context, host string) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancelCause(ctx)
	go func() {
		t := time.NewTicker(pausePoll)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if paused, reason, _ := c.IsPaused(ctx, host); paused {
					cancel(fmt.Errorf("broken off, paused: %s", reason))
					return
				}
			}
		}
	}()
	return ctx, func() { cancel(context.Canceled) }
}

func (c *Client) ReadControl(key string) ([]byte, uint64, error) {
	return c.readLast(protocol.BucketState, key)
}

// readLast asks the leader of the bucket. A replica could be behind and miss a pause or an owner.
func (c *Client) readLast(bucket, key string) ([]byte, uint64, error) {
	m, err := c.js.GetLastMsg("KV_"+bucket, "$KV."+bucket+"."+key)
	if errors.Is(err, nats.ErrMsgNotFound) {
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, fmt.Errorf("read %s: %w", key, err)
	}
	if m.Header.Get("KV-Operation") != "" {
		return nil, m.Sequence, nil // deleted
	}
	return m.Data, m.Sequence, nil
}

// WriteControl replaces a record that is still at revision rev.
func (c *Client) WriteControl(key string, data []byte, rev uint64) error {
	_, err := c.state.Update(key, data, rev)
	return err
}

// checkQuorum verifies a replicated JetStream stream still has a live Raft leader and majority.
func (c *Client) checkQuorum() error {
	info, err := c.js.StreamInfo(protocol.StreamEvents)
	if err != nil {
		return fmt.Errorf("jetstream quorum check failed: %w", err)
	}
	if info.Cluster == nil || info.Config.Replicas < 2 {
		return nil // standalone mode
	}
	if info.Cluster.Leader == "" {
		return errors.New("no jetstream raft leader")
	}
	online := 1 // leader
	for _, r := range info.Cluster.Replicas {
		if !r.Offline {
			online++
		}
	}
	need := info.Config.Replicas/2 + 1
	if online < need {
		return fmt.Errorf("jetstream quorum lost (%d/%d online, need %d)", online, info.Config.Replicas, need)
	}
	return nil
}

// FullStrength fails if a broker is away or one of the copies of the common state is behind. Then no other broker may go.
func (c *Client) FullStrength() error {
	for _, name := range []string{protocol.StreamEvents, "KV_" + protocol.BucketState, "KV_" + protocol.BucketLeases} {
		info, err := c.js.StreamInfo(name)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		if info.Cluster == nil || info.Config.Replicas < 2 {
			continue
		}
		if info.Cluster.Leader == "" || len(info.Cluster.Replicas) < info.Config.Replicas-1 {
			return fmt.Errorf("%s: a broker is missing", name)
		}
		for _, r := range info.Cluster.Replicas {
			if r.Offline || !r.Current {
				return fmt.Errorf("%s: broker %s is away or behind", name, r.Name)
			}
		}
	}
	return nil
}

// Brokers names the brokers that hold a copy, for each stream of the common state. The names are those of the servers.
func (c *Client) Brokers() ([][]string, error) {
	if !c.Connected() {
		return nil, errors.New("nats disconnected")
	}
	var out [][]string
	for _, name := range []string{protocol.StreamEvents, "KV_" + protocol.BucketState, "KV_" + protocol.BucketLeases} {
		info, err := c.js.StreamInfo(name)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		if info.Cluster == nil || info.Config.Replicas < 2 {
			one := c.nc.ConnectedServerName()
			if info.Cluster != nil {
				one = info.Cluster.Leader
			}
			out = append(out, []string{one})
			continue
		}
		l := []string{info.Cluster.Leader}
		for _, r := range info.Cluster.Replicas {
			l = append(l, r.Name)
		}
		if info.Cluster.Leader == "" || len(l) < info.Config.Replicas {
			return nil, fmt.Errorf("%s: a broker is missing", name)
		}
		out = append(out, l)
	}
	return out, nil
}

// ReadLease and WriteLease are the lease.Store of the mesh.
func (c *Client) ReadLease(name string) ([]byte, uint64, error) {
	return c.readLast(protocol.BucketLeases, protocol.KeyLease(name))
}

func (c *Client) WriteLease(name string, data []byte, rev uint64) (uint64, error) {
	if !c.Gate().Allow("lease", name) {
		return 0, errors.New("authority denied lease")
	}
	if !c.Connected() {
		return 0, errors.New("nats disconnected")
	}
	rev, err := c.leases.Update(protocol.KeyLease(name), data, rev)
	if conflict(err) {
		err = lease.ErrConflict
	}
	return rev, err
}

func conflict(err error) bool {
	var api *nats.APIError
	return errors.As(err, &api) && api.ErrorCode == nats.JSErrCodeStreamWrongLastSequence
}

// SetInhibit stores an active lateral inhibition record in KV and broadcasts it on pubsub.
func (c *Client) SetInhibit(inh protocol.Inhibit) error {
	if !c.Gate().Allow("inhibit", inh.Upstream) {
		return errors.New("authority denied inhibit")
	}

	if !c.Connected() {
		return errors.New("nats disconnected")
	}
	if inh.Timestamp.IsZero() {
		inh.Timestamp = time.Now().UTC()
	}
	if inh.ExpiresAt.IsZero() {
		inh.ExpiresAt = inh.Timestamp.Add(time.Duration(inh.TTLSeconds) * time.Second)
	}
	data, err := redact.Default.Marshal("mesh", inh)
	if err != nil {
		return err
	}
	if _, err := c.leases.Put(protocol.KeyInhibit(inh.OwnerHost, inh.Upstream), data); err != nil {
		return fmt.Errorf("put inhibit kv: %w", err)
	}
	if err := c.nc.Publish(protocol.InhibitSubject(inh.OwnerHost, inh.Upstream), data); err != nil {
		return fmt.Errorf("publish inhibit: %w", err)
	}
	return c.nc.FlushTimeout(2 * time.Second)
}

// ClearInhibit ends the inhibition that incident has set. It leaves the one of a later incident alone.
func (c *Client) ClearInhibit(upstream, ownerHost, incident string) error {
	if !c.Gate().Allow("inhibit", upstream) {
		return errors.New("authority denied inhibit")
	}

	if !c.Connected() {
		return errors.New("nats disconnected")
	}
	key := protocol.KeyInhibit(ownerHost, upstream)
	data, rev, err := c.readLast(protocol.BucketLeases, key)
	if err != nil || data == nil {
		return err
	}
	var existing protocol.Inhibit
	if json.Unmarshal(data, &existing) == nil && existing.IncidentID != incident {
		return nil
	}
	if err := c.leases.Delete(key, nats.LastRevision(rev)); err != nil && !conflict(err) {
		return err
	}
	return nil
}

// BucketKeys lists the keys of a bucket that match filter ("hb.*"). Unlike KeyValue.Keys it creates no consumer: a
// consumer delivers to any subject its creator names, so no mesh identity may create one.
func BucketKeys(js nats.JetStreamContext, bucket, filter string) ([]string, error) {
	prefix := "$KV." + bucket + "."
	info, err := js.StreamInfo("KV_"+bucket, &nats.StreamInfoRequest{SubjectsFilter: prefix + filter})
	if err != nil {
		return nil, err
	}
	keys := make([]string, 0, len(info.State.Subjects))
	for s := range info.State.Subjects {
		keys = append(keys, strings.TrimPrefix(s, prefix))
	}
	sort.Strings(keys)
	return keys, nil
}

// ActiveInhibit checks whether any host holds an unexpired inhibition for upstream.
func (c *Client) ActiveInhibit(upstream string) (*protocol.Inhibit, bool, error) {
	inhs, err := c.inhibits("inhibit.*." + protocol.SanitizeToken(upstream))
	if err != nil || len(inhs) == 0 {
		return nil, false, err
	}
	return &inhs[0], true, nil
}

// ListInhibits returns all currently active inhibition beacons.
func (c *Client) ListInhibits() ([]protocol.Inhibit, error) { return c.inhibits("inhibit.>") }

// inhibits never deletes an expired record. The owner handles cleanup.
func (c *Client) inhibits(filter string) ([]protocol.Inhibit, error) {
	if !c.Connected() {
		return nil, errors.New("nats disconnected")
	}
	keys, err := BucketKeys(c.js, protocol.BucketLeases, filter)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	var out []protocol.Inhibit
	for _, k := range keys {
		entry, err := c.leases.Get(k)
		if errors.Is(err, nats.ErrKeyNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		var inh protocol.Inhibit
		if err := json.Unmarshal(entry.Value(), &inh); err != nil {
			return nil, fmt.Errorf("decode %s: %w", k, err)
		}
		// The broker guarantees who wrote the key, not what the record says.
		if now.Before(inh.ExpiresAt) && k == protocol.KeyInhibit(inh.OwnerHost, inh.Upstream) {
			out = append(out, inh)
		}
	}
	return out, nil
}

// PublishHeartbeat saves the node heartbeat to mesh_state KV and publishes it.
func (c *Client) PublishHeartbeat(hb protocol.Heartbeat) error {
	if !c.Connected() {
		return errors.New("nats disconnected")
	}
	if hb.Timestamp.IsZero() {
		hb.Timestamp = time.Now().UTC()
	}
	data, err := redact.Default.Marshal("mesh", hb)
	if err != nil {
		return err
	}
	_, _ = c.state.Put(protocol.KeyHeartbeat(hb.Host), data)
	return c.nc.Publish(protocol.HeartbeatSubject(hb.Host), data)
}

// ListHeartbeats returns the latest heartbeat for every registered node. With an error the list has those that could be
// read: enough to show, but whoever decides something must not take a host that is missing for one that does not exist.
func (c *Client) ListHeartbeats() ([]protocol.Heartbeat, error) {
	keys, err := BucketKeys(c.js, protocol.BucketState, "hb.*")
	if err != nil {
		return nil, err
	}
	var out []protocol.Heartbeat
	var unread []error
	for _, k := range keys {
		var data []byte
		if entry, err := c.state.Get(k); err == nil {
			data = entry.Value()
		} else if data, _, err = c.readLast(protocol.BucketState, k); err != nil { // that broker may be behind
			unread = append(unread, fmt.Errorf("read %s: %w", k, err))
			continue
		} else if data == nil {
			continue // deleted
		}
		var hb protocol.Heartbeat
		if err := json.Unmarshal(data, &hb); err != nil {
			unread = append(unread, fmt.Errorf("decode %s: %w", k, err))
		} else if k != protocol.KeyHeartbeat(hb.Host) {
			unread = append(unread, fmt.Errorf("%s has the heartbeat of %q", k, hb.Host))
		} else {
			out = append(out, hb)
		}
	}
	return out, errors.Join(unread...)
}

// PublishSymptom publishes a structured dependency/service symptom event.
func (c *Client) PublishSymptom(s protocol.Symptom) error {
	if !c.Connected() {
		return errors.New("nats disconnected")
	}
	if s.Timestamp.IsZero() {
		s.Timestamp = time.Now().UTC()
	}
	data, err := redact.Default.Marshal("mesh", s)
	if err != nil {
		return err
	}
	return c.nc.Publish(protocol.SymptomSubject(s.Host, s.Dependency), data)
}

// PublishRecovered announces recovery of an upstream dependency or local unit.
func (c *Client) PublishRecovered(r protocol.Recovered) error {
	if !c.Connected() {
		return errors.New("nats disconnected")
	}
	if r.Timestamp.IsZero() {
		r.Timestamp = time.Now().UTC()
	}
	data, err := redact.Default.Marshal("mesh", r)
	if err != nil {
		return err
	}
	return c.nc.Publish(protocol.RecoveredSubject(r.OwnerHost), data)
}

// PublishRecord returns nil when the brokers have stored r. They drop a second copy that comes within two minutes.
func (c *Client) PublishRecord(host string, r journal.Record) error {
	if !c.Connected() {
		return errors.New("nats disconnected")
	}
	data, err := redact.Default.Marshal("mesh", protocol.AuditEvent{Timestamp: r.Time, Host: host, Event: "action", Unit: r.Target, Action: r.Op,
		Result: r.Result, Detail: r.Detail, ActionID: r.ID, Resource: r.Resource, Epoch: r.Epoch, Purpose: r.Purpose})
	if err != nil {
		return err
	}
	_, err = c.js.Publish(protocol.AuditSubject(host), data, nats.MsgId(r.ID+"."+r.Result), nats.ExpectStream(protocol.StreamEvents))
	return err
}

// PublishAudit publishes a structured audit event to mesh.audit.<host>.
func (c *Client) PublishAudit(a protocol.AuditEvent) error {
	if !c.Connected() {
		return errors.New("nats disconnected")
	}
	if a.Timestamp.IsZero() {
		a.Timestamp = time.Now().UTC()
	}
	data, err := redact.Default.Marshal("mesh", a)
	if err != nil {
		return err
	}
	return c.nc.Publish(protocol.AuditSubject(a.Host), data)
}

// SubscribeAll subscribes to a subject pattern (e.g. "mesh.>").
func (c *Client) SubscribeAll(subject string, cb func(msg *nats.Msg)) (*nats.Subscription, error) {
	return c.nc.Subscribe(subject, cb)
}
