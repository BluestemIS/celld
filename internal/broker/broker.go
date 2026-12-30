package broker

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/BluestemIS/rhizod/internal/protocol"
	"github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
)

// Server wraps an embedded NATS JetStream server configured from a standard nats.conf file.
type Server struct {
	ns      *server.Server
	readyCh chan error
	cancel  context.CancelFunc
}

// Start loads configPath, starts a standalone (replicas=1) embedded NATS JetStream server,
// and waits for mesh streams and KV buckets to be bootstrapped.
func Start(configPath string) (*Server, error) {
	return StartWithReplicas(configPath, 1)
}

// StartWithReplicas starts an embedded NATS JetStream server with the requested replication factor.
// When replicas > 1, JetStream bootstrapping retries asynchronously so peers can start concurrently
// and elect a Raft meta-leader without deadlocking.
func StartWithReplicas(configPath string, replicas int) (*Server, error) {
	if replicas <= 0 {
		replicas = 1
	}
	opts, err := server.ProcessConfigFile(configPath)
	if err != nil {
		return nil, fmt.Errorf("process nats config %s: %w", configPath, err)
	}
	opts.NoSigs = true
	ns, err := server.NewServer(opts)
	if err != nil {
		return nil, fmt.Errorf("create nats server: %w", err)
	}
	ns.ConfigureLogger()
	go ns.Start()
	if !ns.ReadyForConnections(10 * time.Second) {
		ns.Shutdown()
		return nil, fmt.Errorf("nats server did not become ready within 10s")
	}

	ctx, cancel := context.WithCancel(context.Background())
	readyCh := make(chan error, 1)
	s := &Server{ns: ns, readyCh: readyCh, cancel: cancel}

	if replicas == 1 {
		if err := bootstrapJetStream(ns, opts, replicas); err != nil {
			cancel()
			ns.Shutdown()
			return nil, fmt.Errorf("bootstrap jetstream: %w", err)
		}
		readyCh <- nil
		close(readyCh)
	} else {
		go func() {
			defer close(readyCh)
			ticker := time.NewTicker(2 * time.Second)
			defer ticker.Stop()
			deadline := time.Now().Add(90 * time.Second)
			var lastErr error
			for {
				if err := bootstrapJetStream(ns, opts, replicas); err == nil {
					log.Printf("rhizod broker jetstream quorum ready (name=%s replicas=%d)", ns.Name(), replicas)
					readyCh <- nil
					return
				} else {
					lastErr = err
				}
				if time.Now().After(deadline) {
					log.Printf("rhizod broker jetstream bootstrap timed out: %v", lastErr)
					readyCh <- lastErr
					return
				}
				select {
				case <-ctx.Done():
					readyCh <- ctx.Err()
					return
				case <-ticker.C:
				}
			}
		}()
	}

	log.Printf("rhizod broker listening on %s (name=%s jetstream=%v replicas=%d)",
		ns.ClientURL(), ns.Name(), opts.JetStream, replicas)
	return s, nil
}

// WaitReady blocks until JetStream stream/KV bootstrapping finishes (or ctx expires).
func (s *Server) WaitReady(ctx context.Context) error {
	select {
	case err, ok := <-s.readyCh:
		if !ok {
			return nil
		}
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Name returns the server's configured name.
func (s *Server) Name() string { return s.ns.Name() }

// Reload applies a changed configuration file: identities, permissions and TLS certificates. Clients that are no longer
// allowed are disconnected.
func (s *Server) Reload() error { return s.ns.Reload() }

// ClientURL returns the listening client URL (useful in tests with random ports).
func (s *Server) ClientURL() string { return s.ns.ClientURL() }

// Shutdown gracefully stops the embedded server and background bootstrapper.
func (s *Server) Shutdown() {
	if s.cancel != nil {
		s.cancel()
	}
	if s.ns != nil {
		s.ns.Shutdown()
		s.ns.WaitForShutdown()
	}
}

// Run starts a standalone broker and blocks until ctx is cancelled.
func Run(ctx context.Context, configPath string) error {
	return RunWithReplicas(ctx, configPath, 1)
}

// RunWithReplicas starts a broker with the given replication factor and blocks until ctx is cancelled.
func RunWithReplicas(ctx context.Context, configPath string, replicas int) error {
	s, err := StartWithReplicas(configPath, replicas)
	if err != nil {
		return err
	}
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)
	for {
		select {
		case <-hup:
			if err := s.Reload(); err != nil {
				log.Printf("rhizod broker: reload failed, old configuration stays active: %v", err)
			} else {
				log.Printf("rhizod broker: configuration reloaded")
			}
		case <-ctx.Done():
			s.Shutdown()
			return nil
		}
	}
}

func bootstrapJetStream(ns *server.Server, opts *server.Options, replicas int) error {
	var nc *nats.Conn
	var err error
	if opts.TLSConfig != nil && len(opts.TLSConfig.Certificates) > 0 {
		serverName := "localhost"
		if len(opts.TLSConfig.Certificates[0].Certificate) > 0 {
			if leaf, perr := x509.ParseCertificate(opts.TLSConfig.Certificates[0].Certificate[0]); perr == nil {
				if len(leaf.DNSNames) > 0 {
					serverName = leaf.DNSNames[0]
				} else if leaf.Subject.CommonName != "" {
					serverName = leaf.Subject.CommonName
				}
			}
		}
		clientTLS := &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: opts.TLSConfig.Certificates,
			RootCAs:      opts.TLSConfig.ClientCAs,
			ServerName:   serverName,
		}
		nc, err = nats.Connect(ns.ClientURL(), nats.Secure(clientTLS), nats.Timeout(3*time.Second))
	} else {
		nc, err = nats.Connect("", nats.InProcessServer(ns))
	}
	if err != nil {
		return fmt.Errorf("bootstrap connect: %w", err)
	}
	defer nc.Close()

	js, err := nc.JetStream(nats.MaxWait(3 * time.Second))
	if err != nil {
		return fmt.Errorf("jetstream context: %w", err)
	}

	streams := []*nats.StreamConfig{
		{
			Name:     protocol.StreamEvents,
			Subjects: []string{"mesh.host.>", "mesh.symptoms.>", "mesh.inhibit.>", "mesh.audit.>"},
			Storage:  nats.FileStorage,
			Replicas: replicas,
			MaxAge:   7 * 24 * time.Hour,
			MaxBytes: 256 * 1024 * 1024,
		},
		{
			Name:     protocol.StreamProposals,
			Subjects: []string{"mesh.proposals.>"},
			Storage:  nats.FileStorage,
			Replicas: replicas,
			MaxAge:   14 * 24 * time.Hour,
			MaxBytes: 128 * 1024 * 1024,
		},
	}
	for _, sc := range streams {
		info, infoErr := js.StreamInfo(sc.Name)
		if infoErr == nil {
			if info.Config.Replicas < replicas {
				cfg := info.Config
				cfg.Replicas = replicas
				if _, err := js.UpdateStream(&cfg); err != nil {
					return fmt.Errorf("update stream %s replicas=%d: %w", sc.Name, replicas, err)
				}
			}
			continue
		}
		if _, err := js.AddStream(sc); err != nil {
			if _, checkErr := js.StreamInfo(sc.Name); checkErr != nil {
				return fmt.Errorf("add stream %s: %w", sc.Name, err)
			}
		}
	}

	buckets := []*nats.KeyValueConfig{
		{
			Bucket:   protocol.BucketLeases,
			Storage:  nats.FileStorage,
			Replicas: replicas,
			History:  1,
		},
		{
			Bucket:   protocol.BucketState,
			Storage:  nats.FileStorage,
			Replicas: replicas,
			History:  5,
		},
	}
	for _, bc := range buckets {
		if _, err := js.KeyValue(bc.Bucket); err == nil {
			kvStream := "KV_" + bc.Bucket
			if info, ierr := js.StreamInfo(kvStream); ierr == nil && info.Config.Replicas < replicas {
				cfg := info.Config
				cfg.Replicas = replicas
				if _, uerr := js.UpdateStream(&cfg); uerr != nil {
					return fmt.Errorf("update kv %s replicas=%d: %w", bc.Bucket, replicas, uerr)
				}
			}
			continue
		}
		if _, err := js.CreateKeyValue(bc); err != nil && !errors.Is(err, nats.ErrStreamNameAlreadyInUse) {
			if _, kvErr := js.KeyValue(bc.Bucket); kvErr != nil {
				return fmt.Errorf("create kv bucket %s: %w", bc.Bucket, err)
			}
		}
	}
	// A message with the header "Nats-Rollup: all" on any one key would erase the whole bucket, the pause switch included.
	for _, bc := range buckets {
		info, err := js.StreamInfo("KV_" + bc.Bucket)
		if err != nil {
			return fmt.Errorf("kv %s: %w", bc.Bucket, err)
		}
		if info.Config.AllowRollup {
			cfg := info.Config
			cfg.AllowRollup = false
			if _, err := js.UpdateStream(&cfg); err != nil {
				return fmt.Errorf("kv %s: forbid rollup: %w", bc.Bucket, err)
			}
		}
	}
	return nil
}
