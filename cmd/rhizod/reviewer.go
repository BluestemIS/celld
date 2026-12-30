package main

import (
	"context"
	"flag"
	"log"
	"os"
	"path/filepath"
	"time"

	"github.com/BluestemIS/rhizod/internal/durable"
	"github.com/BluestemIS/rhizod/internal/gitops"
	"github.com/BluestemIS/rhizod/internal/nervous"
	"github.com/BluestemIS/rhizod/internal/opik"
)

type reviewerConfig struct {
	Host        string              `yaml:"host"`
	Hypervisor  string              `yaml:"hypervisor"`
	NATS        nervous.Config      `yaml:"nats"`
	Opik        opik.Config         `yaml:"opik,omitempty"`
	MetricsFile string              `yaml:"metrics_file"`
	Review      gitops.ReviewConfig `yaml:"review"`
}

// cmdReviewer votes on the proposals of hosts on other hypervisors. It has an identity, a key and a process of its own:
// a proposal is text from another host, and nothing it says may reach the node or its executor.
func cmdReviewer(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("reviewer", flag.ExitOnError)
	cfgPath := fs.String("c", "/etc/rhizod/reviewer.yaml", "path to reviewer config")
	_ = fs.Parse(args)
	hideMemory()
	var cfg reviewerConfig
	gate, err := loadYAML(*cfgPath, "reviewer", &cfg)
	if err != nil {
		return err
	}
	cfg.NATS.Gate = gate
	if cfg.NATS.Name == "" {
		cfg.NATS.Name = "rhizod-reviewer-" + cfg.Host
	}
	nc, err := nervous.Connect(cfg.NATS)
	if err != nil {
		return err
	}
	defer nc.Close()
	oc, err := opik.New(cfg.Opik)
	if err != nil {
		log.Printf("rhizod reviewer: opik disabled: %v", err)
	}
	rev, err := gitops.NewReviewer(cfg.Host, cfg.Hypervisor, cfg.Review, nc, oc)
	if err != nil {
		return err
	}
	go writeMetrics(ctx, cfg.MetricsFile, gitops.ReviewerMetrics(cfg.Review, nc, rev))
	if rev == nil { // observe or shadow
		<-ctx.Done()
		return nil
	}
	return rev.Run(ctx)
}

// writeMetrics writes a Prometheus textfile now and every 30 seconds.
func writeMetrics(ctx context.Context, path string, text func() string) {
	if path == "" {
		return
	}
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		err := os.MkdirAll(filepath.Dir(path), 0o755)
		if err == nil {
			err = durable.Replace(path, []byte(text()), 0o644)
		}
		if err != nil {
			log.Printf("rhizod: metrics: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
