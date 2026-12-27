package main

import (
	"context"
	"errors"
	"flag"
	"log"

	"celld/internal/brain"
	"celld/internal/budget"
	"celld/internal/opik"
	"celld/internal/redact"
)

type aiConfig struct {
	Host        string       `yaml:"host"`
	AllowedUIDs []uint32     `yaml:"allowed_uids"` // the user of the cell
	BudgetFile  string       `yaml:"budget_file"`  // the service counts for itself, whatever the cell says
	MetricsFile string       `yaml:"metrics_file"`
	Opik        opik.Config  `yaml:"opik,omitempty"`
	Brain       brain.Config `yaml:"brain"` // socket: where it listens
}

// cmdAI runs the AI sessions of the cell on this host. It needs a user of its own, which has the key of the model
// provider and nothing else that is secret. It does not connect to the mesh: a pause ends the session at the cell.
func cmdAI(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("ai", flag.ExitOnError)
	cfgPath := fs.String("c", "/etc/celld/ai.yaml", "path to the config of the AI service")
	_ = fs.Parse(args)
	hideMemory()
	var cfg aiConfig
	gate, err := loadYAML(*cfgPath, "ai", &cfg)
	if err != nil {
		return err
	}
	if len(cfg.AllowedUIDs) == 0 || cfg.BudgetFile == "" {
		return errors.New("ai: allowed_uids and budget_file are needed")
	}
	socket := cfg.Brain.Socket
	if socket == "" {
		socket = brain.DefaultSocket
	}
	cfg.Brain.Socket = "" // the sessions run here
	cfg.Brain.Gate, cfg.Brain.Budget = gate, budget.Open(cfg.BudgetFile)
	oc, err := opik.New(cfg.Opik)
	if err != nil {
		log.Printf("celld ai: opik disabled: %v", err)
	}
	go writeMetrics(ctx, cfg.MetricsFile, func() string {
		return gate.Metrics() + cfg.Brain.Budget.Metrics(gate.Role()) + redact.Default.Metrics(gate.Role())
	})
	svc := brain.Service{Runner: brain.New(cfg.Brain, oc), Allowed: cfg.AllowedUIDs}
	return svc.Serve(ctx, socket)
}
