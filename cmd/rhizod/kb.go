package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/BluestemIS/rhizod/internal/authority"
	"github.com/BluestemIS/rhizod/internal/kb"
	"github.com/BluestemIS/rhizod/internal/memory"
	"github.com/BluestemIS/rhizod/internal/redact"
	"gopkg.in/yaml.v3"
)

type kbConfig struct {
	Memory memory.Config `yaml:"memory"`
}

func loadOptionalMarkers(cfgPath string) error {
	if cfgPath == "" {
		return nil
	}
	data, err := os.ReadFile(cfgPath)
	if err != nil {
		return err
	}
	var common struct {
		Redact struct {
			Markers []string `yaml:"markers"`
		} `yaml:"redact"`
	}
	if err := yaml.Unmarshal(data, &common); err != nil {
		return err
	}
	redact.Default.SetMarkers(common.Redact.Markers...)
	return nil
}

func cmdKB(ctx context.Context, args []string) error {
	if len(args) < 1 {
		return errors.New("usage: rhizod kb <validate|new|promote|sync|reindex|revoke|search> [flags]")
	}
	sub := args[0]
	rest := args[1:]

	switch sub {
	case "validate":
		fs := flag.NewFlagSet("kb validate", flag.ExitOnError)
		dir := fs.String("dir", "kb", "directory containing curated KB Markdown entries")
		cfgPath := fs.String("c", "", "optional config file to load redact.markers")
		_ = fs.Parse(rest)
		if err := loadOptionalMarkers(*cfgPath); err != nil {
			return err
		}
		issues, err := kb.Validate(*dir, redact.Default)
		if err != nil {
			return err
		}
		if len(issues) > 0 {
			for _, is := range issues {
				fmt.Fprintln(os.Stderr, is.Error())
			}
			return fmt.Errorf("kb validation failed with %d issue(s)", len(issues))
		}
		fmt.Printf("kb valid: %s\n", *dir)
		return nil

	case "new":
		fs := flag.NewFlagSet("kb new", flag.ExitOnError)
		dir := fs.String("dir", "kb", "directory containing curated KB Markdown entries")
		unit := fs.String("unit", "", "systemd unit or topic name (required)")
		title := fs.String("title", "", "entry title (required)")
		force := fs.Bool("force", false, "overwrite existing file")
		_ = fs.Parse(rest)
		out, err := kb.NewTemplate(*dir, *unit, *title, *force)
		if err != nil {
			return err
		}
		fmt.Printf("created draft KB entry: %s\n", out)
		return nil

	case "promote":
		fs := flag.NewFlagSet("kb promote", flag.ExitOnError)
		cfgPath := fs.String("c", "/etc/rhizod/steward.yaml", "path to config with memory.qdrant_url")
		dir := fs.String("dir", "kb", "directory containing curated KB Markdown entries")
		id := fs.String("id", "", "episodic antibody point ID to promote (required)")
		force := fs.Bool("force", false, "overwrite existing file")
		_ = fs.Parse(rest)
		if *id == "" {
			return errors.New("-id is required")
		}
		var cfg kbConfig
		if _, err := loadYAML(*cfgPath, "kb", &cfg); err != nil {
			return err
		}
		mc := memory.NewQdrantOnly(cfg.Memory)
		if mc == nil {
			return fmt.Errorf("memory.qdrant_url not configured in %s", *cfgPath)
		}
		out, err := kb.Promote(ctx, mc, redact.Default, *id, *dir, *force)
		if err != nil {
			return err
		}
		fmt.Printf("promoted antibody %s to draft: %s\n", *id, out)
		return nil

	case "sync", "reindex":
		fs := flag.NewFlagSet("kb "+sub, flag.ExitOnError)
		cfgPath := fs.String("c", "/etc/rhizod/steward.yaml", "path to config with memory settings")
		dir := fs.String("dir", "kb", "directory containing curated KB Markdown entries")
		_ = fs.Parse(rest)
		var cfg kbConfig
		gate, err := loadYAML(*cfgPath, "kb", &cfg)
		if err != nil {
			return err
		}
		if gate.Mode() != authority.Enforce {
			return fmt.Errorf("authority denied memory write in mode %s (need enforce)", gate.Mode())
		}
		cfg.Memory.Gate = gate
		mc := memory.New(cfg.Memory)
		if mc == nil {
			return fmt.Errorf("memory not enabled (qdrant_url/embed_url required) in %s", *cfgPath)
		}
		rep, err := kb.Sync(ctx, *dir, mc, redact.Default, sub == "reindex")
		if err != nil {
			return err
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(rep)

	case "revoke":
		fs := flag.NewFlagSet("kb revoke", flag.ExitOnError)
		cfgPath := fs.String("c", "/etc/rhizod/steward.yaml", "path to config with memory.qdrant_url")
		id := fs.String("id", "", "antibody point ID to revoke (required)")
		reason := fs.String("reason", "", "reason for revocation")
		_ = fs.Parse(rest)
		if *id == "" {
			return errors.New("-id is required")
		}
		var cfg kbConfig
		gate, err := loadYAML(*cfgPath, "kb", &cfg)
		if err != nil {
			return err
		}
		if gate.Mode() != authority.Enforce {
			return fmt.Errorf("authority denied memory write in mode %s (need enforce)", gate.Mode())
		}
		cfg.Memory.Gate = gate
		mc := memory.NewQdrantOnly(cfg.Memory)
		if mc == nil {
			return fmt.Errorf("memory.qdrant_url not configured in %s", *cfgPath)
		}
		if err := mc.Revoke(ctx, *id, *reason); err != nil {
			return err
		}
		fmt.Printf("revoked antibody %s\n", *id)
		return nil

	case "search":
		fs := flag.NewFlagSet("kb search", flag.ExitOnError)
		cfgPath := fs.String("c", "/etc/rhizod/steward.yaml", "path to config with memory settings")
		host := fs.String("host", "", "optional host filter")
		_ = fs.Parse(rest)
		query := strings.TrimSpace(strings.Join(fs.Args(), " "))
		if query == "" {
			return errors.New("search query is required")
		}
		var cfg kbConfig
		gate, err := loadYAML(*cfgPath, "kb", &cfg)
		if err != nil {
			return err
		}
		cfg.Memory.Gate = gate
		mc := memory.New(cfg.Memory)
		if mc == nil {
			return fmt.Errorf("memory not enabled in %s", *cfgPath)
		}
		rr, err := mc.RecallForHost(ctx, query, *host)
		if err != nil {
			return err
		}
		if len(rr.Remedies) == 0 && len(rr.Warnings) == 0 {
			fmt.Println("no matching knowledge base or episodic entries found")
			return nil
		}
		if len(rr.Remedies) > 0 {
			fmt.Println("Matches:")
			for _, h := range rr.Remedies {
				src := h.Antibody.Source
				if src == "" {
					src = "legacy"
				}
				title := h.Antibody.Title
				if title == "" {
					title = h.Antibody.RootCause
				}
				if title == "" {
					title = h.Antibody.ErrorSig
				}
				line := fmt.Sprintf("  [%.2f %s/%s] %s: %s", h.Score, src, h.Antibody.Status, h.Antibody.Unit, title)
				if h.Antibody.KBPath != "" {
					line += fmt.Sprintf(" (%s)", h.Antibody.KBPath)
				}
				fmt.Println(line)
				if h.Antibody.FixSummary != "" {
					fmt.Printf("      fix: %s\n", strings.ReplaceAll(strings.TrimSpace(h.Antibody.FixSummary), "\n", " "))
				}
			}
		}
		if len(rr.Warnings) > 0 {
			fmt.Println("Failed / relapsed attempts:")
			for _, h := range rr.Warnings {
				fmt.Printf("  [%.2f %s/%s] %s: %s\n", h.Score, h.Antibody.Outcome, h.Antibody.Status, h.Antibody.Unit, h.Antibody.ErrorSig)
			}
		}
		return nil

	default:
		return fmt.Errorf("unknown kb subcommand %q (want validate|new|promote|sync|reindex|revoke|search)", sub)
	}
}
