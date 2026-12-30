package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/BluestemIS/rhizod/internal/acl"
	"github.com/BluestemIS/rhizod/internal/ambassador"
	"github.com/BluestemIS/rhizod/internal/authority"
	"github.com/BluestemIS/rhizod/internal/brain"
	"github.com/BluestemIS/rhizod/internal/broker"
	"github.com/BluestemIS/rhizod/internal/budget"
	"github.com/BluestemIS/rhizod/internal/node"
	"github.com/BluestemIS/rhizod/internal/control"
	"github.com/BluestemIS/rhizod/internal/dashboard"
	"github.com/BluestemIS/rhizod/internal/envelope"
	"github.com/BluestemIS/rhizod/internal/executor"
	"github.com/BluestemIS/rhizod/internal/gitops"
	"github.com/BluestemIS/rhizod/internal/guard"
	"github.com/BluestemIS/rhizod/internal/memory"
	"github.com/BluestemIS/rhizod/internal/nervous"
	"github.com/BluestemIS/rhizod/internal/opik"
	"github.com/BluestemIS/rhizod/internal/perimeter"
	"github.com/BluestemIS/rhizod/internal/protocol"
	"github.com/BluestemIS/rhizod/internal/redact"
	"github.com/BluestemIS/rhizod/internal/selfcare"
	"github.com/BluestemIS/rhizod/internal/warden"
	"github.com/nats-io/nats.go"
	"gopkg.in/yaml.v3"
)

type clientConfig struct {
	Host string         `yaml:"host"`
	NATS nervous.Config `yaml:"nats"`
}

var errDisabled = fmt.Errorf("authority disabled")

func loadYAML(path, role string, out any) (*authority.Gate, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	mode, err := authority.Parse(data)
	if err != nil {
		return nil, err
	}
	if err = yaml.Unmarshal(data, out); err != nil {
		return nil, err
	}
	// Markers of `redact` hold for everything this process sends.
	var common struct {
		Redact struct {
			Markers []string `yaml:"markers"`
		} `yaml:"redact"`
	}
	if err = yaml.Unmarshal(data, &common); err != nil {
		return nil, err
	}
	redact.Default.SetMarkers(common.Redact.Markers...)
	g := authority.New(role, mode)
	log.Printf("rhizod role=%s authority=%s", role, mode)
	if mode == authority.Disabled {
		return nil, errDisabled
	}
	return g, nil
}

func loadClient(path string, out *clientConfig) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return yaml.Unmarshal(data, out)
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintf(os.Stderr, "usage: rhizod <capabilities|acl|broker|serve|ai|reviewer|execd|steward|warden|ambassador|perimeter|dashboard|converge|snapshot-req|recovery|guard|care|keygen|propose|recall|status|pause|unpause|control|watch> [flags]\n")
		os.Exit(2)
	}
	cmd := os.Args[1]
	args := os.Args[2:]
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	var err error
	switch cmd {
	case "capabilities":
		err = json.NewEncoder(os.Stdout).Encode(map[string]any{"authority_version": 1, "modes": authority.Modes()})
	case "acl":
		err = cmdACL(args)
	case "broker":
		err = cmdBroker(ctx, args)
	case "serve":
		err = cmdServe(ctx, args)
	case "ai":
		err = cmdAI(ctx, args)
	case "reviewer":
		err = cmdReviewer(ctx, args)
	case "execd":
		err = cmdExecd(ctx, args)
	case "steward":
		err = cmdSteward(ctx, args)
	case "warden":
		err = cmdWarden(ctx, args)
	case "ambassador":
		err = cmdAmbassador(ctx, args)
	case "perimeter":
		err = cmdPerimeter(ctx, args)
	case "dashboard":
		err = cmdDashboard(ctx, args)
	case "converge":
		err = cmdConverge(ctx, args)
	case "recovery":
		err = cmdRecovery(os.Args[2:])
	case "snapshot-req":
		err = cmdSnapshotReq(ctx, args)
	case "guard":
		os.Exit(cmdGuard(args))
	case "session": // started by the AI service, for one AI session
		err = brain.Session(ctx, os.Stdin, os.Stdout)
	case "care":
		err = cmdCare(args)
	case "keygen":
		err = cmdKeygen(args)
	case "propose":
		err = cmdPropose(ctx, args)
	case "recall":
		err = cmdRecall(ctx, args)
	case "status":
		err = cmdStatus(ctx, args)
	case "pause":
		err = cmdPause(args)
	case "unpause":
		err = cmdUnpause(args)
	case "control":
		err = cmdControl(args)
	case "watch":
		err = cmdWatch(ctx, args)
	default:
		err = fmt.Errorf("unknown subcommand %q", cmd)
	}
	// Stay quiescent even under a service manager with Restart=always.
	if err == errDisabled {
		switch cmd {
		case "serve", "ai", "reviewer", "execd", "warden", "steward", "ambassador", "dashboard":
			<-ctx.Done()
			return
		}
	}
	if err != nil {
		log.Fatalf("rhizod %s: %v", cmd, err)
	}
}

// cmdCare shows what this host would do about its own updates. It reads files only.
func cmdCare(args []string) error {
	fs := flag.NewFlagSet("care", flag.ExitOnError)
	cfgPath := fs.String("c", "/etc/rhizod/rhizod.yaml", "path to the node or warden config")
	before := fs.String("before", "", "replay: package scan from before a window")
	after := fs.String("after", "", "replay: package scan from after it")
	never := fs.Bool("never-restart", false, "replay: host is never restarted automatically")
	settled := fs.String("settled", "", "after the own update or restart went wrong: what you did. Until then a hypervisor does nothing by itself, and the group of a guest waits")
	_ = fs.Parse(args)
	if *before != "" {
		b, err := selfcare.ReadScan(*before)
		if err != nil {
			return err
		}
		a, err := selfcare.ReadScan(*after)
		if err != nil {
			return err
		}
		out, err := selfcare.Replay(selfcare.Config{NeverRestart: *never}, b, a)
		fmt.Print(out)
		return err
	}
	var cfg struct {
		SelfCare selfcare.Config `yaml:"self_care"`
	}
	data, err := os.ReadFile(*cfgPath)
	if err != nil {
		return err
	}
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return err
	}
	if *settled != "" {
		return cfg.SelfCare.Settle(*settled)
	}
	fmt.Print(selfcare.New(cfg.SelfCare, nil).Text())
	return nil
}

// cmdACL prints the accounts section for the brokers' nats.conf.
func cmdACL(args []string) error {
	fs := flag.NewFlagSet("acl", flag.ExitOnError)
	cfgPath := fs.String("c", "/etc/rhizod/identities.yaml", "path to the identity list")
	_ = fs.Parse(args)
	c, err := acl.Load(*cfgPath)
	if err != nil {
		return err
	}
	out, err := c.Render()
	if err != nil {
		return err
	}
	fmt.Print(out)
	return nil
}

func cmdBroker(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("broker", flag.ExitOnError)
	cfgPath := fs.String("c", "/etc/rhizod/nats.conf", "path to nats server config")
	replicas := fs.Int("replicas", 1, "JetStream replication factor (1=standalone, 3=quorum)")
	_ = fs.Parse(args)
	return broker.RunWithReplicas(ctx, *cfgPath, *replicas)
}

func cmdServe(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	cfgPath := fs.String("c", "/etc/rhizod/rhizod.yaml", "path to rhizod config")
	_ = fs.Parse(args)
	hideMemory()
	var cfg node.Config
	gate, err := loadYAML(*cfgPath, "serve", &cfg)
	if err != nil {
		return err
	}
	cfg.NATS.Gate = gate
	nc, err := nervous.Connect(cfg.NATS)
	if err != nil {
		return err
	}
	defer nc.Close()
	c := node.New(cfg, nc, nil, nil)
	log.Printf("rhizod serving host=%s hypervisor=%s units=%d deps=%d", cfg.Host, cfg.Hypervisor, len(cfg.Units), len(cfg.Dependencies))
	return c.Run(ctx)
}

type stringSlice []string

func (s *stringSlice) String() string     { return strings.Join(*s, ",") }
func (s *stringSlice) Set(v string) error { *s = append(*s, v); return nil }

func cmdGuard(args []string) int {
	fs := flag.NewFlagSet("guard", flag.ExitOnError)
	mode := fs.String("mode", "agent", "guard mode: agent, chat or session")
	dir := fs.String("dir", "", "directory of the session in mode session")
	repo := fs.String("repo", "", "repository root path (required in the modes agent and chat)")
	var allowWrites, protect stringSlice
	fs.Var(&allowWrites, "allow-write", "directory allowed for writes (repeatable)")
	fs.Var(&protect, "protect", "path in the repository that agents never write, besides the built-in ones (repeatable)")
	_ = fs.Parse(args)
	if *repo == "" && *mode != "session" {
		fmt.Fprintln(os.Stderr, "rhizod guard: --repo is required")
		return 2
	}
	if err := guard.Protect(protect...); err != nil {
		fmt.Fprintf(os.Stderr, "rhizod guard: %v\n", err)
		return 2
	}

	raw, err := io.ReadAll(os.Stdin)
	if err != nil {
		fmt.Fprintf(os.Stderr, "rhizod guard: read stdin failed: %v\n", err)
		return 2
	}
	var payload struct {
		ToolName  string         `json:"tool_name"`
		ToolInput map[string]any `json:"tool_input"`
		CWD       string         `json:"cwd"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		fmt.Fprintf(os.Stderr, "rhizod guard: invalid json: %v\n", err)
		return 2
	}
	cwd := payload.CWD
	if cwd == "" {
		cwd = *repo
	}
	if *mode == "session" {
		_ = json.NewEncoder(os.Stdout).Encode(guard.EvaluateSession(payload.ToolName, payload.ToolInput, cwd, *dir))
		return 0
	}
	dec := guard.EvaluateToolPayload(payload.ToolName, payload.ToolInput, cwd, *repo, *mode, allowWrites...)
	if dec.Decision == "block" {
		b, _ := json.Marshal(dec)
		fmt.Println(string(b))
	}
	return 0
}

func cmdStatus(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	cfgPath := fs.String("c", "/etc/rhizod/client.yaml", "path to client config")
	_ = fs.Parse(args)
	var cfg clientConfig
	if err := loadClient(*cfgPath, &cfg); err != nil {
		return err
	}
	nc, err := nervous.Connect(cfg.NATS)
	if err != nil {
		return err
	}
	defer nc.Close()
	paused, reason, err := nc.IsPaused(ctx, cfg.Host)
	hbs, hbErr := nc.ListHeartbeats()
	sort.Slice(hbs, func(i, j int) bool { return hbs[i].Host < hbs[j].Host })
	inhs, _ := nc.ListInhibits()
	jsStatus, jsErr := nc.ClusterStatus()
	out := map[string]any{
		"paused":      paused,
		"pause_note":  reason,
		"pause_error": fmt.Sprint(err),
		"jetstream":   jsStatus,
		"nodes":       hbs,
		"inhibits":    inhs,
	}
	if err == nil {
		delete(out, "pause_error")
	}
	if v, verr := nc.PauseView(); verr == nil {
		out["pause_switch"] = map[string]any{"release": v.Gen, "stop": v.Seq, "paused": v.Stops}
	}
	if jsErr != nil {
		out["jetstream_error"] = jsErr.Error()
	}
	if hbErr != nil {
		out["nodes_error"] = hbErr.Error() // "nodes" has the others
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}

func cmdPause(args []string) error {
	fs := flag.NewFlagSet("pause", flag.ExitOnError)
	cfgPath := fs.String("c", "/etc/rhizod/client.yaml", "path to client config")
	host := fs.String("host", "", "pause this host only (default: the whole mesh)")
	keyPath := fs.String("key", "/etc/rhizod/keys/stop.key", "stop key")
	_ = fs.Parse(args)
	reason := strings.Join(fs.Args(), " ")
	if reason == "" {
		reason = "paused via rhizod cli"
	}
	var cfg clientConfig
	if err := loadClient(*cfgPath, &cfg); err != nil {
		return err
	}
	key, err := control.LoadStopKey(*keyPath)
	if err != nil {
		return err
	}
	keys, err := control.LoadKeys(cfg.NATS.Control.WithDefaults().KeysFile)
	if err != nil {
		return err
	}
	nc, err := nervous.Connect(cfg.NATS)
	if err != nil {
		return err
	}
	defer nc.Close()
	if *host != "" {
		known := false
		hbs, _ := nc.ListHeartbeats()
		for _, h := range hbs {
			known = known || h.Host == *host
		}
		if !known {
			fmt.Fprintf(os.Stderr, "warning: no host %q reports to the mesh. Check the name.\n", *host)
		}
	}
	seq, err := control.Pause(nc, keys, key, scopeOf(*host), reason, cfg.Host)
	if err != nil {
		return err
	}
	fmt.Printf("paused %s (stop %d: %s)\n", scopeName(scopeOf(*host)), seq, reason)
	return nil
}

func scopeOf(host string) string {
	if host == "" {
		return control.All
	}
	return host
}

func scopeName(scope string) string {
	if scope == control.All {
		return "the whole mesh"
	}
	return scope
}

func printStops(title string, v control.View) {
	fmt.Println(title)
	if len(v.Stops) == 0 {
		fmt.Println("  nothing")
	}
	for _, scope := range v.Scopes() {
		s := v.Stops[scope]
		fmt.Printf("  %s: %q by %s, %s\n", scopeName(scope), s.Reason, s.By, s.At.Local().Format(time.DateTime))
	}
}

// askPassphrase reads from the terminal and not from the input, so that no script answers by accident.
func askPassphrase(prompt string) (string, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return "", fmt.Errorf("the passphrase is asked on a terminal: %w", err)
	}
	defer tty.Close()
	stty := func(arg string) error {
		cmd := exec.Command("stty", arg)
		cmd.Stdin = tty
		return cmd.Run()
	}
	if err := stty("-echo"); err != nil {
		return "", err
	}
	restore := make(chan os.Signal, 1)
	signal.Notify(restore, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(restore)
	defer stty("echo")
	fmt.Fprint(tty, prompt)
	type answer struct {
		line string
		err  error
	}
	got := make(chan answer, 1)
	go func() {
		line, err := bufio.NewReader(tty).ReadString('\n')
		got <- answer{strings.TrimRight(line, "\r\n"), err}
	}()
	select {
	case a := <-got:
		fmt.Fprintln(tty)
		return a.line, a.err
	case <-restore:
		fmt.Fprintln(tty)
		return "", errors.New("interrupted")
	}
}

func cmdUnpause(args []string) error {
	fs := flag.NewFlagSet("unpause", flag.ExitOnError)
	cfgPath := fs.String("c", "/etc/rhizod/client.yaml", "path to client config")
	host := fs.String("host", "", "release this host only (default: the pause of the whole mesh)")
	keyPath := fs.String("key", "/etc/rhizod/keys/release.key", "encrypted release key")
	_ = fs.Parse(args)
	var cfg clientConfig
	if err := loadClient(*cfgPath, &cfg); err != nil {
		return err
	}
	mem, err := control.NewMemory(cfg.NATS.Control)
	if err != nil {
		return err
	}
	nc, err := nervous.Connect(cfg.NATS)
	if err != nil {
		return err
	}
	defer nc.Close()
	plan, err := control.PlanRelease(nc, mem, scopeOf(*host), strings.Join(fs.Args(), " "), cfg.Host)
	if err != nil {
		return err
	}
	printStops("Paused now:", plan.Before)
	printStops("Still paused after this release:", plan.After)
	pass, err := askPassphrase("Passphrase of the release key: ")
	if err != nil {
		return err
	}
	key, err := control.LoadReleaseKey(*keyPath, pass)
	if err != nil {
		return err
	}
	if err := plan.Commit(nc, mem, key); err != nil {
		return err
	}
	v, err := nc.PauseView()
	if err != nil {
		return err
	}
	fmt.Printf("released %s (release %d)\n", scopeName(scopeOf(*host)), plan.After.Gen)
	if extra := len(v.Stops) - len(plan.After.Stops); extra > 0 {
		printStops("A new stop came in the meantime. Paused now:", v)
	}
	return nil
}

// cmdControl creates the keys and records of the pause switch.
func cmdControl(args []string) error {
	if len(args) == 0 || args[0] != "keygen" && args[0] != "init" {
		return errors.New("usage: rhizod control keygen|init")
	}
	fs := flag.NewFlagSet("control "+args[0], flag.ExitOnError)
	cfgPath := fs.String("c", "/etc/rhizod/client.yaml", "init: path to client config")
	dir := fs.String("dir", "/etc/rhizod/keys", "keygen: new files go here")
	keyPath := fs.String("key", "/etc/rhizod/keys/release.key", "init: encrypted release key")
	above := fs.Uint64("above", 0, "init: highest number that any host reports to have seen")
	_ = fs.Parse(args[1:])
	if args[0] == "keygen" {
		pass, err := askPassphrase("New passphrase of the release key: ")
		if err != nil {
			return err
		}
		again, err := askPassphrase("Again: ")
		if err != nil {
			return err
		}
		if pass != again {
			return errors.New("the two passphrases differ")
		}
		if err := control.CreateKeys(*dir, pass); err != nil {
			return err
		}
		fmt.Printf("wrote stop.key, release.key and control_keys.yaml to %s. Give control_keys.yaml to every host.\n", *dir)
		return nil
	}
	var cfg clientConfig
	if err := loadClient(*cfgPath, &cfg); err != nil {
		return err
	}
	mem, err := control.NewMemory(cfg.NATS.Control)
	if err != nil {
		return err
	}
	pass, err := askPassphrase("Passphrase of the release key: ")
	if err != nil {
		return err
	}
	key, err := control.LoadReleaseKey(*keyPath, pass)
	if err != nil {
		return err
	}
	nc, err := nervous.Connect(cfg.NATS)
	if err != nil {
		return err
	}
	defer nc.Close()
	v, err := control.Init(nc, mem, key, *above, cfg.Host)
	if err != nil {
		return err
	}
	fmt.Printf("pause switch set up (release %d, stop %d)\n", v.Gen, v.Seq)
	printStops("Paused:", v)
	return nil
}

func cmdWatch(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("watch", flag.ExitOnError)
	cfgPath := fs.String("c", "/etc/rhizod/client.yaml", "path to client config")
	subject := fs.String("s", "mesh.>", "subject pattern")
	_ = fs.Parse(args)
	var cfg clientConfig
	if err := loadClient(*cfgPath, &cfg); err != nil {
		return err
	}
	nc, err := nervous.Connect(cfg.NATS)
	if err != nil {
		return err
	}
	defer nc.Close()
	sub, err := nc.SubscribeAll(*subject, func(m *nats.Msg) {
		fmt.Printf("[%s] %s %s\n", time.Now().Format(time.RFC3339), m.Subject, string(m.Data))
	})
	if err != nil {
		return err
	}
	defer func() { _ = sub.Unsubscribe() }()
	<-ctx.Done()
	return nil
}

func cmdKeygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	out := fs.String("o", "/etc/rhizod/keys/ed25519.key", "output private key path")
	_ = fs.Parse(args)
	pub, err := gitops.GenerateKeypair(*out)
	if err != nil {
		return err
	}
	fmt.Println(pub)
	return nil
}

func cmdSteward(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("steward", flag.ExitOnError)
	cfgPath := fs.String("c", "/etc/rhizod/steward.yaml", "path to steward config")
	_ = fs.Parse(args)
	var cfg gitops.StewardConfig
	gate, err := loadYAML(*cfgPath, "steward", &cfg)
	if err != nil {
		return err
	}
	cfg.NATS.Gate = gate
	nc, err := nervous.Connect(cfg.NATS)
	if err != nil {
		return err
	}
	defer nc.Close()
	oc, err := opik.New(cfg.Opik)
	if err != nil {
		log.Printf("rhizod steward: opik disabled: %v", err)
	}
	st, err := gitops.NewSteward(cfg, nc, oc)
	if err != nil {
		return err
	}
	go writeMetrics(ctx, cfg.MetricsFile, st.Metrics)
	return st.Run(ctx)
}

// answerGuard checks answers for one command. They come on a subject that is new for each call,
// so nothing has to be remembered after it.
func answerGuard(cfg node.Config) (*envelope.Guard, error) {
	trust, err := gitops.LoadTrustStore(cfg.GitOps.TrustedKeysFile)
	if err != nil {
		return nil, err
	}
	return envelope.NewGuard("cli", "", trust)
}

func cmdPropose(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("propose", flag.ExitOnError)
	cfgPath := fs.String("c", "/etc/rhizod/rhizod.yaml", "path to rhizod config")
	file := fs.String("file", "", "repo-relative file path")
	oldText := fs.String("old", "", "previous file content")
	newText := fs.String("new", "", "new file content")
	summary := fs.String("summary", "manual proposal", "symptom summary")
	incID := fs.String("incident", "", "incident UUIDv7 (optional)")
	_ = fs.Parse(args)
	if *file == "" {
		return fmt.Errorf("--file is required")
	}
	var cfg node.Config
	gate, err := loadYAML(*cfgPath, "propose", &cfg)
	if err != nil {
		return err
	}
	cfg.NATS.Gate = gate
	if !gate.Allow("propose", cfg.Host) {
		return fmt.Errorf("authority denied propose")
	}
	priv, err := gitops.LoadPrivateKey(cfg.GitOps.KeyFile)
	if err != nil {
		return err
	}
	diff, err := gitops.BuildUnifiedDiff(*file, *oldText, *newText)
	if err != nil {
		return err
	}
	if diff == "" {
		return fmt.Errorf("no diff generated")
	}
	nc, err := nervous.Connect(cfg.NATS)
	if err != nil {
		return err
	}
	defer nc.Close()
	inc := *incID
	if inc == "" {
		inc = protocol.NewIncidentID()
	}
	p := gitops.Proposal{
		ProposalID:     protocol.NewIncidentID(),
		IncidentID:     inc,
		Host:           cfg.Host,
		Hypervisor:     cfg.Hypervisor,
		Files:          []string{*file},
		Diff:           diff,
		BaseSHA256:     map[string]string{*file: gitops.ContentHash(*oldText)},
		SymptomSummary: *summary,
		Timestamp:      time.Now().UTC(),
	}
	p.ProposerSig = gitops.SignCanonical(priv, p.CanonicalBytes())
	guard, err := answerGuard(cfg)
	if err != nil {
		return err
	}

	resCh := make(chan []byte, 1)
	sub, err := nc.SubscribeAll(gitops.ResultSubject(p.ProposalID), func(m *nats.Msg) {
		if _, _, err := envelope.Receive[gitops.ProposalResult](guard, envelope.Result, m); err != nil {
			log.Printf("rhizod propose: %v", err)
			return
		}
		select {
		case resCh <- m.Data:
		default:
		}
	})
	if err != nil {
		return err
	}
	defer func() { _ = sub.Unsubscribe() }()
	_ = nc.Conn().FlushTimeout(2 * time.Second)

	if !gate.Allow("propose", cfg.Host) {
		return fmt.Errorf("authority denied propose")
	}
	if err := envelope.NewSigner(cfg.Host, envelope.Node, priv).Publish(nc.Conn(), envelope.Proposal, gitops.SubmitSubject(cfg.Host), p); err != nil {
		return err
	}

	select {
	case out := <-resCh:
		fmt.Println(string(out))
	case <-time.After(30 * time.Second):
		return fmt.Errorf("timed out waiting for proposal result")
	case <-ctx.Done():
	}
	return nil
}

func cmdRecall(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("recall", flag.ExitOnError)
	cfgPath := fs.String("c", "/etc/rhizod/rhizod.yaml", "path to rhizod config")
	_ = fs.Parse(args)
	query := strings.Join(fs.Args(), " ")
	var cfg node.Config
	gate, err := loadYAML(*cfgPath, "recall", &cfg)
	if err != nil {
		return err
	}
	cfg.Memory.Gate = gate
	mc := memory.New(cfg.Memory)
	if mc == nil {
		return fmt.Errorf("memory not enabled in %s", *cfgPath)
	}
	hits, err := mc.Recall(ctx, query)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(hits)
}

func cmdWarden(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("warden", flag.ExitOnError)
	cfgPath := fs.String("c", "/etc/rhizod/warden.yaml", "path to warden config")
	_ = fs.Parse(args)
	var cfg warden.Config
	gate, err := loadYAML(*cfgPath, "warden", &cfg)
	if err != nil {
		return err
	}
	cfg.NATS.Gate = gate
	nc, err := nervous.Connect(cfg.NATS)
	if err != nil {
		return err
	}
	defer nc.Close()
	oc, err := opik.New(cfg.Opik)
	if err != nil {
		log.Printf("rhizod warden: opik disabled: %v", err)
	}
	w, err := warden.New(cfg, nc, oc, nil)
	if err != nil {
		return err
	}
	log.Printf("rhizod warden starting host=%s oci_apps=%d allowlist=%v",
		cfg.Host, len(cfg.OCIApps), cfg.RollbackAllowlist)
	return w.Run(ctx)
}

func cmdAmbassador(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("ambassador", flag.ExitOnError)
	cfgPath := fs.String("c", "/etc/rhizod/ambassador.yaml", "path to ambassador config")
	_ = fs.Parse(args)
	var cfg ambassador.Config
	gate, err := loadYAML(*cfgPath, "ambassador", &cfg)
	if err != nil {
		return err
	}
	cfg.NATS.Gate = gate
	nc, err := nervous.Connect(cfg.NATS)
	if err != nil {
		return err
	}
	defer nc.Close()
	amb := ambassador.New(cfg, nc)
	return amb.Run(ctx)
}

func cmdPerimeter(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("perimeter", flag.ExitOnError)
	cfgPath := fs.String("c", "/usr/local/etc/rhizod/perimeter.yaml", "path to perimeter sensor config")
	once := fs.Bool("once", false, "run one read-only poll cycle, print JSON, and exit")
	_ = fs.Parse(args)
	var cfg perimeter.Config
	gate, err := loadYAML(*cfgPath, "perimeter", &cfg)
	if err == errDisabled && !*once {
		<-ctx.Done()
		return nil
	}
	if err != nil {
		return err
	}
	cfg.NATS.Gate = gate
	nc, err := nervous.Connect(cfg.NATS)
	if err != nil {
		return err
	}
	defer nc.Close()
	s := perimeter.New(cfg, nc, nil)
	if *once {
		snap := s.PollOnce(ctx)
		_ = nc.Conn().FlushTimeout(2 * time.Second)
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(snap)
	}
	return s.Run(ctx)
}

func cmdDashboard(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("dashboard", flag.ExitOnError)
	cfgPath := fs.String("c", "", "optional path to dashboard YAML config")
	_ = fs.Parse(args)
	var cfg dashboard.Config
	if *cfgPath != "" {
		if _, err := loadYAML(*cfgPath, "dashboard", &cfg); err != nil {
			return err
		}
	}
	cfg.ApplyEnv()
	cfg.ApplyDefaults()
	srv := dashboard.New(cfg)
	return srv.Run(ctx)
}

func cmdConverge(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("converge", flag.ExitOnError)
	cfgPath := fs.String("c", "/etc/rhizod/rhizod.yaml", "path to rhizod config")
	_ = fs.Parse(args)
	var cfg node.Config
	gate, err := loadYAML(*cfgPath, "converge", &cfg)
	if err != nil {
		return err
	}
	cfg.NATS.Gate = gate
	if !gate.Allow("converge", cfg.Host) {
		return fmt.Errorf("authority denied converge")
	}
	if !cfg.GitOps.PullEnabled {
		return fmt.Errorf("gitops.pull_enabled is false in %s", *cfgPath)
	}
	priv, err := gitops.LoadPrivateKey(cfg.GitOps.KeyFile)
	if err != nil {
		return err
	}
	guard, err := answerGuard(cfg)
	if err != nil {
		return err
	}
	nc, err := nervous.Connect(cfg.NATS)
	if err != nil {
		return err
	}
	defer nc.Close()
	conv := gitops.NewConverger(cfg.Host, gitops.PullConfig{
		Enabled:      cfg.GitOps.PullEnabled,
		IntervalSec:  cfg.GitOps.PullIntervalSec,
		GateHost:     cfg.GitOps.GateHost,
		ManagedFiles: cfg.GitOps.ManagedFiles,
	}, nc, envelope.NewSigner(cfg.Host, envelope.Node, priv), guard, executor.NewClient(cfg.ExecutorSocket))
	changed, sha, err := conv.ConvergeOnce(ctx)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(map[string]any{
		"host":       cfg.Host,
		"commit_sha": sha,
		"changed":    changed,
	})
}

// cmdRecovery shows what this hypervisor owes its guests. It works without the mesh and beside a running Warden.
func cmdRecovery(args []string) error {
	fs := flag.NewFlagSet("recovery", flag.ExitOnError)
	dir := fs.String("dir", "/var/lib/rhizod/fence", "directory with the recoveries")
	resolve := fs.String("resolve", "", "close the frozen recovery of this guest, after you have brought the guest into order")
	_ = fs.Parse(args)
	if *resolve != "" {
		why := strings.TrimSpace(strings.Join(fs.Args(), " "))
		if why == "" {
			return errors.New("say what you found and did: rhizod recovery -resolve <guest> \"text\"")
		}
		if _, err := warden.Resolve(*dir, *resolve, why); err != nil {
			return err
		}
		fmt.Printf("closed the recovery of %s\n", *resolve)
		return nil
	}
	if _, err := os.ReadDir(*dir); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err // not "none" for somebody who may not look
	}
	list := warden.ListRecoveries(*dir)
	if len(list) == 0 {
		fmt.Println("no open recovery")
	}
	for _, r := range list {
		fmt.Printf("%s: %s %s, snapshot %s, request %s\n", r.Instance, r.State, r.Step, r.Snapshot, r.RequestID)
		for _, e := range r.History {
			fmt.Printf("  %s  %-10s %s\n", e.Time.Local().Format("2006-01-02 15:04:05"), e.State, e.Why)
		}
	}
	return nil
}

func cmdSnapshotReq(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("snapshot-req", flag.ExitOnError)
	cfgPath := fs.String("c", "/etc/rhizod/rhizod.yaml", "path to rhizod config")
	hv := fs.String("hv", "", "target hypervisor warden host (required)")
	instance := fs.String("instance", "", "target instance name (defaults to config host)")
	reason := fs.String("reason", "manual snapshot request", "reason for snapshot")
	rollbackSec := fs.Int("rollback-sec", 60, "rollback deadline in seconds")
	incID := fs.String("incident", "", "incident UUIDv7 (optional)")
	verify := fs.Bool("verify", false, "send signed BootVerified{healthy:true} after grant")
	verifyDelay := fs.Int("verify-delay", 2, "seconds to wait before sending BootVerified")
	timeoutSec := fs.Int("timeout", 30, "seconds to wait for SnapshotGrant reply")
	_ = fs.Parse(args)
	if *hv == "" {
		return fmt.Errorf("--hv is required")
	}

	var cfg node.Config
	gate, err := loadYAML(*cfgPath, "snapshot-req", &cfg)
	if err != nil {
		return err
	}
	cfg.NATS.Gate = gate
	if !gate.Allow("request", cfg.Host) {
		return fmt.Errorf("authority denied request")
	}
	inst := *instance
	if inst == "" {
		inst = cfg.Host
	}
	priv, err := gitops.LoadPrivateKey(cfg.GitOps.KeyFile)
	if err != nil {
		return err
	}
	sign := envelope.NewSigner(cfg.Host, envelope.Node, priv)
	guard, err := answerGuard(cfg)
	if err != nil {
		return err
	}
	nc, err := nervous.Connect(cfg.NATS)
	if err != nil {
		return err
	}
	defer nc.Close()

	inc := *incID
	if inc == "" {
		inc = protocol.NewIncidentID()
	}
	oc, oerr := opik.New(cfg.Opik)
	if oerr != nil {
		log.Printf("rhizod snapshot-req: opik disabled: %v", oerr)
	}
	if oc != nil {
		now := time.Now().UTC()
		oc.CreateTrace(ctx, opik.Trace{
			ID:        inc,
			Name:      "warden_snapshot_request",
			StartTime: now,
			Input: map[string]any{
				"host":         cfg.Host,
				"hypervisor":   *hv,
				"instance":     inst,
				"reason":       *reason,
				"rollback_sec": *rollbackSec,
			},
			Tags: []string{"rhizod", "warden", "snapshot"},
		})
	}

	reqID := protocol.NewIncidentID()
	grantCh := make(chan warden.SnapshotGrant, 1)
	sub, err := nc.SubscribeAll(warden.SnapshotGrantSubject(*hv, reqID), func(m *nats.Msg) {
		g, _, err := envelope.Receive[warden.SnapshotGrant](guard, envelope.SnapshotGrant, m)
		if err != nil {
			log.Printf("rhizod snapshot-req: %v", err)
			return
		}
		select {
		case grantCh <- g:
		default:
		}
	})
	if err != nil {
		return err
	}
	defer func() { _ = sub.Unsubscribe() }()
	_ = nc.Conn().FlushTimeout(2 * time.Second)

	req := warden.SnapshotRequest{
		RequestID:        reqID,
		IncidentID:       inc,
		Host:             cfg.Host,
		Hypervisor:       *hv,
		Instance:         inst,
		Reason:           *reason,
		RollbackAfterSec: *rollbackSec,
		Timestamp:        time.Now().UTC(),
	}
	if !gate.Allow("request", cfg.Host) {
		return fmt.Errorf("authority denied request")
	}
	if err := sign.Publish(nc.Conn(), envelope.SnapshotRequest, warden.SnapshotRequestSubject(cfg.Host), req); err != nil {
		return err
	}

	var grant warden.SnapshotGrant
	select {
	case grant = <-grantCh:
	case <-time.After(time.Duration(*timeoutSec) * time.Second):
		return fmt.Errorf("timed out waiting for SnapshotGrant from %s. A warden does not answer a message it cannot verify; its log says why", *hv)
	case <-ctx.Done():
		return ctx.Err()
	}

	out := map[string]any{
		"request_id":       grant.RequestID,
		"incident_id":      grant.IncidentID,
		"hypervisor":       grant.Hypervisor,
		"instance":         grant.Instance,
		"approved":         grant.Approved,
		"snapshot_name":    grant.SnapshotName,
		"expires_at":       grant.ExpiresAt,
		"reason":           grant.Reason,
		"warden_sig_valid": true, // others never get here
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(out); err != nil {
		return err
	}

	if grant.Approved && *verify {
		if *verifyDelay > 0 {
			select {
			case <-time.After(time.Duration(*verifyDelay) * time.Second):
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		bv := warden.BootVerified{
			RequestID:  reqID,
			IncidentID: inc,
			Host:       cfg.Host,
			Hypervisor: *hv,
			Instance:   inst,
			Healthy:    true,
			Detail:     "verified via rhizod snapshot-req --verify",
			Timestamp:  time.Now().UTC(),
		}
		if !gate.Allow("verify", cfg.Host) {
			return fmt.Errorf("authority denied verify")
		}
		// Repeated until the Warden answers. It could be starting again at this moment.
		state := ""
		for giveUp := time.After(time.Until(grant.ExpiresAt)); state == ""; {
			bv.Timestamp = time.Now().UTC()
			if err := sign.Publish(nc.Conn(), envelope.BootVerified, warden.BootVerifiedSubject(cfg.Host), bv); err != nil {
				log.Printf("rhizod snapshot-req: report not sent, trying again: %v", err)
			}
			select {
			case g := <-grantCh:
				state = g.State
			case <-time.After(warden.ReportInterval):
			case <-giveUp:
				return fmt.Errorf("%s has not answered the report. See `rhizod recovery` there", *hv)
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		_ = enc.Encode(map[string]any{
			"boot_verified_sent": true,
			"state":              state,
			"request_id":         reqID,
			"incident_id":        inc,
			"instance":           inst,
		})
	}
	return nil
}

func cmdExecd(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("execd", flag.ExitOnError)
	cfgPath := fs.String("c", "/etc/rhizod/execd.yaml", "path to privileged executor config")
	_ = fs.Parse(args)

	var cfg executor.Config
	gate, err := loadYAML(*cfgPath, "execd", &cfg)
	if err != nil {
		return err
	}

	var keys envelope.Keys
	if len(cfg.AllowFiles) > 0 {
		if cfg.TrustedKeys == "" {
			return errors.New("execd: allow_files needs trusted_keys_file")
		}
		if keys, err = gitops.LoadTrustStore(cfg.TrustedKeys); err != nil {
			return fmt.Errorf("execd: trusted keys: %w", err)
		}
	}

	if strings.TrimSpace(cfg.NATS.URL) != "" {
		cfg.NATS.Gate = gate
		nc, err := nervous.Connect(cfg.NATS)
		if err != nil {
			return err
		}
		defer nc.Close()
		srv, err := executor.Open(cfg, gate, nc, keys, nil)
		if err != nil {
			return err
		}
		go writeMetrics(ctx, cfg.MetricsFile, srv.Metrics)
		return srv.Run(ctx)
	}

	srv, err := executor.NewServer(cfg, executor.Deps{
		Gate:   gate,
		Budget: budget.Open(cfg.BudgetFile),
		Keys:   keys,
	})
	if err != nil {
		return err
	}
	go writeMetrics(ctx, cfg.MetricsFile, srv.Metrics)
	return srv.ListenAndServe(ctx)
}
