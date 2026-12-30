package brain

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"

	"github.com/BluestemIS/rhizod/internal/harness"
)

// launch is what a harness needs to know about one stage of a session.
type launch struct {
	provider, model, prompt, dir string
	edit, cost                   bool
	proxy                        *proxy
}

// window is the number of tokens that a model is given at most.
func window(provider string) int {
	if provider == "local" {
		return 32768
	}
	return 65536
}

// piCommand starts Pi, with an extension that asks rhizod about each tool call.
func (r *Runner) piCommand(ctx context.Context, l launch) (*exec.Cmd, error) {
	if err := writeModelsJSON(r.cfg.AgentHome, l.provider, l.proxy.URL, l.proxy.Token, l.model); err != nil {
		return nil, err
	}
	guard, err := writeGuard(r.cfg.AgentHome, r.cfg.RhizodBin, l.dir)
	if err != nil {
		return nil, err
	}
	tools := "read"
	if l.edit {
		tools = "read,edit"
	}
	return exec.CommandContext(ctx, r.cfg.PiBin, "--mode", "json", "--no-session", "--no-extensions", "--no-mcp", "--no-skills",
		"--no-prompt-templates", "--no-themes", "--no-context-files", "--tools", tools, "--offline",
		"--provider", l.provider, "--model", l.model, "-e", guard, "-p", "--", l.prompt), nil
}

// ownCommand starts this program as "rhizod session". The process has no key: it gets a token for the proxy.
func (r *Runner) ownCommand(ctx context.Context, l launch) (*exec.Cmd, error) {
	bin := r.cfg.RhizodBin
	if bin == "" {
		var err error
		if bin, err = os.Executable(); err != nil {
			return nil, err
		}
	}
	req, err := json.Marshal(harness.Request{BaseURL: l.proxy.URL, Token: l.proxy.Token, Model: l.model, Prompt: l.prompt, Dir: l.dir,
		Edit: l.edit, Window: window(l.provider), Cost: l.cost})
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, bin, "session")
	cmd.Stdin = bytes.NewReader(req)
	return cmd, nil
}

// Session is the program of "rhizod session".
func Session(ctx context.Context, in io.Reader, out io.Writer) error {
	var req harness.Request
	if err := json.NewDecoder(io.LimitReader(in, maxMessage)).Decode(&req); err != nil {
		return err
	}
	req.Verdict = extractVerdict
	return harness.Run(ctx, req, out)
}
