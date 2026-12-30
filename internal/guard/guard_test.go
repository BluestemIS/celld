package guard

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCheckCommandBlocksSecretsAndDestructive(t *testing.T) {
	repo := t.TempDir()
	blocked := []string{
		"cat ~/.ssh/id_ed25519",
		"cat /etc/shadow-",
		"cat /etc/rhizod/tls/key.pem",
		"cat /etc/shadow",
		"echo $(whoami)",
		"echo `id`",
		"echo $HOME",
		"cat <<EOF",
		"cat <(echo hi)",
		"ssh node1 'reboot'",
		"ssh node1 'rm -rf /etc'",
		"ansible node1 -m shell -a 'zfs destroy tank/foo'",
		"ansible node1 -m shell -a 'dnf remove vim'",
		"git push --force origin main",
		"git push --no-verify origin main",
		"ssh node1 'cat /etc/rhizod/tls/key.pem'",
	}
	for _, cmd := range blocked {
		if why := CheckCommand(cmd, repo, repo); why == "" {
			t.Errorf("expected command to be blocked: %q", cmd)
		}
	}

	allowed := []string{
		"git status",
		"systemctl status demo-db.service",
		"curl -sf http://node1.mesh.example:18123/healthz",
		"cat README.md",
		"journalctl -u rhizod -n 30",
	}
	for _, cmd := range allowed {
		if why := CheckCommand(cmd, repo, repo); why != "" {
			t.Errorf("expected command to be allowed: %q (got: %s)", cmd, why)
		}
	}
}

func TestCheckPathSymlinkAndT3(t *testing.T) {
	repo := t.TempDir()
	secretDir := filepath.Join(t.TempDir(), ".ssh")
	if err := os.MkdirAll(secretDir, 0o700); err != nil {
		t.Fatal(err)
	}
	secretFile := filepath.Join(secretDir, "id_rsa")
	if err := os.WriteFile(secretFile, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(repo, "innocent.txt")
	if err := os.Symlink(secretFile, link); err != nil {
		t.Fatal(err)
	}

	if why := CheckPath(link, repo, repo, false); why == "" {
		t.Errorf("expected symlink to secret file to be blocked")
	}
	if why := CheckPath(".github/workflows/ci.yml", repo, repo, true); why == "" {
		t.Errorf("expected a write to a CI workflow to be blocked")
	}
	if why := CheckPath(".git/hooks/pre-commit", repo, repo, true); why == "" {
		t.Errorf("expected a write to a git hook to be blocked")
	}
	if why := CheckPath("inventory/host_vars/node1/vault.yml", repo, repo, true); why == "" {
		t.Errorf("expected vault.yml write to be blocked")
	}
	if why := CheckPath("configs/hosts/node1/app.conf", repo, repo, true); why != "" {
		t.Errorf("expected normal repo write to be allowed, got: %s", why)
	}
}

func TestEvaluateToolPayloadFailClosed(t *testing.T) {
	repo := t.TempDir()
	if d := EvaluateToolPayload("unknown_tool", map[string]any{}, repo, repo, "agent"); d.Decision != "block" {
		t.Errorf("expected unknown tool to be blocked, got %+v", d)
	}
	if d := EvaluateToolPayload("write_file", map[string]any{"path": "a.txt"}, repo, repo, "chat"); d.Decision != "block" {
		t.Errorf("expected write_file in chat mode to be blocked, got %+v", d)
	}
	if d := EvaluateToolPayload("bash", map[string]any{"command": "git status"}, repo, repo, "agent"); d.Decision != "" {
		t.Errorf("expected safe bash call to pass, got %+v", d)
	}
	// --allow-write permits scoped edits while keeping secrets blocked.
	labDir := t.TempDir()
	dbConf := filepath.Join(labDir, "db.conf")
	if d := EvaluateToolPayload("write", map[string]any{"path": dbConf}, labDir, repo, "agent", labDir); d.Decision != "" {
		t.Errorf("expected allow-write path %s to pass, got %+v", dbConf, d)
	}
	if d := EvaluateToolPayload("write", map[string]any{"path": "/etc/shadow"}, labDir, repo, "agent", labDir); d.Decision != "block" {
		t.Errorf("expected /etc/shadow to remain blocked, got %+v", d)
	}
	if d := EvaluateToolPayload("write", map[string]any{"path": "/etc/rhizod/tls/key.pem"}, labDir, repo, "agent", labDir); d.Decision != "block" {
		t.Errorf("expected /etc/rhizod/tls/key.pem to remain blocked, got %+v", d)
	}
}
