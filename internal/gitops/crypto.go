package gitops

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/BluestemIS/rhizod/internal/envelope"
	"gopkg.in/yaml.v3"
)

// TrustedHost is an Ed25519 public key of a host and the roles for which it signs. A host can have several:
// its reviewer has a key of its own, so that the node next to it cannot vote.
type TrustedHost struct {
	Host       string `yaml:"host"`
	Hypervisor string `yaml:"hypervisor"`
	PubKeyB64  string `yaml:"pubkey"`
	// Roles are the roles for which this key may sign messages: node, warden, steward, reviewer. None means none.
	Roles []string `yaml:"roles"`
}

// TrustStore holds the trusted keys.
type TrustStore struct {
	Hosts []TrustedHost
}

// GenerateKeypair creates an Ed25519 keypair, writing the base64 seed to privPath (0600)
// and the base64 public key to privPath+".pub" (0644). Returns the base64 public key.
func GenerateKeypair(privPath string) (string, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(privPath), 0o700); err != nil {
		return "", err
	}
	seedB64 := base64.StdEncoding.EncodeToString(priv.Seed()) + "\n"
	pubB64 := base64.StdEncoding.EncodeToString(pub)
	if err := os.WriteFile(privPath, []byte(seedB64), 0o600); err != nil {
		return "", err
	}
	if err := os.WriteFile(privPath+".pub", []byte(pubB64+"\n"), 0o644); err != nil {
		return "", err
	}
	return pubB64, nil
}

// LoadPrivateKey reads a base64 Ed25519 seed file.
func LoadPrivateKey(privPath string) (ed25519.PrivateKey, error) {
	if privPath == "" {
		return nil, errors.New("key_file is not set")
	}
	raw, err := os.ReadFile(privPath)
	if err != nil {
		return nil, err
	}
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		return nil, fmt.Errorf("decode ed25519 seed %s: %w", privPath, err)
	}
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("invalid ed25519 seed length %d", len(seed))
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// LoadTrustStore loads a YAML list of trusted hosts from path.
func LoadTrustStore(path string) (*TrustStore, error) {
	if path == "" {
		return nil, errors.New("trusted_keys_file is not set")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Hosts []TrustedHost `yaml:"hosts"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	hypervisors, keys, owners := map[string]string{}, map[string]bool{}, map[[2]string]bool{}
	for _, h := range doc.Hosts {
		if hv, seen := hypervisors[h.Host]; seen && hv != h.Hypervisor {
			return nil, fmt.Errorf("%s: host %q is on two hypervisors", path, h.Host)
		}
		hypervisors[h.Host] = h.Hypervisor
		key := strings.TrimSpace(h.PubKeyB64)
		if keys[key] {
			return nil, fmt.Errorf("%s: a key of host %q is listed twice", path, h.Host)
		}
		keys[key] = true
		if slices.Contains(h.Roles, envelope.Reviewer) && len(h.Roles) > 1 {
			return nil, fmt.Errorf("%s: the reviewer of host %q needs a key of its own", path, h.Host)
		}
		for _, role := range h.Roles {
			if owners[[2]string{h.Host, role}] {
				return nil, fmt.Errorf("%s: host %q has two keys for the role %s", path, h.Host, role)
			}
			owners[[2]string{h.Host, role}] = true
		}
	}
	return &TrustStore{Hosts: doc.Hosts}, nil
}

// find gives the entry of host for role. known is true if the host has any entry.
func (ts *TrustStore) find(host, role string) (h TrustedHost, known, ok bool) {
	if ts == nil {
		return h, false, false
	}
	for _, h := range ts.Hosts {
		if h.Host != host {
			continue
		}
		if known = true; slices.Contains(h.Roles, role) {
			return h, true, true
		}
	}
	return TrustedHost{}, known, false
}

// Key gives the key of a host for one role to the envelope check.
func (ts *TrustStore) Key(host, role string) (key ed25519.PublicKey, known bool) {
	h, known, ok := ts.find(host, role)
	pub, err := base64.StdEncoding.DecodeString(strings.TrimSpace(h.PubKeyB64))
	if !ok || err != nil || len(pub) != ed25519.PublicKeySize {
		return nil, known
	}
	return ed25519.PublicKey(pub), true
}

// SignCanonical signs msg with priv and returns a base64 signature.
func SignCanonical(priv ed25519.PrivateKey, msg []byte) string {
	return base64.StdEncoding.EncodeToString(ed25519.Sign(priv, msg))
}

// VerifyCanonical verifies a base64 Ed25519 signature against pubB64.
func VerifyCanonical(pubB64 string, msg []byte, sigB64 string) bool {
	pub, err := base64.StdEncoding.DecodeString(strings.TrimSpace(pubB64))
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return false
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(sigB64))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(pub), msg, sig)
}

// VerifyHost checks a signature that host made in role, and returns its entry.
func (ts *TrustStore) VerifyHost(host, role string, msg []byte, sigB64 string) (TrustedHost, bool) {
	h, _, ok := ts.find(host, role)
	return h, ok && VerifyCanonical(h.PubKeyB64, msg, sigB64)
}
