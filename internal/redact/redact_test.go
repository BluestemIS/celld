package redact

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestRedactSecretsAndCanaries(t *testing.T) {
	sc := New("CANARY_MARKER_9F2A")

	cases := []struct {
		name      string
		in        string
		forbidden string
		wantTag   string
	}{
		{
			name:      "pem private key",
			in:        "found key:\n-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEIIabc123==\n-----END EC PRIVATE KEY-----\ndone",
			forbidden: "MHcCAQEEIIabc123",
			wantTag:   "[REDACTED:PRIVATE_KEY]",
		},
		{
			name:      "openssh private key",
			in:        "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAA=\n-----END OPENSSH PRIVATE KEY-----",
			forbidden: "b3BlbnNzaC1rZXktdjEAAAA",
			wantTag:   "[REDACTED:PRIVATE_KEY]",
		},
		{
			name:      "ansible vault",
			in:        "secret:\n$ANSIBLE_VAULT;1.1;AES256\n3132333435363738\n3930616263646566",
			forbidden: "3132333435363738",
			wantTag:   "[REDACTED:ANSIBLE_VAULT]",
		},
		{
			name:      "age secret key",
			in:        "key AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ7X9Z",
			forbidden: "QQQQQQQQQQQQ",
			wantTag:   "[REDACTED:AGE_KEY]",
		},
		{
			name:      "bearer token",
			in:        "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.secretpayload",
			forbidden: "secretpayload",
			wantTag:   "[REDACTED:TOKEN]",
		},
		{
			name:      "openrouter api key",
			in:        "key=sk-or-v1-1234567890abcdef1234567890abcdef",
			forbidden: "1234567890abcdef",
			wantTag:   "[REDACTED:API_KEY]",
		},
		{
			name:      "url userinfo",
			in:        "connecting to https://admin:s3cr3tPass!@db.mesh.example:5432/app",
			forbidden: "s3cr3tPass",
			wantTag:   "[REDACTED:URL_SECRET]",
		},
		{
			name:      "kv password assignment",
			in:        `cfg vault_pass="hunter222" and password = mySuperSecretValue`,
			forbidden: "hunter222",
			wantTag:   "[REDACTED:SECRET]",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, err := sc.Scrub("llm", tc.in)
			if err != nil {
				t.Fatalf("unexpected block: %v", err)
			}
			if strings.Contains(out, tc.forbidden) || !strings.Contains(out, tc.wantTag) {
				t.Fatalf("scrub failed: got %q", out)
			}
		})
	}

	// Safe operational text stays untouched.
	safe := "demo-db.service failed with exit-code 1; probe http://127.0.0.1:18123/health returned 503"
	if got, err := sc.Scrub("llm", safe); err != nil || got != safe {
		t.Fatalf("altered benign text: got %q err=%v", got, err)
	}

	// Canary marker blocks egress completely.
	if out, err := sc.Scrub("llm", "log line with CANARY_MARKER_9F2A inside"); err == nil || out != "" {
		t.Fatalf("expected canary block, got out=%q err=%v", out, err)
	}
	// NUL byte blocks egress completely.
	if out, err := sc.Scrub("mesh", "bad\x00payload"); err == nil || out != "" {
		t.Fatalf("expected binary NUL block, got out=%q err=%v", out, err)
	}

	metrics := sc.Metrics("serve")
	for _, want := range []string{
		`celld_redactions_total{role="serve",destination="llm"}`,
		`celld_redaction_blocks_total{role="serve",destination="llm",reason="canary"} 1`,
		`celld_redaction_blocks_total{role="serve",destination="mesh",reason="binary"} 1`,
	} {
		if !strings.Contains(metrics, want) {
			t.Fatalf("missing metric %q in:\n%s", want, metrics)
		}
	}
}

func TestSecretForms(t *testing.T) {
	jwt := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.s3cr3tSignature"
	for name, in := range map[string]string{
		"environment":      "DB_PASSWORD=s3cr3t99 started",
		"aws":              "AWS_SECRET_ACCESS_KEY=s3cr3t99",
		"token":            "token: s3cr3t99",
		"json":             `{"password":"s3cr3t99","a":1}`,
		"json in a string": `body {\"api_key\":\"s3cr3t99\"}`,
		"quoted words":     `password="two s3cr3t99 words"`,
		"escaped quote":    `password="a\"s3cr3t99"`,
		"open quote":       `password="s3cr3t99`,
		"flag":             "mysql --password s3cr3t99 -u root",
		"basic auth":       "Authorization: Basic czNjcjN0OTk6s3cr3t99",
		"url without user": "redis://:s3cr3t99@db:6379/0",
		"jwt":              "got " + jwt,
		"telegram":         "bot 123456789:AAs3cr3t99" + strings.Repeat("x", 30),
		"ntfy":             "using tk_s3cr3t99" + strings.Repeat("x", 20),
		"key that was cut": "-----BEGIN PRIVATE KEY-----\nMHcs3cr3t99AQEEI",
		"vault in a diff":  "+$ANSIBLE_VAULT;1.1;AES256\n+3132333435363738\n+39306162\n ok",
	} {
		out := New().Text("mesh", in)
		if strings.Contains(out, "s3cr3t") || strings.Contains(out, "33343536") || strings.Contains(out, "39306162") || !strings.Contains(out, "[REDACTED:") {
			t.Errorf("%s: %q", name, out)
		}
		if again := New().Text("mesh", out); again != out {
			t.Errorf("%s: a second pass changes %q to %q", name, out, again)
		}
	}
	for _, in := range []string{
		"max_tokens=4096 prompt_tokens: 812", "secret_file=/etc/x", "token: none", `password: "{{ vault_db }}"`, "PASSWORD=${DB_PASSWORD}",
		"execd uid=990 action=0193f4b0-7c1e-7a00-8000-000000000001 op=restart_unit approved_by=mgmt1 commit=2c41e0a7",
		"release secrets loaded", "password was wrong", "a7f3c1e09b2d4c5e8f7a6b5c4d3e2f1a0b9c8d7e",
	} {
		if out := New().Text("mesh", in); out != in {
			t.Errorf("harmless text %q became %q", in, out)
		}
	}
}

func TestMarshalAndCheck(t *testing.T) {
	type doc struct {
		B int               `json:"b"`
		A string            `json:"a"`
		M map[string]string `json:"m,omitempty"`
		L []any             `json:"l,omitempty"`
		N uint64            `json:"n"`
	}
	s := New("MARKER_77")
	plain := doc{B: 1, A: "unit <failed>", N: 1<<63 + 1}
	want, _ := json.Marshal(plain)
	if got, err := s.Marshal("mesh", plain); err != nil || string(got) != string(want) {
		t.Fatalf("clean document changed: %s %v", got, err)
	}
	if err := s.Check("mesh", plain); err != nil {
		t.Fatal(err)
	}
	for name, d := range map[string]doc{
		"text":   {A: "password=s3cr3t99", N: 1<<63 + 1},
		"map":    {M: map[string]string{"db_password": "s3cr3t99"}, N: 1<<63 + 1},
		"list":   {L: []any{map[string]any{"x": []any{"token=s3cr3t99"}}}, N: 1<<63 + 1},
		"key":    {M: map[string]string{"token=s3cr3t99": "x"}, N: 1<<63 + 1},
		"marker": {A: "has MARKER_77", N: 1<<63 + 1},
	} {
		got, err := s.Marshal("mesh", d)
		if err != nil || strings.Contains(string(got), "s3cr3t99") || strings.Contains(string(got), "MARKER_77") {
			t.Errorf("%s: %s %v", name, got, err)
		}
		var back doc
		if err := json.Unmarshal(got, &back); err != nil || back.N != d.N {
			t.Errorf("%s: number is %d, %v", name, back.N, err)
		}
		if err := s.Check("review", d); err == nil || strings.Contains(err.Error(), "s3cr3t99") || strings.Contains(err.Error(), "MARKER_77") {
			t.Errorf("%s: %v", name, err)
		}
	}
	m := s.Metrics("serve")
	for _, w := range []string{`celld_redactions_total{role="serve",destination="mesh"} 5`, `{role="serve",destination="review",reason="secret"} 4`, `{role="serve",destination="review",reason="canary"} 1`} {
		if !strings.Contains(m, w) {
			t.Errorf("no %s in\n%s", w, m)
		}
	}
}

func TestWithSharesMarkersAndCounters(t *testing.T) {
	s := New()
	c := s.With("CHILD_MARK")
	s.SetMarkers("ROOT_MARK")
	for _, m := range []string{"CHILD_MARK", "ROOT_MARK"} {
		if _, err := c.Scrub("llm", "x "+m); err == nil {
			t.Errorf("%s passed", m)
		}
	}
	if _, err := s.Scrub("llm", "CHILD_MARK"); err != nil {
		t.Error("the marker of a child holds for all")
	}
	if !strings.Contains(s.Metrics("serve"), `reason="canary"} 2`) || strings.Count(c.Metrics("serve"), "# TYPE") != 1 {
		t.Errorf("metrics:\n%s", s.Metrics("serve"))
	}
}
