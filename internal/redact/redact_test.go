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
		`rhizod_redactions_total{role="serve",destination="llm"}`,
		`rhizod_redaction_blocks_total{role="serve",destination="llm",reason="canary"} 1`,
		`rhizod_redaction_blocks_total{role="serve",destination="mesh",reason="binary"} 1`,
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
	for _, w := range []string{`rhizod_redactions_total{role="serve",destination="mesh"} 5`, `{role="serve",destination="review",reason="secret"} 4`, `{role="serve",destination="review",reason="canary"} 1`} {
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

// Forms that are easy to miss. All of them are made up.
func TestMoreSecretForms(t *testing.T) {
	line := func(i int) string { return strings.Repeat("s3cr3tKEYBODY/"+string(rune('a'+i))+"+", 4)[:64] }
	body := line(0) + "\n" + line(1) + "\n" + line(2) + "\ns3cr3tKEYBODYlast==\n"
	for name, in := range map[string]string{
		"encryption key":      "APP_ENCRYPTION_KEY=s3cr3t99abc",
		"signing key":         "SIGNING_KEY: s3cr3t99abc",
		"pass":                "DB_PASS=s3cr3t99",
		"pass, json":          `{"smtp_pass":"s3cr3t99"}`,
		"bare pass":           "user=x pass=s3cr3t99",
		"pass flag":           "backup --pass s3cr3t99 -v",
		"pwd":                 "pwd: s3cr3t99",
		"db pwd":              "MSSQL_PWD=s3cr3t99",
		"plural":              "PASSWORDS=s3cr3t99:s3cr3t98",
		"plural keys":         `api_keys: "s3cr3t99"`,
		"tokens":              "tokens=s3cr3t99",
		"rails":               "secret_key_base: s3cr3t99",
		"aws id":              "using AKIAS3CR3TS3CR3TABCD now",
		"aws temporary id":    "ASIAS3CR3TS3CR3TABCD",
		"aws secret":          `"SecretAccessKey": "s3cr3t99/abc+def"`,
		"gitlab":              "remote: glpat-s3cr3t99abcdefghijkl",
		"github":              "github_pat_11s3cr3t99abcdefghijkl",
		"slack":               "xoxb-123456789012-s3cr3t99abc",
		"cookie":              "Cookie: theme=dark; session=s3cr3t99",
		"set-cookie":          "< Set-Cookie: sid=s3cr3t99; Path=/; HttpOnly",
		"cookie, json":        `{"Cookie":"session=s3cr3t99"}`,
		"cookie, json string": `{\"cookie\":\"session=s3cr3t99\"}`,
		"session id":          "PHPSESSID=s3cr3t99",
		"query auth":          "GET /v1/x?auth=s3cr3t99&a=1 200",
		"query signature":     "https://b.example/o?a=1&X-Amz-Signature=s3cr3t99abc",
		"slack hook":          "POST https://hooks.slack.com/services/T000/B000/s3cr3t99",
		"discord hook":        "https://discord.com/api/webhooks/1234/s3cr3t99-abc",
		"telegram":            "Post \"https://api.telegram.org/bot123456:s3cr3t99/sendMessage\"",
		"url with @":          "postgres://app:p@s3cr3t99@db:5432/x",
		"url with /":          "amqp://app:s3cr3t99/x/y@mq:5672/",
		"url in a url":        "http://proxy:8080/?to=redis://a:s3cr3t99@h",
		"url with a quote":    `redis://a:s3cr3t"99@h`,
		"mail as user":        "smtp://me@example.org:s3cr3t99@mail:587",
		"cut key":             body + "-----END PRIVATE KEY-----\ndone",
		"middle of a key":     body,
		"key in a journal":    "Dec 28 01:02:03 h svc[1]: " + strings.ReplaceAll(strings.TrimSpace(body), "\n", "\nDec 28 01:02:03 h svc[1]: "),
		"key in a diff":       "+" + strings.ReplaceAll(strings.TrimSpace(body), "\n", "\n+"),
		"end of a key":        "s3cr3tKEYBODYlast==\n-----END EC PRIVATE KEY-----",
		"cut vault":           strings.Repeat("73336372337439396162", 4) + "\n" + strings.Repeat("73336372337439396162", 4) + "\n7333\nx: 1",
	} {
		out := New().Text("mesh", in)
		if l := strings.ToLower(out); strings.Contains(l, "s3cr3t") || strings.Contains(l, "7333637") || !strings.Contains(out, "[REDACTED:") {
			t.Errorf("%s: %q", name, out)
		}
		if again := New().Text("mesh", out); again != out {
			t.Errorf("%s: a second pass changes %q to %q", name, out, again)
		}
	}
	if out := New().Text("mesh", "a\n"+body+"-----END PRIVATE KEY-----\ndone"); out != "a\n[REDACTED:PRIVATE_KEY]\ndone" {
		t.Errorf("around a key: %q", out)
	}
}

func TestOrdinaryLogsStay(t *testing.T) {
	hex64 := "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
	for _, in := range []string{
		"PWD=/var/lib/x OLDPWD=/root",
		"bypass=enabled compass: north, tests pass: 1200",
		"private_key: /etc/ssl/private/x.key  signing_key_file=/etc/rhizod/keys/a.key",
		"max_tokens=4096 tokens: 81234 tokens=12.5",
		"GET http://db.mesh.example:8123/ping?user=a@b.c 200",
		"proxy http://127.0.0.1:8080/x to admin@example.org",
		"https://git.example/team/app.git",
		"session 42 opened for user root(uid=0), session=c12",
		"Started Session c2 of User x.",
		"cookie: invalid, the client sent none",
		"GET /x?key=cpu&auth=no&page=2 200",
		"database-common-static-26.12.9.19-1.x86_64.rpm glibc-2.34-231.el9_7.10.x86_64",
		"demo-db.service: Main process exited, code=exited, status=1/FAILURE",
		hex64 + "\n" + hex64 + "\n" + hex64,
		"image@sha256:" + hex64 + "\n" + hex64 + "  a.tar\n" + hex64 + "  b.tar",
		"/usr/lib/python3.9/site-packages/very/long/path/that/goes/on/and/on/with/names/module.py\n/usr/lib/python3.9/site-packages/very/long/path/that/goes/on/and/on/with/names/other.py",
		"commit e9a0105c090f4d1f0a53b6b3b2d8f0f1d2e3c4b5 glibc xoxo gluon-plugin",
		"key: value\nencryption: on\nsigning: off\nsecret_file=/etc/x",
		"tls: failed to verify certificate: x509: certificate has expired",
	} {
		if out := New().Text("mesh", in); out != in {
			t.Errorf("harmless text %q became %q", in, out)
		}
		if err := New().Check("review", map[string]string{"diff": in, "pwd": "/x", "pass": "none"}); err != nil {
			t.Errorf("%q: %v", in, err)
		}
	}
}
