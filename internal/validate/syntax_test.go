package validate

import "testing"

func TestCheckFile(t *testing.T) {
	if err := CheckFile("cfg.yaml", []byte("a: 1\nb: [2, 3]\n")); err != nil {
		t.Fatalf("valid yaml failed: %v", err)
	}
	if err := CheckFile("cfg.yaml", []byte("a: [1, 2\n")); err == nil {
		t.Fatal("expected invalid yaml error")
	}
	if err := CheckFile("cfg.json", []byte(`{"ok":true}`)); err != nil {
		t.Fatalf("valid json failed: %v", err)
	}
	if err := CheckFile("cfg.json", []byte(`{"ok":`)); err == nil {
		t.Fatal("expected invalid json error")
	}
	if err := CheckFile("app.service", []byte("[Unit]\nDescription=test\n[Service]\nExecStart=/bin/true\n")); err != nil {
		t.Fatalf("valid unit failed: %v", err)
	}
	if err := CheckFile("app.service", []byte("Description=missing section\n")); err == nil {
		t.Fatal("expected missing section error")
	}
	if err := CheckFile("override.conf", []byte("[Service]\nbad line without equals\n")); err == nil {
		t.Fatal("expected invalid INI line error")
	}
	if err := CheckFile("README.md", []byte("# freeform text\n")); err != nil {
		t.Fatalf("unknown extension should pass: %v", err)
	}
}
