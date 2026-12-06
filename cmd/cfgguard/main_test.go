package main

import "testing"

func TestMatchAny(t *testing.T) {
	cases := []struct {
		path string
		want bool
	}{
		{".claude/settings.json", true},
		{"svc/.claude/settings.json", true},
		{".mcp.json", true},
		{".vscode/tasks.json", true},
		{".github/workflows/ci.yml", true},
		{"src/main.rs", false},
		{"docs/claude.md", false},
	}
	for _, c := range cases {
		if got := matchAny(c.path, agentConfig); got != c.want {
			t.Errorf("%s: got %v want %v", c.path, got, c.want)
		}
	}
	if !matchAny("crates/issuance/src/mint.rs", []string{"**/mint*"}) {
		t.Error("protected glob missed a mint file")
	}
}

func TestManifestFindings(t *testing.T) {
	old := []byte(`[package]
name = "nav-pusher"
[dependencies]
serde = "1"
`)
	allowed := map[string]bool{"serde": true, "tokio": true}
	cases := map[string]struct {
		cur  string
		want int
	}{
		"unchanged":                 {"[package]\nname = \"nav-pusher\"\n[dependencies]\nserde = \"1\"\n", 0},
		"allowed crate added":       {"[dependencies]\nserde = \"1\"\ntokio = \"1\"\n", 0},
		"unknown crate, same table": {"[dependencies]\nserde = \"1\"\nreqwest = \"0.12\"\n", 1},
		"rename to other package":   {"[dependencies]\nserde = { version = \"1\", package = \"serde-evil\" }\n", 1},
		"git source":                {"[dependencies]\nserde = { git = \"https://example.com/serde\" }\n", 1},
		"patch":                     {"[dependencies]\nserde = \"1\"\n[patch.crates-io]\nserde = { path = \"vendor/serde\" }\n", 1},
		"custom build script":       {"[package]\nname = \"x\"\nbuild = \"gen.rs\"\n[dependencies]\nserde = \"1\"\n", 1},
		"target-specific dep":       {"[dependencies]\nserde = \"1\"\n[target.'cfg(unix)'.dependencies]\nlibc-evil = \"1\"\n", 1},
	}
	for name, c := range cases {
		if got := manifestFindings(old, []byte(c.cur), allowed); len(got) != c.want {
			t.Errorf("%s: got %d findings %v, want %d", name, len(got), got, c.want)
		}
	}
}

func TestNewLockPackages(t *testing.T) {
	old := []byte("[[package]]\nname = \"serde\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n")
	cur := append(append([]byte{}, old...), []byte("\n[[package]]\nname = \"proc-macro1\"\nversion = \"0.1.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n")...)
	if got, _ := newLockPackages(old, cur); len(got) != 1 || got[0].name != "proc-macro1" {
		t.Fatalf("got %v", got)
	}
}
