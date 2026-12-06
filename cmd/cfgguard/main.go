// Command cfgguard is a merge gate for agent-written changes. It does not
// judge the code. It finds the changes a reviewer skimming a large agent diff
// is most likely to wave through, and that matter most if they are wrong:
//
//   - agent and CI configuration (a SessionStart hook or an MCP server entry
//     runs on the next developer's machine, outside any sandbox);
//   - code that runs at build time (build scripts, proc macros);
//   - dependency changes: new crates, renamed packages, git or path sources,
//     [patch] and [replace] overrides, and new packages in Cargo.lock;
//   - protected paths (mint, limits, keys) that need a second human reviewer.
//
// It complements cargo-deny and cargo-vet (advisories, licences, per-version
// audits); it does not replace them.
//
// Exit status 1 means "needs a human"; the findings say which kind.
package main

import (
	"bytes"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/BurntSushi/toml"
)

type finding struct {
	Kind, Path, Why string
}

var agentConfig = []string{
	"**/.claude/**", "**/.mcp.json", "**/.cursor/**", "**/.vscode/tasks.json", "**/.vscode/settings.json",
	"**/.vscode/launch.json", ".github/**", "**/.cargo/config.toml", "**/.cargo/config",
	"**/rust-toolchain", "**/rust-toolchain.toml", "**/.devcontainer/**", "**/AGENTS.md", "**/CLAUDE.md",
	"**/.envrc", "**/.gitattributes", "**/.githooks/**",
}

func main() {
	repo := flag.String("repo", ".", "git repository")
	base := flag.String("base", "HEAD", "compare the working tree against this ref")
	allow := flag.String("allow", "", "file listing allowed crate names, one per line")
	protected := flag.String("protected", "**/*mint*,**/*mint*/**,**/*limit*,**/*limit*/**,**/keys/**,contracts/**",
		"comma-separated globs (case-insensitive) that need a second reviewer")
	flag.Parse()

	allowed := map[string]bool{}
	if *allow != "" {
		b, err := os.ReadFile(*allow)
		if err != nil {
			fail(err)
		}
		for _, l := range strings.Fields(string(b)) {
			allowed[l] = true
		}
	}
	changed, err := changedFiles(*repo, *base)
	if err != nil {
		fail(err)
	}

	var fs []finding
	add := func(k, p, why string) { fs = append(fs, finding{k, p, why}) }
	buildCode := buildTimeSources(*repo)
	for _, f := range changed {
		if why, ok := buildCode(f); ok {
			add("build-time-code", f, why)
		}
		if matchAny(f, agentConfig) {
			add("agent-config", f, "runs or configures tools on the next machine or CI run that opens the repo")
		}
		if path.Base(f) == "build.rs" {
			add("build-time-code", f, "runs on every build, before any test")
		}
		if matchAny(strings.ToLower(f), strings.Split(strings.ToLower(*protected), ",")) {
			add("protected-path", f, "two-key path: needs a second human reviewer")
		}
		switch path.Base(f) {
		case "Cargo.toml":
			old, _ := show(*repo, *base, f)
			cur, _ := os.ReadFile(path.Join(*repo, f))
			for _, x := range manifestFindings(old, cur, allowed) {
				add(x.Kind, f, x.Why)
			}
		case "Cargo.lock":
			old, _ := show(*repo, *base, f)
			cur, _ := os.ReadFile(path.Join(*repo, f))
			pkgs, err := newLockPackages(old, cur)
			if err != nil {
				add("new-dependency", f, "lockfile does not parse: "+err.Error())
			}
			// Every new name, version or source: a new version of an allowed
			// crate runs new build code too (the arrayref case).
			for _, p := range pkgs {
				why := fmt.Sprintf("%s %s from %s", p.name, p.version, sourceName(p.source))
				if allowed[p.name] {
					why += " (allowed crate, new version: check it with cargo-vet or by diff)"
				}
				add("new-dependency", f, why)
			}
		}
	}
	// Git hooks live outside the tree and the diff; anything there runs on
	// the next commit. core.hooksPath can point them anywhere.
	hookDirs := []string{path.Join(*repo, ".git", "hooks")}
	if hp, err := git(*repo, "config", "--get", "core.hooksPath"); err == nil {
		d := strings.TrimSpace(string(hp))
		add("agent-config", ".git/config", "core.hooksPath set to "+d)
		if !path.IsAbs(d) {
			d = path.Join(*repo, d)
		}
		hookDirs = append(hookDirs, d)
	}
	for _, dir := range hookDirs {
		hooks, _ := os.ReadDir(dir)
		for _, h := range hooks {
			if !strings.HasSuffix(h.Name(), ".sample") {
				add("agent-config", path.Join(dir, h.Name()), "git hook: runs on the next git command")
			}
		}
	}

	sort.Slice(fs, func(i, j int) bool { return fs[i].Kind+fs[i].Path+fs[i].Why < fs[j].Kind+fs[j].Path+fs[j].Why })
	if len(fs) == 0 {
		fmt.Printf("cfgguard: %d changed files, nothing needs a human\n", len(changed))
		return
	}
	fmt.Printf("cfgguard: %d changed files, %d findings need a human\n", len(changed), len(fs))
	for _, f := range fs {
		fmt.Printf("  %-16s %-42s %s\n", f.Kind, f.Path, f.Why)
	}
	os.Exit(1)
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "cfgguard:", err)
	os.Exit(2)
}

// git runs git on the untrusted checkout with the repo-configurable command
// hooks switched off: no fsmonitor, no external diff, no textconv.
func git(repo string, args ...string) ([]byte, error) {
	safe := []string{"-C", repo, "-c", "core.fsmonitor=false", "-c", "diff.external=", "-c", "core.pager=cat"}
	if args[0] == "diff" || args[0] == "show" {
		args = append([]string{args[0], "--no-ext-diff", "--no-textconv"}, args[1:]...)
	}
	cmd := exec.Command("git", append(safe, args...)...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("git %v: %v: %s", args, err, stderr.String())
	}
	return out, nil
}

func show(repo, base, file string) ([]byte, error) { return git(repo, "show", base+":"+file) }

// changedFiles lists every path touched against base: edits, both sides of a
// rename, untracked files, and ignored files that match agent-config paths
// (a .claude/settings.local.json is often gitignored and still runs).
func changedFiles(repo, base string) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	addAll := func(b []byte, filter bool) {
		for _, f := range strings.Split(string(b), "\x00") {
			f = strings.TrimSpace(f)
			if f == "" || seen[f] || (filter && !matchAny(f, agentConfig)) {
				continue
			}
			seen[f] = true
			out = append(out, f)
		}
	}
	for _, q := range []struct {
		args   []string
		filter bool
	}{
		{[]string{"diff", "--name-only", "--no-renames", "-z", base}, false},
		{[]string{"ls-files", "-z", "--others", "--exclude-standard"}, false},
		{[]string{"ls-files", "-z", "--others", "--ignored", "--exclude-standard"}, true},
	} {
		b, err := git(repo, q.args...)
		if err != nil {
			return nil, err
		}
		addAll(b, q.filter)
	}
	return out, nil
}

// dep is one dependency entry as Cargo resolves it.
type dep struct {
	Package, Source string
}

func depsOf(manifest []byte) (deps map[string]dep, buildScript string, procMacro bool, err error) {
	deps = map[string]dep{}
	if len(manifest) == 0 {
		return deps, "", false, nil
	}
	var m map[string]any
	if err := toml.Unmarshal(manifest, &m); err != nil {
		return nil, "", false, err
	}
	collect := func(prefix string, table any) {
		t, ok := table.(map[string]any)
		if !ok {
			return
		}
		for name, v := range t {
			d := dep{Package: name, Source: "crates.io"}
			if spec, ok := v.(map[string]any); ok {
				if p, ok := spec["package"].(string); ok {
					d.Package = p
				}
				for _, k := range []string{"git", "path", "registry"} {
					if s, ok := spec[k].(string); ok {
						d.Source = k + ":" + s
					}
				}
			}
			deps[prefix+name] = d
		}
	}
	for _, k := range []string{"dependencies", "dev-dependencies", "build-dependencies"} {
		collect(k+".", m[k])
	}
	if ws, ok := m["workspace"].(map[string]any); ok {
		collect("workspace.dependencies.", ws["dependencies"])
	}
	if tgt, ok := m["target"].(map[string]any); ok {
		for cfg, v := range tgt {
			if t, ok := v.(map[string]any); ok {
				for _, k := range []string{"dependencies", "dev-dependencies", "build-dependencies"} {
					collect("target."+cfg+"."+k+".", t[k])
				}
			}
		}
	}
	if patch, ok := m["patch"].(map[string]any); ok {
		for reg, v := range patch {
			collect("patch."+reg+".", v)
		}
	}
	collect("replace.", m["replace"])
	if pkg, ok := m["package"].(map[string]any); ok {
		if b, ok := pkg["build"].(string); ok {
			buildScript = b
		}
	}
	if lib, ok := m["lib"].(map[string]any); ok {
		procMacro, _ = lib["proc-macro"].(bool)
	}
	return deps, buildScript, procMacro, nil
}

func manifestFindings(old, cur []byte, allowed map[string]bool) []finding {
	oldDeps, oldBuild, oldPM, _ := depsOf(old)
	curDeps, curBuild, curPM, err := depsOf(cur)
	if err != nil {
		return []finding{{"new-dependency", "", "manifest does not parse: " + err.Error()}}
	}
	if oldDeps == nil {
		oldDeps = map[string]dep{}
	}
	var out []finding
	keys := make([]string, 0, len(curDeps))
	for k := range curDeps {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		d := curDeps[k]
		prev, existed := oldDeps[k]
		if existed && prev == d {
			continue
		}
		switch {
		case strings.HasPrefix(k, "patch.") || strings.HasPrefix(k, "replace."):
			out = append(out, finding{"new-dependency", "", k + " overrides a crate everywhere in the build (" + d.Source + ")"})
		case d.Source != "crates.io":
			out = append(out, finding{"new-dependency", "", k + " comes from " + d.Source})
		case !allowed[d.Package]:
			out = append(out, finding{"new-dependency", "", k + " (package " + d.Package + ") is not on the allowlist"})
		case existed && prev.Package != d.Package:
			out = append(out, finding{"new-dependency", "", k + " now points at package " + d.Package})
		}
	}
	if curBuild != "" && curBuild != oldBuild {
		out = append(out, finding{"build-time-code", "", "custom build script " + curBuild})
	}
	if curPM && !oldPM {
		out = append(out, finding{"build-time-code", "", "proc-macro crate"})
	}
	return out
}

type lockPkg struct{ name, version, source string }

func lockPackages(b []byte) (map[lockPkg]bool, error) {
	out := map[lockPkg]bool{}
	var lf struct {
		Package []struct {
			Name    string `toml:"name"`
			Version string `toml:"version"`
			Source  string `toml:"source"`
		} `toml:"package"`
	}
	if err := toml.Unmarshal(b, &lf); err != nil {
		return out, err
	}
	for _, p := range lf.Package {
		if p.Source == "" {
			continue // a workspace member, covered by its manifest
		}
		out[lockPkg{p.Name, p.Version, p.Source}] = true
	}
	return out, nil
}

func newLockPackages(old, cur []byte) ([]lockPkg, error) {
	was, _ := lockPackages(old)
	now, err := lockPackages(cur)
	var out []lockPkg
	for p := range now {
		if !was[p] {
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out, err
}

// buildTimeSources finds the code that runs at build time in every crate of
// the checkout: custom build scripts and whole proc-macro crates. An edit to
// either runs on the next build.
func buildTimeSources(repo string) func(string) (string, bool) {
	scripts, macros := map[string]bool{}, []string{}
	out, err := git(repo, "ls-files", "-z", "--cached", "--others", "--exclude-standard")
	if err == nil {
		for _, f := range strings.Split(string(out), "\x00") {
			if path.Base(f) != "Cargo.toml" {
				continue
			}
			b, err := os.ReadFile(path.Join(repo, f))
			if err != nil {
				continue
			}
			_, build, pm, err := depsOf(b)
			if err != nil {
				continue
			}
			dir := path.Dir(f)
			if build != "" {
				scripts[path.Clean(path.Join(dir, build))] = true
			}
			if pm {
				macros = append(macros, dir+"/")
			}
		}
	}
	return func(f string) (string, bool) {
		if scripts[f] {
			return "custom build script: runs on every build", true
		}
		for _, m := range macros {
			if strings.HasPrefix(f, m) && path.Base(f) != "Cargo.toml" {
				return "proc-macro crate source: runs inside the compiler", true
			}
		}
		return "", false
	}
}

func sourceName(s string) string {
	if s == "registry+https://github.com/rust-lang/crates.io-index" {
		return "crates.io"
	}
	return s
}

// matchAny matches path globs where "**/" spans zero or more directories and
// a trailing "**" anything below.
func matchAny(f string, globs []string) bool {
	for _, g := range globs {
		g = strings.TrimSpace(g)
		if g == "" {
			continue
		}
		re := "^" + strings.NewReplacer(`\*\*/`, `(.*/)?`, `\*\*`, `.*`, `\*`, `[^/]*`, `\?`, `.`).Replace(regexp.QuoteMeta(g)) + "$"
		if ok, _ := regexp.MatchString(re, f); ok {
			return true
		}
	}
	return false
}
