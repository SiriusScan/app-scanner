package nmap

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SiriusScan/app-scanner/internal/nse"
)

// Use a local fake executable: these regressions must never probe the network.
func TestNmapArgumentsPathAndScriptFailureFallback(t *testing.T) {
	for _, fail := range []bool{false, true} {
		name := "absolute_arguments_path"
		if fail {
			name = "script_failure_falls_back_to_service_detection"
		}
		t.Run(name, func(t *testing.T) {
			root := nmapFixtureScripts(t, "banner")
			evaluated, err := filepath.EvalSymlinks(root)
			if err != nil {
				t.Fatal(err)
			}
			root = evaluated
			oldWD, err := os.Getwd()
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Chdir(root); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chdir(oldWD) })
			argsPath := filepath.Join(root, "modules", "nmap", "args", "args.txt")
			if err := os.MkdirAll(filepath.Dir(argsPath), 0755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(argsPath, []byte("http.max-connections=1\n"), 0600); err != nil {
				t.Fatal(err)
			}
			capture := filepath.Join(root, "calls")
			t.Setenv("NMAP_TEST_CALLS", capture)
			t.Setenv("PATH", root+string(os.PathListSeparator)+os.Getenv("PATH"))
			script := "#!/bin/sh\nprintf '%s\\n' CALL \"$@\" >> \"$NMAP_TEST_CALLS\"\n"
			if fail {
				// Fail only when --script is passed; succeed on the -sV fallback.
				script += "case \"$*\" in *--script*) echo 'NSE: failed to initialize the script engine' >&2; exit 1;; esac\nprintf '<nmaprun/>\\n'\n"
			} else {
				script += "printf '<nmaprun/>\\n'\n"
			}
			if err := os.WriteFile(filepath.Join(root, "nmap"), []byte(script), 0700); err != nil {
				t.Fatal(err)
			}
			out, err := executeNmapWithConfig(ScanConfig{
				Target: "192.0.2.1", PortRange: "22", ScriptList: []string{"banner"}, Ctx: context.Background(),
			})
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !strings.Contains(out, "<nmaprun/>") {
				t.Fatalf("expected XML output, got %q", out)
			}
			calls, err := os.ReadFile(capture)
			if err != nil {
				t.Fatal(err)
			}
			wantCalls := 1
			if fail {
				wantCalls = 2
			}
			if strings.Count(string(calls), "CALL\n") != wantCalls {
				t.Fatalf("expected %d execution(s), got %s", wantCalls, calls)
			}
			bannerPath := filepath.Join(nse.ScriptsDir(nse.NSEBasePath), "banner.nse")
			if !strings.Contains(string(calls), "--script\n"+bannerPath+"\n--script-args-file\n"+argsPath+"\n") {
				t.Fatalf("expected resolved script path %q and absolute arguments path %q, got %s", bannerPath, argsPath, calls)
			}
		})
	}
}

func nmapFixtureScripts(t *testing.T, scripts ...string) string {
	t.Helper()
	base := t.TempDir()
	oldBase := nse.NSEBasePath
	nse.NSEBasePath = base
	t.Cleanup(func() { nse.NSEBasePath = oldBase })
	dir := nse.ScriptsDir(base)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range scripts {
		if err := os.WriteFile(filepath.Join(dir, name+".nse"), []byte("-- fixture\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return base
}

func TestExecutionRechecksScriptsAcrossSelections(t *testing.T) {
	for _, tc := range []struct {
		name               string
		scripts, protocols []string
	}{
		{"explicit", []string{"banner"}, nil},
		{"wildcard", []string{"*"}, nil},
		{"protocol", nil, []string{"fixture-protocol"}},
		{"protocol_without_candidates", nil, []string{"unmatched"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := nmapFixtureScripts(t, "banner")
			manifest := `{"scripts":{"banner":{"path":"scripts/banner.nse","protocol":"fixture-protocol"}}}`
			if err := os.WriteFile(filepath.Join(base, "defaults.json"), []byte(`{"schema_version":1,"nse":{"default_scripts":["banner"]}}`), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(base, "manifest.json"), []byte(manifest), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(base, "nmap"), []byte("#!/bin/sh\nprintf '%s\n' \"$@\"\n"), 0o700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", base+string(os.PathListSeparator)+os.Getenv("PATH"))
			cfg := ScanConfig{Target: "192.0.2.1", PortRange: "22", ScriptList: tc.scripts, Protocols: tc.protocols, Ctx: context.Background()}
			if tc.name == "protocol_without_candidates" {
				// A local fallback file exists, but it wasn't selected.
				if err := os.WriteFile(filepath.Join(nse.ScriptsDir(base), "vulners.nse"), []byte("-- fixture"), 0o600); err != nil {
					t.Fatal(err)
				}
			} else {
				if _, err := nse.ResolveScriptEntry(base, "banner"); err != nil {
					t.Fatal(err)
				}
				bannerPath := filepath.Join(nse.ScriptsDir(base), "banner.nse")
				if out, err := executeNmapWithConfig(cfg); err != nil || !strings.Contains(out, "--script\n"+bannerPath+"\n") {
					t.Fatalf("available script not selected with resolved path %q: %q, %v", bannerPath, out, err)
				}
				if err := os.Remove(filepath.Join(nse.ScriptsDir(base), "banner.nse")); err != nil {
					t.Fatal(err)
				}
			}
			if out, err := executeNmapWithConfig(cfg); err != nil || !strings.Contains(out, "-sV\n") || strings.Contains(out, "--script") {
				t.Fatalf("expected service detection only: %q, %v", out, err)
			}
		})
	}
}

func TestNmapAddsIPv6FlagForIPv6LiteralTargets(t *testing.T) {
	for _, tc := range []struct {
		target   string
		wantIPv6 bool
	}{
		{"2001:db8::1", true},
		{"::1", true},
		{"192.0.2.1", false},
		{"example.com", false},
	} {
		t.Run(tc.target, func(t *testing.T) {
			base := nmapFixtureScripts(t, "banner")
			if err := os.WriteFile(filepath.Join(base, "nmap"), []byte("#!/bin/sh\nprintf '%s\\n' \"$@\"\n"), 0o700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", base+string(os.PathListSeparator)+os.Getenv("PATH"))
			out, err := executeNmapWithConfig(ScanConfig{
				Target: tc.target, PortRange: "22", ScriptList: []string{"banner"}, Ctx: context.Background(),
			})
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			hasFlag := strings.Contains("\n"+out, "\n-6\n")
			if hasFlag != tc.wantIPv6 {
				t.Fatalf("target %q: has -6 = %v, want %v; args:\n%s", tc.target, hasFlag, tc.wantIPv6, out)
			}
		})
	}
}

func TestNmapEmbeddedArgsFallbackWhenDiskFileMissing(t *testing.T) {
	if len(embeddedArgsTxt) == 0 {
		t.Fatal("embedded args.txt must not be empty")
	}
	fallbackPath := resolveArgsFilePathFrom(nil)
	if fallbackPath == "" {
		t.Fatal("expected embedded fallback args.txt path when no on-disk paths exist")
	}
	got, err := os.ReadFile(fallbackPath)
	if err != nil {
		t.Fatalf("failed to read materialized embedded args file %q: %v", fallbackPath, err)
	}
	if string(got) != string(embeddedArgsTxt) {
		t.Fatalf("materialized args file content mismatch: got %q", string(got))
	}

	// Verify executeNmapWithConfig also passes --script-args-file with a valid file
	// when running from a directory with no relative modules/nmap/args/args.txt.
	base := nmapFixtureScripts(t, "banner")
	oldWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if chdirErr := os.Chdir(base); chdirErr != nil {
		t.Fatal(chdirErr)
	}
	t.Cleanup(func() { _ = os.Chdir(oldWD) })
	if writeErr := os.WriteFile(filepath.Join(base, "nmap"), []byte("#!/bin/sh\nprintf '%s\\n' \"$@\"\n"), 0o700); writeErr != nil {
		t.Fatal(writeErr)
	}
	t.Setenv("PATH", base+string(os.PathListSeparator)+os.Getenv("PATH"))
	out, err := executeNmapWithConfig(ScanConfig{
		Target: "192.0.2.1", PortRange: "22", ScriptList: []string{"banner"}, Ctx: context.Background(),
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	var argsFileArg string
	for i := 0; i < len(lines)-1; i++ {
		if lines[i] == "--script-args-file" {
			argsFileArg = lines[i+1]
			break
		}
	}
	if argsFileArg == "" {
		t.Fatalf("expected --script-args-file in nmap args:\n%s", out)
	}
	content, err := os.ReadFile(argsFileArg)
	if err != nil || !strings.Contains(string(content), "vulners.showall=true") {
		t.Fatalf("args file %q unreadable or missing expected defaults: err=%v content=%q", argsFileArg, err, string(content))
	}
}
