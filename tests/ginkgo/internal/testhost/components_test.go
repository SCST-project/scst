// SPDX-License-Identifier: GPL-2.0-only
package testhost

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"

	"scst-component-tests/internal/testcfg"
)

func fakeExists(files ...string) func(string) bool {
	set := make(map[string]bool)
	for _, f := range files {
		set[f] = true
	}
	return func(path string) bool { return set[path] }
}

func fakeLookPath(found map[string]string) func(string) (string, error) {
	return func(name string) (string, error) {
		if path, ok := found[name]; ok {
			return path, nil
		}
		return "", exec.ErrNotFound
	}
}

func installedConfig() testcfg.Config {
	return testcfg.Config{SCST: testcfg.SCSTInstalled}
}

func TestCheckoutComponents(t *testing.T) {
	got := resolveComponents(testcfg.Config{SCST: testcfg.SCSTCheckout}, "/src",
		func(string) bool { t.Fatal("checked a file in checkout mode"); return false },
		func(string) (string, error) { t.Fatal("searched PATH in checkout mode"); return "", nil })
	want := Components{false, "/src/iscsi-scst/usr/iscsi-scstd", "/src/usr/fileio/fileio_tgt", "/src/scst/include"}
	if got != want {
		t.Fatalf("checkout components: got %+v, want %+v", got, want)
	}
}

func installedHeaders(dir string) []string {
	return []string{filepath.Join(dir, "scst_user.h"), filepath.Join(dir, "scst_const.h"),
		filepath.Join(dir, "scst_itf_ver.h")}
}

func TestInstalledLookupOrder(t *testing.T) {
	headers := append(installedHeaders("/usr/include/scst"), installedHeaders("/usr/local/include/scst")...)
	got := resolveComponents(installedConfig(), "/unused",
		fakeExists(headers...),
		fakeLookPath(map[string]string{
			"iscsi-scstd":                    "/opt/bin/iscsi-scstd",
			"/usr/local/bin/scst/fileio_tgt": "/usr/local/bin/scst/fileio_tgt",
			"/usr/bin/fileio_tgt":            "/usr/bin/fileio_tgt",
		}))
	want := Components{true, "/opt/bin/iscsi-scstd", "/usr/local/bin/scst/fileio_tgt", "/usr/include/scst"}
	if got != want {
		t.Fatalf("installed components: got %+v, want %+v", got, want)
	}
}

func TestInstalledFallbacks(t *testing.T) {
	got := resolveComponents(installedConfig(), "",
		fakeExists(installedHeaders("/usr/local/include/scst")...),
		fakeLookPath(map[string]string{"/usr/local/sbin/iscsi-scstd": "/usr/local/sbin/iscsi-scstd"}))
	want := Components{true, "/usr/local/sbin/iscsi-scstd", "", "/usr/local/include/scst"}
	if got != want {
		t.Fatalf("installed fallbacks: got %+v, want %+v", got, want)
	}
}

func TestInstalledFallbackSkipsNonExecutable(t *testing.T) {
	first, second := t.TempDir(), t.TempDir()
	t.Setenv("PATH", first)
	if err := os.WriteFile(filepath.Join(first, "fileio_tgt"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(second, "fileio_tgt")
	if err := os.WriteFile(want, nil, 0700); err != nil {
		t.Fatal(err)
	}
	if got := findProgram("", "fileio_tgt", []string{first, second}, exec.LookPath); got != want {
		t.Fatalf("found %q, want %q", got, want)
	}
}

func TestInstalledIncompleteHeaders(t *testing.T) {
	first := installedHeaders("/usr/include/scst")
	second := installedHeaders("/usr/local/include/scst")
	for i, missing := range first {
		t.Run(filepath.Base(missing), func(t *testing.T) {
			partial := slices.Concat(first[:i], first[i+1:])
			got := resolveComponents(installedConfig(), "", fakeExists(append(partial, second...)...), fakeLookPath(nil))
			if got.IncludeDir != "/usr/local/include/scst" {
				t.Fatalf("complete fallback ignored: %q", got.IncludeDir)
			}
			got = resolveComponents(installedConfig(), "", fakeExists(append(partial, second[i])...), fakeLookPath(nil))
			if got.IncludeDir != "" {
				t.Fatalf("accepted headers split between directories: %q", got.IncludeDir)
			}
		})
	}
}

func TestInstalledNothingFound(t *testing.T) {
	got := resolveComponents(installedConfig(), "", fakeExists(), fakeLookPath(nil))
	if got != (Components{Installed: true}) {
		t.Fatalf("found missing components: %+v", got)
	}
}

func TestInstalledExplicitPathsAreKept(t *testing.T) {
	cfg := installedConfig()
	cfg.ISCSIDaemon, cfg.FileioTgt = "/missing/iscsi-scstd", "/missing/fileio_tgt"
	got := resolveComponents(cfg, "", fakeExists(), fakeLookPath(map[string]string{
		"iscsi-scstd": "/usr/sbin/iscsi-scstd", "fileio_tgt": "/usr/bin/fileio_tgt"}))
	if got.ISCSIDaemon != cfg.ISCSIDaemon || got.FileioTgt != cfg.FileioTgt {
		t.Fatalf("configured paths replaced: %+v", got)
	}
}

func TestInstalledBareNameUsesPath(t *testing.T) {
	cfg := installedConfig()
	cfg.ISCSIDaemon = "iscsi-scstd-alt"
	got := resolveComponents(cfg, "", fakeExists(), fakeLookPath(map[string]string{"iscsi-scstd-alt": "/opt/x/iscsi-scstd-alt"}))
	if got.ISCSIDaemon != "/opt/x/iscsi-scstd-alt" {
		t.Fatalf("bare name not looked up on PATH: %+v", got)
	}
	got = resolveComponents(cfg, "", fakeExists(), fakeLookPath(map[string]string{
		"/usr/sbin/iscsi-scstd-alt": "/usr/sbin/iscsi-scstd-alt", "/usr/sbin/iscsi-scstd": "/usr/sbin/iscsi-scstd"}))
	if got.ISCSIDaemon != "" {
		t.Fatalf("bare name resolved outside PATH: %+v", got)
	}
}
