// SPDX-License-Identifier: GPL-2.0-only
package testhost

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"scst-component-tests/internal/testcfg"
)

// Components locates the SCST programs and headers the live suites use.
// Empty fields in installed mode mean "not found".
type Components struct {
	Installed   bool
	ISCSIDaemon string
	FileioTgt   string
	IncludeDir  string
}

// Directories searched after PATH. Root's PATH under sudo or in CI often
// lacks /usr/local/sbin, and make install puts fileio_tgt in bin/scst.
var (
	iscsiDaemonDirs = []string{"/usr/sbin", "/usr/local/sbin"}
	fileioTgtDirs   = []string{"/usr/local/bin/scst", "/usr/bin/scst",
		"/usr/sbin", "/usr/local/sbin", "/usr/bin", "/usr/local/bin"}
	includeDirs = []string{"/usr/include/scst", "/usr/local/include/scst"}
)

// ResolveComponents returns the checkout's programs and headers, or looks up
// the installed ones on the host. It does not read sourceDir in installed
// mode.
func ResolveComponents(cfg testcfg.Config, sourceDir string) Components {
	exists := func(path string) bool {
		info, err := os.Stat(path)
		return err == nil && info.Mode().IsRegular()
	}
	return resolveComponents(cfg, sourceDir, exists, exec.LookPath)
}

func resolveComponents(cfg testcfg.Config, sourceDir string,
	exists func(string) bool, lookPath func(string) (string, error)) Components {
	if cfg.SCST != testcfg.SCSTInstalled {
		return Components{
			ISCSIDaemon: filepath.Join(sourceDir, "iscsi-scst/usr/iscsi-scstd"),
			FileioTgt:   filepath.Join(sourceDir, "usr/fileio/fileio_tgt"),
			IncludeDir:  filepath.Join(sourceDir, "scst/include"),
		}
	}
	c := Components{
		Installed:   true,
		ISCSIDaemon: findProgram(cfg.ISCSIDaemon, "iscsi-scstd", iscsiDaemonDirs, lookPath),
		FileioTgt:   findProgram(cfg.FileioTgt, "fileio_tgt", fileioTgtDirs, lookPath),
	}
	for _, dir := range includeDirs {
		if exists(filepath.Join(dir, "scst_user.h")) &&
			exists(filepath.Join(dir, "scst_const.h")) &&
			exists(filepath.Join(dir, "scst_itf_ver.h")) {
			c.IncludeDir = dir
			break
		}
	}
	return c
}

// findProgram keeps a configured path as it is, so that a wrong path fails
// when the program is started. A configured bare name is only searched on
// PATH.
func findProgram(configured, name string, dirs []string, lookPath func(string) (string, error)) string {
	if strings.ContainsRune(configured, '/') {
		return configured
	}
	if configured != "" {
		if path, err := lookPath(configured); err == nil {
			return path
		}
		return ""
	}
	if path, err := lookPath(name); err == nil {
		return path
	}
	for _, dir := range dirs {
		if path, err := lookPath(filepath.Join(dir, name)); err == nil {
			return path
		}
	}
	return ""
}
