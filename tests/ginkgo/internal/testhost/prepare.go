// SPDX-License-Identifier: GPL-2.0-only
package testhost

import (
	"context"
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"scst-component-tests/internal/admin"
)

type RunProgram func(context.Context, time.Duration, ...string) (admin.Result, error)

// Options select the modules Prepare loads. With Installed, the modules
// installed for the running kernel are loaded through kmod; SourceDir and
// KernelDir are not used and Build is rejected.
type Options struct {
	Installed      bool
	SourceDir      string
	KernelDir      string
	Build          bool
	ISCSI          bool
	Jobs           int
	BuildTimeout   time.Duration
	CommandTimeout time.Duration
}

var moduleName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_-]*$`)

// Modules tracks only the SCST modules successfully loaded by Prepare.
type Modules struct {
	loaded []string
}

// Prepare loads checkout or installed modules under the suite's host lock and
// root checks. Build controls compilation of the checkout only; module
// preparation is always performed. Installed modules are taken as kmod
// resolves them for the running kernel, which includes weak-updates links,
// so their vermagic is reported but need not match the running kernel.
// CheckEmpty must inspect SCST through scstadmin and reject nonempty state.
// Existing modules remain loaded on build failure. No forced unload is used.
func (m *Modules) Prepare(ctx context.Context, opts Options, run RunProgram, checkEmpty func(context.Context) error, progress io.Writer) error {
	if len(m.loaded) != 0 {
		return fmt.Errorf("checkout modules have not been unloaded")
	}
	if opts.Installed && opts.Build {
		return fmt.Errorf("ginkgo-test-build builds the checkout and cannot be used with scst installed")
	}
	if !opts.Installed && !filepath.IsAbs(opts.SourceDir) || opts.CommandTimeout <= 0 ||
		opts.Build && (opts.Jobs < 1 || opts.BuildTimeout <= 0) {
		return fmt.Errorf("invalid module preparation options")
	}
	command := func(timeout time.Duration, args ...string) (string, error) {
		return runCommand(ctx, timeout, run, args...)
	}
	before, err := loadedModules(ctx, opts.CommandTimeout, run)
	if err != nil {
		return err
	}
	if before["scst"] {
		if err := checkEmpty(ctx); err != nil {
			return fmt.Errorf("refusing to replace configured SCST: %w", err)
		}
	}
	release, err := command(opts.CommandTimeout, "uname", "-r")
	if err != nil {
		return err
	}
	if release == "" || strings.ContainsAny(release, "/\n\r\t ") {
		return fmt.Errorf("invalid running kernel release %q", release)
	}
	if opts.Build {
		kdir := opts.KernelDir
		if kdir == "" {
			kdir = filepath.Join("/lib/modules", release, "build")
		}
		if !filepath.IsAbs(kdir) {
			return fmt.Errorf("KDIR must be absolute")
		}
		// Target drivers consume the core's Module.symvers, so build in order.
		// The local suite also runs the user-space fileio handler.
		targets := []string{"scst", "scst_local", "usr", "scstadm"}
		if opts.ISCSI {
			targets = []string{"scst", "iscsi", "scstadm"}
		}
		for _, target := range targets {
			fmt.Fprintf(progress, "Building %s for %s\n", target, release)
			if _, err := command(opts.BuildTimeout, "make", "-C", opts.SourceDir,
				fmt.Sprintf("-j%d", opts.Jobs), "KVER="+release, "KDIR="+kdir, target); err != nil {
				return err
			}
		}
	}
	modules := []struct{ name, path string }{
		{"scst", "scst/src/scst.ko"},
		{"scst_vdisk", "scst/src/dev_handlers/scst_vdisk.ko"},
		{"scst_user", "scst/src/dev_handlers/scst_user.ko"},
		{"scst_local", "scst_local/scst_local.ko"},
	}
	if opts.ISCSI {
		modules = append(modules[:2], struct{ name, path string }{"iscsi_scst", "iscsi-scst/kernel/iscsi-scst.ko"})
	}
	dependencies := make([][]string, len(modules))
	if opts.Installed {
		// kmod resolves the dependencies of installed modules.
		if err := inspectInstalled(command, opts.CommandTimeout, release, modules, progress); err != nil {
			return err
		}
	} else {
		for i, m := range modules {
			path := filepath.Join(opts.SourceDir, m.path)
			vermagic, err := command(opts.CommandTimeout, "modinfo", "-F", "vermagic", path)
			if err != nil {
				if !opts.Build {
					return fmt.Errorf("cannot inspect %s; use ginkgo-test-build if modules have not been built: %w", path, err)
				}
				return err
			}
			fields := strings.Fields(vermagic)
			if len(fields) == 0 || fields[0] != release {
				return fmt.Errorf("%s was not built for running kernel %s: vermagic=%q", path, release, vermagic)
			}
			deps, err := command(opts.CommandTimeout, "modinfo", "-F", "depends", path)
			if err != nil {
				return err
			}
			if deps == "" {
				continue
			}
			for _, dep := range strings.Split(deps, ",") {
				if !moduleName.MatchString(dep) {
					return fmt.Errorf("invalid dependency %q for %s", dep, path)
				}
				if dep == "scst" {
					// Supplied by this checkout below.
					continue
				}
				if strings.HasPrefix(dep, "scst_") {
					return fmt.Errorf("unexpected SCST dependency %q", dep)
				}
				dependencies[i] = append(dependencies[i], dep)
			}
		}
	}
	// Recheck before unload: a different manager may have changed the host.
	before, err = loadedModules(ctx, opts.CommandTimeout, run)
	if err != nil {
		return err
	}
	if before["scst"] {
		if err := checkEmpty(ctx); err != nil {
			return fmt.Errorf("refusing to replace configured SCST: %w", err)
		}
	}
	// Direct insmod skips the runtime directories created by scst/src/Makefile
	// during installation. The PR directory is needed even for dummy devices.
	fmt.Fprintln(progress, "Preparing SCST runtime directories")
	if _, err := command(opts.CommandTimeout, "mkdir", "-p", "--",
		"/var/lib/scst/pr", "/var/lib/scst/dif_tags", "/var/lib/scst/vdev_mode_pages"); err != nil {
		return err
	}
	for i := len(modules) - 1; i >= 0; i-- {
		if before[modules[i].name] {
			fmt.Fprintf(progress, "Unloading %s\n", modules[i].name)
			if _, err := command(opts.CommandTimeout, "rmmod", modules[i].name); err != nil {
				return err
			}
		}
	}
	for i, module := range modules {
		for _, dep := range dependencies[i] {
			if _, err := command(opts.CommandTimeout, "modprobe", "--", dep); err != nil {
				return err
			}
		}
		var args []string
		if opts.Installed {
			fmt.Fprintf(progress, "Loading %s (installed)\n", module.name)
			args = []string{"modprobe", "--first-time", "--", module.name}
		} else {
			fmt.Fprintf(progress, "Loading %s from checkout\n", module.name)
			args = []string{"insmod", filepath.Join(opts.SourceDir, module.path)}
		}
		if module.name == "scst_local" {
			args = append(args, "add_default_tgt=0")
		}
		if _, err := command(opts.CommandTimeout, args...); err != nil {
			return err
		}
		if opts.Installed {
			// --first-time rejects an already loaded module. An install
			// command can still succeed without inserting anything.
			loaded, err := loadedModules(ctx, opts.CommandTimeout, run)
			if err != nil {
				return err
			}
			if !loaded[module.name] {
				return fmt.Errorf("modprobe succeeded without loading %s", module.name)
			}
		}
		m.loaded = append(m.loaded, module.name)
	}
	return nil
}

// inspectInstalled requires each module to resolve to a file in the running
// kernel's module tree. It only reports the vermagic: distribution kmod
// packages are loaded on kABI-compatible kernels through weak-updates.
func inspectInstalled(command func(time.Duration, ...string) (string, error), timeout time.Duration,
	release string, modules []struct{ name, path string }, progress io.Writer) error {
	for _, m := range modules {
		path, err := command(timeout, "modinfo", "-n", m.name)
		if err != nil {
			return fmt.Errorf("installed module %s not found for running kernel %s: %w", m.name, release, err)
		}
		if !filepath.IsAbs(path) || filepath.Clean(path) != path ||
			!strings.HasPrefix(path, "/lib/modules/"+release+"/") && !strings.HasPrefix(path, "/usr/lib/modules/"+release+"/") {
			return fmt.Errorf("installed module %s resolves to %q, outside the module tree of running kernel %s", m.name, path, release)
		}
		vermagic, err := command(timeout, "modinfo", "-F", "vermagic", m.name)
		if err != nil {
			return err
		}
		fields := strings.Fields(vermagic)
		if len(fields) == 0 {
			return fmt.Errorf("installed module %s has no vermagic", m.name)
		}
		fmt.Fprintf(progress, "Using installed %s: %s (vermagic %s)\n", m.name, path, fields[0])
		if fields[0] != release {
			fmt.Fprintf(progress, "Note: %s vermagic %s differs from running kernel %s\n", m.name, fields[0], release)
		}
	}
	// Inspect every plan before replacing the current stack. Even a
	// selected transport must wait for its own probe and parameters.
	allowed := make(map[string]bool)
	for _, m := range modules {
		plan, err := command(timeout, "modprobe", "--show-depends", "--", m.name)
		if err != nil {
			return err
		}
		allowed[m.name] = true
		if err := checkModulePlan(m.name, plan, allowed); err != nil {
			return err
		}
	}
	return nil
}

func checkModulePlan(requested, plan string, allowed map[string]bool) error {
	found := false
	for line := range strings.SplitSeq(plan, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[0] == "builtin" {
			continue
		}
		// In particular, an arbitrary install command can load modules
		// that do not appear in the dependency list.
		if len(fields) < 2 || fields[0] != "insmod" || !filepath.IsAbs(fields[1]) {
			return fmt.Errorf("cannot verify modprobe plan for %s: %q", requested, line)
		}
		// kmod reports file names, including .ko.xz and .ko.zst.
		base, ext, _ := strings.Cut(filepath.Base(fields[1]), ".")
		if !moduleName.MatchString(base) || ext != "ko" && !strings.HasPrefix(ext, "ko.") {
			return fmt.Errorf("invalid module path in plan for %s: %q", requested, fields[1])
		}
		name := strings.ReplaceAll(base, "-", "_")
		if name == requested {
			found = true
		}
		if allowed[name] {
			continue
		}
		if strings.HasPrefix(name, "scst_") || strings.HasSuffix(name, "_scst") ||
			name == "fcst" || name == "ib_srpt" || name == "qla2x00tgt" {
			return fmt.Errorf("modprobe %s would also load unexpected SCST module %s", requested, name)
		}
	}
	if !found {
		return fmt.Errorf("modprobe plan does not insert %s", requested)
	}
	return nil
}

// Unload runs after spec cleanup, while the suite still owns its host lock.
// It also handles a partially completed Prepare, but leaves existing modules
// alone if Prepare failed before loading anything. Stop on the first failure.
func (m *Modules) Unload(ctx context.Context, timeout time.Duration, run RunProgram, checkEmpty func(context.Context) error, progress io.Writer) error {
	if len(m.loaded) == 0 {
		return nil
	}
	if err := checkEmpty(ctx); err != nil {
		return fmt.Errorf("refusing to unload SCST: %w", err)
	}
	for len(m.loaded) != 0 {
		name := m.loaded[len(m.loaded)-1]
		fmt.Fprintf(progress, "Unloading %s\n", name)
		if _, err := runCommand(ctx, timeout, run, "rmmod", name); err != nil {
			return err
		}
		loaded, err := loadedModules(ctx, timeout, run)
		if err != nil {
			return err
		}
		if loaded[name] {
			return fmt.Errorf("%s is still loaded after rmmod", name)
		}
		m.loaded = m.loaded[:len(m.loaded)-1]
	}
	return nil
}

func runCommand(ctx context.Context, timeout time.Duration, run RunProgram, args ...string) (string, error) {
	r, err := run(ctx, timeout, args...)
	if err != nil {
		return "", fmt.Errorf("host command: %w\n%s", err, r.String())
	}
	if r.ExitCode != 0 {
		return "", fmt.Errorf("host command: %s", r.String())
	}
	return strings.TrimSpace(r.Stdout), nil
}

func loadedModules(ctx context.Context, timeout time.Duration, run RunProgram) (map[string]bool, error) {
	out, err := runCommand(ctx, timeout, run, "lsmod")
	if err != nil {
		return nil, err
	}
	lines := strings.Split(out, "\n")
	if len(lines) == 0 || strings.Join(strings.Fields(lines[0]), " ") != "Module Size Used by" {
		return nil, fmt.Errorf("unexpected lsmod header")
	}
	modules := make(map[string]bool)
	for _, line := range lines[1:] {
		fields := strings.Fields(line)
		if len(fields) < 3 || !moduleName.MatchString(fields[0]) {
			return nil, fmt.Errorf("invalid lsmod row: %q", line)
		}
		modules[fields[0]] = true
	}
	return modules, nil
}
