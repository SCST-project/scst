# Repository scripts

| Directory | Tools and entry points |
| --- | --- |
| `source/` | `list-source-files`, `list-non-source-files`, `clean-source-tree`, `list-double-blank-lines`, and `run-shellcheck` (`make shellcheck`). |
| `kernel/` | `generate-kernel-patch`, `generate-patched-kernel`, `run-regression-tests`, `kernel-matrix`, `qla2xxx.py`, `sign-modules`, patch filters, and shared kernel/RPM helpers. |
| `release/` | `generate-release-archive` (`make release-archive`), `build-rpm-artifacts` (`make rpm-artifacts`), `prepare-package-release`, and `update-version`. |
| `runtime/` | `monitor-interrupt-rate`, `monitor-memory-usage`, `blockdev-perftest`, and `test-persistent-reservation`. |
| `ci/` | CI image and guest preparation, VM execution, and associated configuration. |
| `kunit/` | KUnit inventory, labels, runner, and tooling tests; see [the KUnit guide](../doc/KUNIT.md). |
| `policy/` | OSA-K project, analyzer choices, coverage and diagnostic policies. |
| `coccinelle/`, `cppcheck/` | SCST parser and kernel API models. |
| `sparse_smatch/patches/` | Smatch frontend fix for kernel headers. |
| `scs_lint/` | SCST code style rules (`make scs_lint`); see [SCS](../doc/scs.md). |
| `tests/` | Build operation and native model fixtures. |

Use Make targets from the repository root unless a component workflow says
otherwise. Direct scripts retain their working-directory conventions:
`generate-kernel-patch` and `update-version` use the SCST root, while archive
generation and source inventory use the requested or current source directory.
Module Makefiles invoke `sign-modules` from the directory containing modules.
Consult each script's argument handling before invoking it.

`kernel/run-regression-tests` prepares kernel trees and runs compatibility
builds. The maintained
kernel matrix is `ABT_KERNELS` in `nightly/conf/nightly.conf`; the CI subset is
selected through `kernel/kernel-matrix` and `.github/kernel-matrix.conf`.

Run `python3 -m unittest discover -s scripts/kernel -p 'test_*.py'` to check
kernel preparation using temporary patch and Makefile fixtures, without
downloading or compiling a kernel.

`kernel/qla2xxx.py` tracks upstream QLogic commits, compares committed Linux
and SCST driver trees, audits residual differences with an optional kernel
profile, and exports mail patches with SCST paths. It uses
local repositories and never applies patches itself. See
[Tracking upstream qla2xxx](../doc/QLA2XXX-UPSTREAM.md) for commands, provenance,
merge review, and resuming an update.

`kernel/extract-qla2xxx-orig` and `kernel/generate-qla2xxx-in-tree-patches`
prepare upstream sources and full driver diffs for kernel embedding. Invoke
them from `qla2x00t-32gbit/` with a kernel version argument; source caches and
generated patches remain there. `generate-kernel-patch` calls the latter.
These helpers can download sources; they are separate from the read-only
Git tracker. The legacy `qla2x00t/` helpers retain their existing locations.

Some helpers modify source trees, generated artifacts, or live devices:
`source/clean-source-tree` removes untracked and ignored files; kernel helpers
can download, patch, build, or sign; release helpers can update versions or
write packages. Runtime benchmarks and reservation exercises require a
deliberately selected disposable device. The runtime monitors only observe
host counters. See the root [repository guidance](../AGENTS.md) for operational
boundaries.

Follow [the local checks](../CONTRIBUTING.md#local-checks) when editing tools.
`make shellcheck` selects Bash scripts under all of `scripts/` using paths
recorded in `HEAD`. Check newly added or renamed paths explicitly before
committing; sourced libraries, POSIX shell scripts, and callers outside
`scripts/` also need the checks described there.

## Local analysis

Use the current `main` branch of [OSA-K](https://github.com/lnocturno/osa-k).
Run these commands from the SCST root with Git and Python 3.14 or newer
(including `compression.zstd`) available.

```sh
git clone --depth 1 --branch main https://github.com/lnocturno/osa-k.git ../osa-k
export OSA_K="$PWD/../osa-k/osa-k"
make lint-test
make analyzer-policy ANALYZER=checkpatch
```

Update an existing checkout with `git -C ../osa-k pull --ff-only`. Make
defaults to `osa-k` on PATH. The kit runs the analyzers and owns report
formats, policy validation and diagnostic matching. See its
[installation guide](https://github.com/lnocturno/osa-k/blob/main/doc/INSTALLATION.md)
for native dependencies.

```sh
"$OSA_K" project validate --config-dir scripts/policy --project scst --format json
"$OSA_K" project plan --config-dir scripts/policy --project scst --format json
"$OSA_K" project probe --config-dir scripts/policy --project scst
```

Validation lists the declared variable names in `build_variables`. Use
`checks.<tool>.max_jobs` in the plan to budget workers. Checkpatch uses
one worker. A null limit leaves the budget to the caller. The probe
checks tool availability.

| Make target | Inputs and requirements |
| --- | --- |
| `checkpatch` | Maintained C files and headers. Provide Perl and the Linux scripts with their data files in `CHECKPATCH_PATH`. |
| `coccicheck` | The same sources. Provide `spatch` with Python support, `cpp`, access to `pidfd_open` and Linux rules in `COCCINELLE_DIR`. |
| `sparse`, `smatch` | Kbuild runs each checker on kernel sources, including KUnit. Set `SMATCH_DATA_DIR` if Smatch's data files are outside its search path. |
| `cppcheck`, `csa`, `clang-tidy` | Kernel and userspace compilation commands. Install Cppcheck 2.22 or newer, Clang, or clang-tidy with PyYAML and LibYAML as appropriate. |
| `all-lint` | Run SCST code style and all seven tools. The kit shares one compiler export across the three compilation database consumers. |
| `lint-test` | Validate project operations and run isolated build and policy tests. |
| `analyzer-tests` | Exercise SCST's Cppcheck and Coccinelle models in temporary Git projects with a C compiler and both tools. |

For a standalone Checkpatch run, fetch a snapshot with its dictionaries
and documentation into a fresh directory.

```sh
work=$(mktemp -d)
"$OSA_K" fetch checkpatch --revision master --output "$work/checkpatch"
export CHECKPATCH_PATH="$work/checkpatch/scripts"
make checkpatch
```

To check a single Coccinelle rule against one file, use
`"$OSA_K" run coccicheck --config-dir scripts/policy --project scst --rule FILE scst/src/scst_lib.c`.
Replace `FILE` with the path to the semantic patch.

### Scope and builds

[scripts/policy/project.json](policy/project.json) selects tracked C files
and headers for SCST, iSCSI and iSER, the 32 Gbit QLogic target, SRPT,
SCST local, FCST and the userspace programs. It excludes conftests and
generated `*.mod.c` files. The QLogic base driver is built as a dependency.
Its sources and the alternative `qla2x00t/` tree are outside SCST's analysis
scope. Define each whole-path pattern once under `source_groups` in
`policy/project.json`. Each tool lists the group names it needs in
`required_coverage` in `policy/<tool>/config.json`. Sparse and Smatch require
eight module groups and six KUnit groups. The other five tools also require
five userspace groups. A full scan fails if any required group has no
completed input. Use `make analyzer-policy` to inspect the resolved policies.
Keep diagnostic exceptions specific to the source and rule, with a reason.
The parser models in `coccinelle/` and `cppcheck/` are separate from exceptions.

For kernel builds set `KDIR` to a prepared build tree with `CONFIG_KUNIT=y`
or `m`, module build dependencies and the Linux
`scripts/clang-tools/gen_compile_commands.py` exporter. The default tree is
`/lib/modules/$(uname -r)/build`. Use a disposable checkout for builds.
[scripts/analysis.py](analysis.py) runs the component recipes in dependency
order with all KUnit suites enabled. These commands create build products
without generating signing keys, installing or loading modules, or executing
KUnit tests. OSA-K serializes build operations on `.osa-k/build.lock`.

```sh
export KDIR=/path/to/kernel/build BUILD_JOBS=8
make compile-commands
make all-lint
```

SCST checks the objects visited by Kbuild with `C=2` and compares the
source inventory with the commands read through `modules.order` and
`.mod` files. SCST passes each quoted Kbuild command and each userspace
argument vector unchanged to ProjectOps. OSA-K removes bare chains of
`env`, `ccache` and `sccache` before publishing direct compiler arguments.
Launcher options, inline environment assignments and response files fail
the export. Set variables in the build environment and expand response
files first.

`make compile-commands` writes
`compile_commands.json` for editors. To reuse an export across separate
OSA-K processes, keep the target manifest with the database. Verify the
pair and the KUnit selection before starting the analyzer.

```sh
work=$(mktemp -d)
"$OSA_K" project compile-commands --config-dir scripts/policy --project scst \
    --output "$work/compile_commands.json" --format json > "$work/export.json" &&
"$OSA_K" project verify-commands --project scst \
    --expect-build KUNIT_TEST=y --expect-build KUNIT_LABEL=ALL \
    --compile-commands "$work/compile_commands.json" --compile-manifest "$work/export.json" &&
"$OSA_K" run cppcheck --config-dir scripts/policy --project scst \
    --compile-commands "$work/compile_commands.json" --compile-manifest "$work/export.json" \
    --require-coverage --audit
```

## SCST code style

`make scs_lint` checks [SCS.1](../doc/scs.md#scs1-kunit-visibility-annotations)
in all preprocessor branches. It reads the shared project scope directly
and runs independently of OSA-K. Use
`scripts/scs_lint/run_scs_lint.sh path/to/file.c` for explicit inputs.
The wrapper uses `uv` and Python 3.11+ with Tree-sitter. Reports are saved
in `.cache/lint/scs_lint.{log,json}`. `make scs-lint-test` runs the style
rule and CLI fixtures.

## Analyzer CI

[Static analyzers](../.github/workflows/analyzers.yml) checks out SCST
and the current GitHub `main` of OSA-K side by side for each native job.
The job records the resolved OSA-K commit in `evidence/osa-k.commit`.
The [Dockerfile](ci/analyzers.Dockerfile) defines the dependencies for each
tool. The workflow mounts the kit read-only at `/opt/osa-k` and runs
[ci/analyze](ci/analyze) with networking disabled. To reproduce a job,
use the workflow's build and run commands from the parent of both
checkouts with the same analyzer name and a fresh evidence directory.

Each native check requires positive coverage and saves an audited run.
The runner verifies the whole selection, both Git commits and the observed
exit status before returning it. For Cppcheck, CSA and clang-tidy,
`osa-k run` exports the database once within the job. The runner verifies
`KUNIT_TEST=y` and `KUNIT_LABEL=ALL` in the resulting report.
Sparse and Smatch use Kbuild directly. Exit 1 means active findings
and 2 means an incomplete check or failed verification.
Make maps both failures to 2. CI retains the complete
invocation under `evidence/run` even on failure. Local runs print a directory
under `.osa-k/reports/`. Start with `reports/<tool>/summary.log` inside it.
Inspect raw diagnostics, suppressed findings and reported coverage limits
before changing policy. Standalone macro definition limitations are recorded
separately from blocking invocation and surrounding-code parse failures.

Set `current` to the saved run directory. For a clang-tidy run, inspect
the verified summary and then the full diagnostics.

```sh
"$OSA_K" report verify --run "$current" --format json --examples 3
"$OSA_K" report findings --run "$current" --analyzer clang-tidy --format json
```

In `runs.<tool>`, `findings` counts active findings. Compare `coverage`
with the intended scope. `diagnostics.occurrences` counts native hits
including suppressed ones and `diagnostics.examples` shows up to three
active examples per tool with `--examples 3`. Use `timing` and
`slowest_operations` to locate expensive phases, rules and batches.

Use the saved run to review the effective warning options and skipped
Coccinelle rules. For clang-tidy, an explicit `-Wsign-compare` or
`-Werror=sign-compare` after `-Wno-sign-compare` cancels that exception.
The Coccinelle audit lists skipped rules and their reasons. The baseline
comparison shows which entries were added or removed.

```sh
"$OSA_K" policy audit clang-tidy --run "$current" --format json
"$OSA_K" policy audit coccicheck --run "$current" --baseline "$previous" --format json
```
