# Repository scripts

| Directory | Tools and entry points |
| --- | --- |
| `source/` | `list-source-files`, `list-non-source-files`, `clean-source-tree`, `list-double-blank-lines`, and `run-shellcheck` (`make shellcheck`). |
| `kernel/` | `generate-kernel-patch`, `generate-patched-kernel`, `run-regression-tests`, `kernel-matrix`, `qla2xxx.py`, `sign-modules`, patch filters, and shared kernel/RPM helpers. |
| `release/` | `generate-release-archive` (`make release-archive`), `build-rpm-artifacts` (`make rpm-artifacts`), `prepare-package-release`, and `update-version`. |
| `runtime/` | `monitor-interrupt-rate`, `monitor-memory-usage`, `blockdev-perftest`, and `test-persistent-reservation`. |
| `ci/` | CI image and guest preparation, VM execution, and associated configuration. |
| `kunit/` | KUnit inventory, labels and runner. See [the KUnit guide](../doc/KUNIT.md). |
| `policy/` | OSA-K project, analyzer choices, coverage and diagnostic policies. |
| `coccinelle/`, `cppcheck/` | SCST parser and kernel API models. |
| `sparse_smatch/patches/` | Smatch frontend fix for kernel headers. |
| `scs_lint/` | [SCST code style rules](../doc/scs.md) (`make scs_lint`). |

Use Make targets from the repository root unless a component workflow says
otherwise. Direct scripts retain their working-directory conventions:
`generate-kernel-patch` and `update-version` use the SCST root, while archive
generation and source inventory use the requested or current source directory.
Module Makefiles invoke `sign-modules` from the directory containing modules.
Consult each script's argument handling before invoking it.

Run `scripts/release/update-version MAJOR MINOR PATCH [SUFFIX]` to update the
component versions and release dates. The script uses today's date by default.
To prepare a release in advance, set `SCST_RELEASE_DATE` to the planned date
in `YYYY-MM-DD` format.

`kernel/run-regression-tests` prepares kernel trees and runs compatibility
builds. The maintained
kernel matrix is `ABT_KERNELS` in `nightly/conf/nightly.conf`; the CI subset is
selected through `kernel/kernel-matrix` and `.github/kernel-matrix.conf`.

For a CentOS Stream preview build, use the kernel RPM version and release
followed by `^CentOS^` and the RHEL major and minor from `Makefile.rhelver`.
For example, from the repository root run

```sh
scripts/kernel/run-regression-tests -l '5.14.0-775.el9^CentOS^9.10' '6.12.0-295.el10^CentOS^10.4'
```

Stream mirrors rotate old builds out. Keep the source RPMs in
`$HOME/software/downloads` to repeat the checks. The RHEL minor selects
the backports in the generated patches, so an earlier development build
with the same minor may lack required changes.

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

## SCST linters

`make lint` runs the project's own linters locally and in CI.
OSA-K and `make shellcheck` run separately.

- `scs_lint` checks [SCST code style](../doc/scs.md) in all preprocessor
  branches of tracked project C files and headers. It uses `uv`, Python 3.11+
  and Tree-sitter. Reports go to `.cache/lint/scs_lint.{log,json}`.
  Use `scripts/scs_lint/run_scs_lint.sh path/to/file.c` for specific files.

## Local analysis

Use the current `main` branch of [OSA-K](https://github.com/lnocturno/osa-k).
Install [the dependencies for your analyzers](https://github.com/lnocturno/osa-k/blob/main/doc/INSTALLATION.md),
including Git and Python 3.14+ with `compression.zstd`. From the SCST root,
run the bundled Checkpatch on the full source scope.

```sh
git clone --depth 1 --branch main https://github.com/lnocturno/osa-k.git ../osa-k
export OSA_K="$PWD/../osa-k/osa-k"
"$OSA_K" run checkpatch --config-dir scripts/policy --project scst --require-coverage --audit
```

For an existing checkout, use `git -C ../osa-k pull --ff-only` instead
of cloning. Replace `checkpatch` in the last command with `coccicheck`,
`sparse`, `smatch`, `cppcheck`, `csa` or `clang-tidy`. To run them all,
[prepare a kernel build tree](#scope-and-builds) and select the Linux rules.

```sh
export KDIR=/path/to/kernel/build BUILD_JOBS=8
export COCCINELLE_DIR=/path/to/linux/scripts/coccinelle
"$OSA_K" run all --config-dir scripts/policy --project scst --require-coverage --audit
```

`KDIR` selects the kernel tree for SCST builds. OSA-K looks for
Coccinelle rules under `$KERNEL_BUILD/scripts` or in installed kernel trees.
Set `COCCINELLE_DIR` to override that search.
See [analyzer options](https://github.com/lnocturno/osa-k/blob/main/doc/ANALYZERS.md)
for individual files, rules and tool requirements.

### Scope and builds

[scripts/policy/project.json](policy/project.json) selects tracked C files
and headers for SCST, iSCSI and iSER, the 32 Gbit QLogic target, SRPT,
SCST local, FCST and the userspace programs. It excludes conftests and
generated `*.mod.c` files. The QLogic base driver is built as a dependency.
Its sources and the alternative `qla2x00t/` tree are outside SCST's analysis
scope. Define each whole-path pattern once under `source_groups` in
`policy/project.json`. The same file defines two `coverage_sets`. Select one
with `coverage_set` in each `policy/<tool>/config.json`. Sparse and Smatch
use `module` for eight module groups and six KUnit groups. The other five
tools use `all`, which also requires five userspace groups. The source
scope selects eligible paths independently of those requirements.
A full scan fails if any required group has no
completed input. Use `make analyzer-policy` to inspect the resolved policies
or `make analyzer-policy ANALYZER=cppcheck` to select one.
Keep diagnostic exceptions specific to the source and rule, with a reason.
The parser models in `coccinelle/` and `cppcheck/` are separate from exceptions.

SCST selects checks and sets their options in each analyzer's
`policy/<tool>/config.json`. Checkpatch uses strict mode, a 100-column
limit and explicit `version_comparisons` for upstream and distribution
kernels. Coccinelle skips rules that lack report mode.

Cppcheck uses the exhaustive check level and reports inconclusive
findings and missing includes. SCST lists `unusedFunction` in `enabled`
for complete kernel and userspace profiles. Keep exceptions for
out-of-scope consumers on individual symbols and document the caller.

CSA also checks nullability. Clang-tidy accepts boolean tests such as
`if (strcmp(a, b))` and flags invalid comparisons such as
`if (strcmp(a, b) == 42)`. Only the three userspace debug wrappers may
include `../include/debug.c` without a suspicious-include diagnostic.
Each exception names its caller, the exact include line and the diagnostic.

Clang-tidy rejects assignments in `if` conditions, including assignments in
macro arguments. The exceptions cover the four SCST cache initializers
and specific kernel helpers for interrupt flags, static keys, one-time
actions and wait timeouts. Each exception names the defining tree, file
and macro. The last expansion note must point to the assignment inside
that macro. The caller and its arguments remain checked.

Two clang-tidy checks need further review before enabling them.

- `bugprone-implicit-widening-of-multiplication-result` flags kernel
  timeouts and byte offsets. Each call site needs a review of input
  bounds and intermediate widths even when constant products are ignored.
- `bugprone-unchecked-string-to-number-conversion` covers kernel
  `sscanf` formats and userspace option parsing. Review each accepted
  input format and its error handling before changing these parsers.

For kernel builds set `KDIR` to a prepared build tree with `CONFIG_KUNIT=y`
or `m`, module build dependencies and the Linux
`scripts/clang-tools/gen_compile_commands.py` exporter. The default tree is
`/lib/modules/$(uname -r)/build`. Use a disposable checkout for builds.

Userspace builds use `CC` directly. Set `PASS_CC_TO_MAKE=1` to pass `CC`
to Kbuild too. For [Clang](../README.clang), use a kernel tree prepared
with Clang and run `export PASS_CC_TO_MAKE=1 CC=clang` before analysis.

[scripts/analysis.py](analysis.py) builds components in dependency order
with all KUnit suites enabled. It creates build products without generating
signing keys, installing or loading modules, or running tests. OSA-K
serializes builds on `.osa-k/build.lock`.

Before compiling, `build_context` runs `make -s -f scripts/analysis.mk kunit-sources`.
The recipe combines the module paths in
[`modules.mk`](../scst/src/kunit/modules.mk) with their test objects in
[`objects.mk`](../scst/src/kunit/objects.mk). SCST compares the result with
all Git-tracked C files under `kunit/` directories, including shared fixtures.
Missing, extra or duplicate entries stop analysis before the build.
OSA-K records the checked list in `required_sources.kernel`.
The compiler export must include each file. Full compiler-based and
Kbuild checks must complete every one even when the file's coverage
group already has another completed input.

SCST checks the objects visited by Kbuild with `C=2` and compares the
source inventory with the commands read through `modules.order` and
`.mod` files. Sparse and Smatch use Kbuild directly. A full OSA-K run
shares one compiler export across Cppcheck, CSA and clang-tidy.
Use `make compile-commands` to write `compile_commands.json` for editors or follow the
[OSA-K guide](https://github.com/lnocturno/osa-k/blob/main/doc/PROJECT_CLI.md#share-one-export-across-jobs)
to reuse a verified export across jobs.

## Analyzer CI

The [Static analyzers workflow](../.github/workflows/analyzers.yml) checks
out SCST and OSA-K `main` side by side for each native job. It records
the kit commit in `evidence/osa-k.commit` and runs [ci/analyze](ci/analyze)
offline in the [analyzer image](ci/analyzers.Dockerfile). To reproduce a job,
check out its SCST revision and the OSA-K revision in the artifact's
`osa-k.commit`. For Checkpatch this also selects the Linux script and
dictionaries. Run the workflow's build and run commands from the parent
of both checkouts with the same analyzer name and a fresh evidence directory.

For Checkpatch, export `GITHUB_EVENT_NAME` to match the job. For a PR,
check out the merge commit with both parents. Export its SHA as
`GITHUB_SHA` and the base SHA from the PR event as `PR_BASE_SHA`.

Each native check saves an audited run and requires positive coverage
unless OSA-K verifies an empty Checkpatch diff for a PR.
The runner verifies the selection, both Git commits, clean worktrees
and the observed exit status before returning it. For Cppcheck, CSA and clang-tidy,
`osa-k run` exports the database once within the job. The runner verifies
`KUNIT_TEST=y` and `KUNIT_LABEL=ALL` in the resulting report.

Open `reports/<tool>/summary.log` under `evidence/run/` in CI or the
local run directory printed by OSA-K under `.osa-k/reports/`. Review
[diagnostics](https://github.com/lnocturno/osa-k/blob/main/doc/REPORTS.md),
[coverage](https://github.com/lnocturno/osa-k/blob/main/doc/COVERAGE.md)
and [exceptions](https://github.com/lnocturno/osa-k/blob/main/doc/AUDIT.md)
before changing policy.
