# Repository scripts

The tools are grouped by purpose. Existing Make targets keep their names;
direct callers of a relocated script must use its new directory below.

| Directory | Tools and entry points |
| --- | --- |
| `source/` | `list-source-files`, `list-non-source-files`, `clean-source-tree`, `list-double-blank-lines`, and `run-shellcheck` (`make shellcheck`). |
| `kernel/` | `generate-kernel-patch`, `generate-patched-kernel`, `run-regression-tests`, `kernel-matrix`, `qla2xxx.py`, `sign-modules`, patch filters, and shared kernel/RPM helpers. |
| `release/` | `generate-release-archive` (`make release-archive`), `build-rpm-artifacts` (`make rpm-artifacts`), `prepare-package-release`, and `update-version`. |
| `runtime/` | `monitor-interrupt-rate`, `monitor-memory-usage`, `blockdev-perftest`, and `test-persistent-reservation`. |
| `ci/` | CI image and guest preparation, VM execution, and associated configuration. |
| `kunit/` | KUnit inventory, labels, runner, and tooling tests; see [the KUnit guide](../doc/KUNIT.md). |
| `policy/` | Reviewed shared analyzer input policy; exclusions carry their reasons. |
| `sparse_smatch/` | Native Kbuild analyzers (`make sparse`, `make smatch`) and CHECK records. |
| `coccinelle/` | Kernel semantic-patch report rules (`make coccicheck`). |
| `clang/`, `clang_tidy/` | Compilation database driver and native probes for Clang Static Analyzer and clang-tidy. |
| `cppcheck/` | Native analysis using captured compiler commands (`make cppcheck`). |
| `style/` | Whole-file Checkpatch analysis (`make checkpatch`). |
| `scs_lint/` | SCST code style rules (`make scs_lint`); see [SCS](../doc/scs.md). |
| `tests/` | Isolated regression fixtures for the shared analyzer helpers (`make lint-test`). |

Use Make targets from the repository root unless a component workflow says
otherwise. Direct scripts retain their working-directory conventions:
`generate-kernel-patch` and `update-version` use the SCST root, while archive
generation and source inventory use the requested or current source directory.
Module Makefiles invoke `sign-modules` from the directory containing modules.
Consult each script's argument handling before invoking it.

`kernel/run-regression-tests` prepares kernel trees and runs compatibility
builds. Static analyzers have separate Make targets and CI jobs. The maintained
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

## Shared analyzer source scope

Kernel-based analysis targets the current kernel selected in
[`ci/kernel.env`](ci/kernel.env). Older kernels remain supported for SCST builds,
but are outside analyzer compatibility support. Compilation database export
requires the current per-module Kbuild layout.

`lint_scope.py` reads [policy/common.json](policy/common.json) for full and
explicit-file selection. The loader rejects invalid or missing policy;
there are no environment-based extra exclusions.

Inspect the shared policy and eligible tracked files without running analyzers:

```sh
make analyzer-policy
make analyzer-policy ANALYZER_FORMAT=json
python3 -B scripts/analyzer_policy.py files
python3 -B scripts/analyzer_policy.py validate
```

The Python commands also accept `--format=json` and a policy name: `common`,
`sparse`, `smatch`, `coccicheck`, `cppcheck`, `clang`, `clang-tidy`, `checkpatch` or `scs_lint`.
Use `make analyzer-policy ANALYZER=smatch` to see the
effective input scope, source exception declarations and model hashes. A file
inventory does not establish analysis or build coverage. Declaration counts
are not suppression hit counts; native Cppcheck does not report hit counts.

| Input | Shared policy |
| --- | --- |
| `scst/`, `iscsi-scst/`, `srpt/`, `fcst/`, `scst_local/`, `usr/` | Include `.c` and `.h` files, subject to the exclusions below. |
| `qla2x00t-32gbit/qla2x00-target/` | Include the newer driver's SCST target portion. |
| KUnit sources under the included directories | Include regardless of the current `KUNIT_TEST` build setting. |
| `qla2x00t/` | Exclude the entire legacy QLogic tree. |
| The rest of `qla2x00t-32gbit/` | Exclude the upstream driver, including top-level `qla_target.c` and `qla_target.h`. |
| `iscsi-scst/conftest/`, `srpt/conftest/` | Exclude compiler capability probes. |
| Names ending in `.mod.c` | Exclude generated module metadata, even when explicitly requested. |
| Other directories and extensions | Outside the shared source scope. |

These are input exclusions. The helper does not filter diagnostic text or
discard findings from headers included by selected files. Cppcheck separately
classifies legacy/upstream QLogic header findings outside scope; the nested
SCST target and all frontend failures remain blocking. Selecting KUnit
sources does not enable them in a build; that needs the build configuration.

Full selection reads existing working-tree files listed in the Git index,
including staged new files. Missing and untracked files are omitted.

Explicit files may be untracked, but must exist and be within the same scope.
Both a path and its resolved symlink destination must be in scope.
Results are sorted and deduplicated.
An empty selection means there are no eligible inputs, not a completed scan.

## Shared process and log helpers

`lint_common.py` handles process-group cleanup, exit statuses and Make's
parallel jobserver. Drivers must check command results or use `check=True`.
The entry-point helper supports command tracing with `V=1` or `--verbose`.
Progress is separate from captured analyzer output.

Make targets use `analyzer_run.py` for the same `Start`, `Run`, `Result` and
`Reports` sections locally and in CI. Results show `PASS`, `FAIL` or `SKIP`,
grouped findings, coverage and separate build messages. GitHub Actions folds
policy, exception and model details; `V=1` expands them and traces commands.
Quiet commands report progress every 30 seconds, or animate a terminal spinner.
Coccinelle progress names the current rule; its report records rule durations.
The `.summary.log` is the readable result, `.execution.log` retains the complete
driver output, and `.run.json` identifies the current invocation and its status.
CI publishes `.summary.md` with findings and coverage in the job summary and
saves reports for every analyzer, including SCS. Nonzero native exits carry
their explanation separately from the final policy result.

Drivers save complete stdout/stderr under `.cache/lint/`. The helpers preserve
raw bytes without filtering. Reusing a log name replaces the previous report
by default; callers can preserve it with `truncate=False`. There is no automatic
log archive.

## Shared analyzer build lock

Drivers that modify build state must hold `lint_kbuild.build_lock(root)` while
resetting build logs and preparing or running the build. It serializes callers
within one worktree using `.cache/lint/kbuild.lock`; ordinary builds that do
not acquire it remain unprotected. Keep the lock file in place: closing its
descriptor releases the lock, including on exceptions.

## Sparse and Smatch

```sh
make -j8 sparse KDIR=/path/to/kernel/build KUNIT_TEST=y
make -j8 smatch KDIR=/path/to/kernel/build KUNIT_TEST=y
python3 -B scripts/sparse_smatch/smp.py sparse scst/src/scst_lib.c
```

These targets build the configured kernel modules with `C=2`, without
installing or loading them. The scope above applies, excluding userspace;
the upstream QLogic base is built only as a dependency. `KUNIT_TEST=y`
includes KUnit suites and requires a kernel with KUnit support.

Both targets analyze the full configured build. An explicitly selected C file
absent from the build is an error.

Source findings and incomplete analysis fail the targets. The Python driver
returns 0 for clean runs or empty selections, 1 for findings and 2 for
incomplete analysis; GNU Make maps recipe failures to 2.

Logs and JSON summaries are in `.cache/lint/{sparse,smatch}.{log,json}`.
Logs retain ignored warnings; summaries count total, ignored and remaining
findings and link to per-file results. A new run replaces its log and summary
but retains earlier per-file results.

Diagnostic exceptions are listed in [sparse.json](policy/sparse.json) and
[smatch.json](policy/smatch.json):

- Both tools: `array of flexible structures` in the build kernel's
  `include/uapi/scsi/fc/fc_els.h`.
- Smatch: `mixing irqsave and irq` in `dev_user_unjam_cmd()` in
  `scst/src/dev_handlers/scst_user_main.c`, and `user_reply_test()` in
  `scst/src/dev_handlers/kunit/user/suites/scst_user_cleanup_test.c`.
  Both choose matching IRQ operations under the same condition, which
  Smatch does not track across the pair.

Exceptions match exact paths, messages and functions where applicable.
There are no free-form ignore patterns; inspect reasons with
`make analyzer-policy ANALYZER=smatch`.

Install the selected checker; Smatch also needs matching `smatch_data`.
Smatch builds its own frontend and does not need standalone Sparse.
Use `SMATCH_DATA_DIR` if Smatch cannot find its installed data. The selected
kernel must accept the checker; recent kernels may require a newer frontend.

Build the CI tool environment with:

```sh
DOCKER_BUILDKIT=1 docker build -f scripts/ci/analyzers.Dockerfile \
    --build-arg ANALYZER_REFRESH="$(date +%s%N)" \
    --target sparse -t scst-analyzers:local .
```

Select `sparse`, `smatch`, `cppcheck`, `clang`, `clang-tidy`, `coccicheck` or `analyzer-tests` as the
target. BuildKit builds only the selected stage and its dependencies.
Sparse and Smatch follow the current `master` branches of
[bvanassche/sparse](https://github.com/bvanassche/sparse) and
[error27/smatch](https://github.com/error27/smatch), without version pins.
CI changes `ANALYZER_REFRESH` on each run and rerun to refresh the selected
source layer without invalidating its package or kernel layers. The local
command above does the same for `sparse` or `smatch`; omit this build argument
for other targets. Analyzer versions follow upstream or distribution updates
by default; pin an analyzer only to address a demonstrated compatibility problem.
Source fetches make up to three attempts with bounded low-speed waits and
backoff; exhausted failures still fail image preparation. Kernel headers and
checksums are in `ci/kernel.env` and `ci/kernel.SHA256SUMS`. The Smatch stage
includes the [Smatch frontend fix](sparse_smatch/patches/typeof-address-space.patch)
needed for current kernel RCU headers and an
[installation fix](sparse_smatch/patches/install-assets.patch) separating data
and manual-page targets. Distribution tool packages follow Fedora updates;
the whole environment is not version-locked. Tool provenance, including the
requested reference and actual fetched commit, is recorded under
`/usr/local/share/scst-ci/` inside the image.

## Coccinelle

```sh
make coccicheck KDIR=/path/to/kernel/build
# Or supply just the rules, without a prepared kernel:
make coccicheck COCCI_RULES_PATH=/path/to/scripts/coccinelle
```

Install `spatch` with Python support, the C preprocessor `cpp` used by iterator
models, and kernel rules from `scripts/coccinelle/`.
`COCCI_RULES_PATH` takes precedence over the kernel path. Rules declaring
`report` mode run on the shared source
scope, including userspace and KUnit files; other rules are listed as skipped.
No build is needed. The wrapper extends installed parser hints with SCST
contracts and current source definitions, without pinned macro hashes.
CI installs Fedora's `coccinelle` package without a version pin. Native model
tests for variadic macro arguments are temporarily skipped pending an upstream
Coccinelle fix; their names and reasons remain visible in analyzer-test reports.
Macro bodies and `_Generic` associations are not exhaustively analyzed;
there are no synthetic macro context checks. Errors matching a complete
standalone macro definition are retained as explicit coverage limitations.
Call-site errors, partial definitions, surrounding-code errors, missing
handling records and unfinished rules remain blocking.
Private rule copies retain report counters and record the narrow
`stream_open.cocci` compatibility adaptation. Native rules remain unchanged. Findings return
1; incomplete analysis returns 2 (Make maps either failure to 2).
Full output and per-rule coverage are in `.cache/lint/coccicheck.{log,json}`.

## Clang Static Analyzer and clang-tidy

```sh
make -j8 clang KDIR=/path/to/kernel/build KUNIT_TEST=y
make -j8 clang-tidy KDIR=/path/to/kernel/build KUNIT_TEST=y
```

Both targets use the same fresh compilation database exporter as Cppcheck.
The driver selects configured, tracked C files in the shared source scope,
including the userspace programs. It runs each compiler command in its recorded
directory, including multiple configurations of the same source. For local
replay with matching headers and generated files, use
`python3 -B scripts/clang/analyze.py clang --database compile_commands.json`
or substitute `clang-tidy`. CI always exports a fresh database.

`make clang` runs Clang Static Analyzer with its default C checkers and retains
a multi-file plist with the diagnostic paths for each translation unit.
`make clang-tidy` runs the C checks in [clang-tidy.json](policy/clang-tidy.json).
It retains the diagnostic YAML when findings are emitted and verifies the native
timing profile even for a clean input. It requires PyYAML to read that export.
Neither tool applies fixes. The driver preserves the original and replayed
commands and native streams under `.cache/lint/`.

For a local clang-tidy finding, put a native comment immediately above the
reported line, with one enabled check and its rationale:

```c
/* NOLINTNEXTLINE(bugprone-branch-clone) SHA-256 and SHA3-256 have equal digest lengths. */
```

clang-tidy applies the comment before exporting diagnostics. For a finding
from `clang --analyze`, put the rationale and the exact checker and message
in a standalone comment immediately above the reported line:

```c
/*
 * list_del() unlinks the entry before free(). The next iteration reads the updated head.
 * clang-suppress unix.Malloc: Use of memory after it is released
 */
```

The SCST driver matches this comment against the primary location in the
native plist. The path report remains available for review. Clang's native
`[[clang::suppress]]` suppresses every checker on a statement.

Keep exceptions for imported QLogic code, interface-version-hashed headers
and external kernel headers in policy. A `source_exceptions` or
`kernel_exceptions` entry matches an exact path, check, message and unique
sequence of source lines ending at the diagnostic. Surrounding whitespace
on each line is ignored. A changed or ambiguous excerpt leaves the finding
visible. Kernel paths are relative to the tree selected by the command's
forced Kconfig header. For clang-tidy, `kernel_header_checks` marks the listed
checks advisory in that tree's include directories. `macro_exceptions`
requires the exact check and message at the start of the named macro invocation.
Inspect declarations with `make analyzer-policy ANALYZER=clang` or
`ANALYZER=clang-tidy`. Native clang-tidy suppressions contribute to the
declaration inventory and are absent from the exported finding count.
Only completed diagnostics can match. Compiler command, frontend and missing
report failures mark the run incomplete. Headers are analyzed through their
consumers and can produce findings.

## Cppcheck

```sh
make -j8 cppcheck KDIR=/path/to/kernel/build KUNIT_TEST=y
```

The target requires Cppcheck with `--check-level` and `--checkers-report`
support, a prepared kernel with `scripts/clang-tools/gen_compile_commands.py`
and SCST build dependencies. Cppcheck shares its command collector
with `make compile-commands`: Kbuild supplies actual compiler commands from
`.cmd` files, checked against fresh `CHECK` records; userspace Makefiles export
their compile recipes without building executables. Kernel and userspace are
analyzed separately. Nothing is installed or loaded. KUnit coverage follows
`KUNIT_TEST` and the kernel configuration.
The database defines the build configuration;
the wrapper does not add `--force` to explore unrelated configurations.

`make compile-commands KUNIT_TEST=y` writes `compile_commands.json`; override
`COMPILE_COMMANDS` to choose another path. The export includes configured
sources even outside analyzer policy. Cppcheck applies its scope afterwards.
Set `CPPCHECK_PROJECT` and `CPPCHECK_USERSPACE_PROJECT` to reuse that database;
external database freshness is the caller's responsibility. CI always collects
fresh commands. `make -k all-lint KUNIT_TEST=y` runs all analyzer targets.

The target runs the full configured analysis, including header consumers.
Explicit C files absent from the build cause a failure.
Raw compiler commands are retained. Adapted inputs preserve project headers
and selected configuration macros; compiler probes supply the target ABI and
feature queries. Userspace preprocessing retains the real byte-order and Linux
UAPI version macros, as in the historical SCST integration. Kernel header bodies
are replaced by the partial contracts
in `cppcheck/kernel.h` and `kernel.cfg`. This does not check kernel ABI, RCU
or locking semantics.

Native inline exceptions are validated against `cppcheck --errorlist`.
Reviewed system-header omissions and exact unmatched-declaration notices
remain visible as advice. Unknown includes, unknown suppression IDs, parser
failures and missing checker coverage still fail the run. Source findings return 1 and incomplete analysis returns 2; Make
maps both to 2. Full logs and the summary are in `.cache/lint/cppcheck.{log,json}`;
the summary links to captured commands, native XML and checker coverage.

## Checkpatch

```sh
make checkpatch KDIR=/path/to/kernel/build
make checkpatch CHECKPATCH_PATH=/path/to/kernel/scripts
```

The target checks whole C files and headers selected by the common policy,
including userspace and KUnit. It needs the kernel's `checkpatch.pl`,
`spelling.txt` and `const_structs.checkpatch`,
but no compilation or KUnit-enabled kernel. `CHECKPATCH_PATH` overrides `KDIR`.

Native `--strict` checks use the global exceptions in
[policy/checkpatch.json](policy/checkpatch.json): invariant assertions,
kernel-version checks and commit-submission metadata. Commit messages have
separate Conform checks. Local `.checkpatch.conf` files are not loaded.
Policy also recognizes complete `#if`/`#elif` expressions comparing the listed
version macros, and format-only long lines in the listed logging calls.
Version predicates allow `defined` guards, Boolean grouping, vendor `- 0`
forms and matching `>> 8` series comparisons. Unknown expressions remain checked.
Logging exceptions require a literal format argument ending the line; other
arguments, unrelated calls and ordinary long strings remain checked.
Other exceptions use source comments. All exceptions apply only after native
coverage and totals are checked; raw diagnostics and policy reasons remain visible.
Source files are never rewritten.
Findings return 1; missing per-file completion, inconsistent totals, stderr
or tool failures return 2. Make maps both failures to 2. Complete output and
coverage are in `.cache/lint/checkpatch.{log,json}`.

A reviewed interface spelling can use
`checkpatch-suppress-symbol CAMELCASE symbolName=Name ; reason` in a standalone
C comment before a use or declaration of that exact identifier. This exception
applies to that name across selected files, avoiding Checkpatch's first-use
ordering dependency. Other names and diagnostic categories remain checked;
removing or renaming the annotated identifier invalidates the declaration.

`COMPLEX_MACRO` begin/end blocks accept only object-like sense-key, ASC, ASCQ
definitions, one per line, with byte-valued ASC/ASCQ. Comments are allowed;
unrelated code or expressions invalidate the block. Other macro exceptions
must remain attached to individual definitions.

## Source exceptions and provenance

| Tool | Where to record a reviewed exception |
| --- | --- |
| clang-tidy, Cppcheck | Use the tool's native source comment for one named check. Cppcheck also supports a symbol constraint. |
| Clang Static Analyzer | Use the SCST source comment with the exact checker and message. Keep the native path report. |
| Checkpatch, Coccinelle | Use the existing SCST rule-specific comment on the construct. Keep project-wide style rules and tool notices in policy. |
| Sparse, Smatch | Match external headers and exact messages in policy. Smatch also reports the function for its two reviewed IRQ-mode exceptions. |
| SCST code style | Fix violations of SCS.1. The check has no suppressions. |
| ShellCheck | Put `# shellcheck disable=SC…` before the shell command that needs the exception. |
| Coverity Scan | Record the decision and rationale on the reported defect in Coverity Scan. Existing `__COVERITY__` branches change the code paths the analyzer sees. |

Use a standalone comment immediately before the relevant construct:

```c
/* checkpatch-suppress CONST_STRUCT ; Older kernels require a mutable registration object. */
/* cppcheck-suppress constParameterCallback symbolName=cmd ; Keep the callback ABI. */
/* coccinelle-suppress rule_name ; Explain the reviewed exception. */
```

The parsers also support bounded `-begin`/`-end` blocks, `-macro` and `-file`
where the tool supports them; every declaration requires a reason. File
exceptions affect one named diagnostic, not all findings. The current
Checkpatch file exceptions cover portable ABI integer types and unchanged
legacy license headers. Cppcheck and Coccinelle have no file-wide exceptions.
Checkpatch comment diagnostics attach to the next comment; other line
exceptions attach to the next code line. A longer rationale can precede
the marker, which then refers to it with `See the contract above.`. Checkpatch
markers and reasons may also wrap across a standalone `/* ... */` comment.
Consecutive Cppcheck annotations before one construct may share a preceding
rationale comment. Code, file scopes, block ends and individual inline reasons
stop inheritance; each diagnostic ID, symbol and range remains independent.

The original Checkpatch, Cppcheck and Coccinelle contracts and exceptions come from the frozen historical branch
at `ee5e4173fff7`. Changed historical contexts require a fresh review before
reattaching an exception.
Use the policy inventory above for the complete current list and reasons.

## SCST code style

`make scs_lint` checks [SCS.1](../doc/scs.md#scs1-kunit-visibility-annotations):
KUnit visibility annotations belong on their own line. It uses the common
source policy and checks every preprocessor branch, including KUnit sources.
There are no additional exclusions or diagnostic exceptions.

Use `scripts/scs_lint/run_scs_lint.sh path/to/file.c` for explicit inputs.
The wrapper needs `uv` and Python 3.11+; uv supplies the pinned Tree-sitter
dependencies. No kernel build is needed. Reports are saved in
`.cache/lint/scs_lint.{log,json}`. Findings return 1; incomplete analysis
returns 2 (Make maps both to 2). Empty input is a skip.
`make scs-lint-test` runs the isolated style-rule and CLI fixtures.

## Analyzer CI

The [workflow](../.github/workflows/analyzers.yml) runs on PRs targeting `master`,
pushes to `master` and manual dispatch. Updating a PR cancels its older run.
Separate jobs run `make sparse`, `make smatch`,
`make checkpatch`, `make coccicheck`, `make cppcheck`, `make clang` and `make clang-tidy`,
including KUnit sources.
Each job prepares only its own analyzer and assets:

| Job | Environment and downloaded inputs |
| --- | --- |
| Sparse | Build toolchain, prepared kernel RPM, current `bvanassche/sparse` master from GitHub. |
| Smatch | Build toolchain, prepared kernel RPM, current `error27/smatch` master and its data; no standalone Sparse. |
| Clang Static Analyzer | Build toolchain, prepared kernel RPM and distribution Clang. |
| clang-tidy | Build toolchain, prepared kernel RPM, clang-tools-extra and PyYAML. |
| Cppcheck | Build toolchain, prepared kernel RPM, distribution Cppcheck; no Sparse or Smatch. |
| Coccinelle | Distribution Coccinelle, the `cpp` preprocessor and rules extracted from the same pinned kernel RPM; no kernel build toolchain or other analyzers. |
| Checkpatch | Runner Python, Git and Perl; Checkpatch files from current Linux `master` on GitHub. |
| Analyzer tests | Common script fixtures, Git, Make and a C compiler; no native analyzers or kernel download. |
| SCST code style | Python, uv and the style driver's dependencies; no kernel or other analyzers. |

Checkpatch acquisition runs outside Docker caching on every CI invocation.
`ci/fetch-checkpatch` resolves `torvalds/linux` `master` once, then downloads
`scripts/checkpatch.pl`, `scripts/spelling.txt`, `scripts/const_structs.checkpatch`
and `Documentation/dev-tools/checkpatch.rst` from that revision. No commit is
pinned in the repository; the resolved SHA and file hashes record the inputs
used by that run. Downloads retry transient failures, and an incomplete set
fails preparation. The fetch log and complete tool snapshot are artifacts.

`Analyzer tests` runs the `common` group. Native Checkpatch, Cppcheck, Clang, clang-tidy and
Coccinelle probes run before analysis in their respective jobs, using the same
tools and assets as that analysis. These fixtures do not build or execute SCST.
CI prints active findings, coverage and visible advice; complete inventories
and native streams remain in `.cache/lint/`. All analyzer jobs retain these
reports for seven days.

PR and manual runs fail on findings remaining after policy exceptions or
tooling failures. Push jobs allow failure at workflow level; their failed steps
and reports remain visible. Local Make targets and the native-analyzer runner
keep their strict exit statuses: the
runner returns 1 for completed analysis with findings and 2 for build/tool
failures, incomplete analysis or missing KUnit coverage. All native jobs use
full analysis; Conform checks commit-message conventions separately.

## Dependencies and tooling tests

Shared analyzer tooling requires Linux, Git and Python 3.10+, using only the
Python standard library. Run its fixtures from the repository root:

```sh
make lint-test                  # PYTHON defaults to python3
make analyzer-tests KDIR=/path/to/current/kernel/build
# Run one dependency group:
make analyzer-tests ANALYZER_TEST_GROUP=common
make analyzer-tests ANALYZER_TEST_GROUP=checkpatch CHECKPATCH_PATH=/path/to/scripts
```

The fixtures use temporary repositories, files and child processes. They do
not build SCST, load modules or access live devices.

`analyzer-tests` defaults to `ANALYZER_TEST_GROUP=all`, preserving the complete
suite selection. The `common`, `checkpatch`, `cppcheck`, `clang`, `clang-tidy` and `coccicheck` groups
partition that selection; each requires only its own tools and assets.
Each native group requires the tools in its CI image above. `CHECKPATCH_PATH` and
`COCCI_RULES_PATH` may supply assets independently of `KDIR`.
Real Checkpatch, Cppcheck and Coccinelle check small C inputs: valid examples
must pass, and deliberate bugs must retain their expected diagnostics through
the production models. Each suite runs in a separate process; missing tools,
undeclared skips, empty suites and incomplete runs fail. Only the named
Coccinelle variadic probes may skip, with their exact upstream-defect reason.
Per-suite logs and results are retained under `.cache/lint/analyzer-tests-*/`.
