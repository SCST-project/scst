# Kernel backports

Keep callers on the current upstream API. Put shared compatibility code in
[`scst/include/backport.h`](../scst/include/backport.h).

## Supported kernels

Use the [support policy](../README.md#supported-kernels) and the exact builds
in [`ABT_KERNELS`](../nightly/conf/nightly.conf). Track the latest stable
release of each supported upstream series, or its final release after end of
life. A distribution entry covers the listed package build. Remove a fallback
only when no listed kernel needs it.

## API availability

Search the owning header with `git log -S'<symbol>' -- <header>`. For a
signature change, use `git log -G'<pattern>'` to find edits that retain the
name. Check the stable and distribution trees for backports. Compare the
headers on both sides of each change to identify the first release or
package that provides it.

Check each helper, type and constant independently. For example, UEK 8
backported the combined SCSI sense codes but still needs `scsi_set_sense()`.

## Coding conventions

Group entries alphabetically by full upstream header path under headings
such as `/* <scsi/scsi_cmnd.h> */`. If one definition must follow another,
explain the dependency beside it.

Use the first 12 hexadecimal digits of each commit ID. Include the upstream
subject and release, then list each stable and distribution backport with
its first release. An excerpt from the `secs_to_jiffies()` comment follows.

```c
/*
 * See also commit b35108a51cf7 ("jiffies: Define secs_to_jiffies()") # v6.13.
 * See also commit 5dc96cd93818 # v6.12.97.
 * See also commit 841654961528 # RHEL 10.1.
 * See also commit 8ab7dbdc77d7 # UEK-5.15.0-325.217.3.
 */
```

Select APIs with explicit `#if` checks on the upstream series and distribution
release or ABI. Avoid upstream patch-level comparisons. For example,
`LINUX_VERSION_CODE` reports 4.19.255 on Linux 4.19.325.

For new backports, do not probe API names with `#ifndef` or `defined()`.
Do not select APIs by type or with `__builtin_choose_expr()`. If version
checks cannot distinguish UEK builds, use a verified marker macro and
document which releases define it.

## Backport patterns

- **Missing helper.** Define it under its upstream name with the current
  signature. For example, the `scsi_set_sense()` fallback splits the combined
  sense code and calls `scsi_build_sense()`.
- **Changed signature.** Define `foo_backport()` with the current signature.
  Place `#define foo foo_backport` after the wrapper inside the same guard
  so the wrapper can still call the original `foo()`. For example,
  `blkdev_issue_discard_backport()` accepts four arguments and passes
  `0` as the fifth argument to the older `blkdev_issue_discard()`.

## Verification

Check both sides of each affected boundary, including distribution kernels.
Build the affected external modules. Generate in-tree patches with
[`generate-kernel-patch`](../scripts/kernel/generate-kernel-patch) in both
modes (default and `-n`). Compare the active definitions in each patch with
those in the external build. Check that
[`specialize-patch`](../scripts/kernel/specialize-patch) leaves unresolved
vendor conditions for the preprocessor. See
[Builds and tests](../CONTRIBUTING.md#builds-and-tests) for regression builds.

Audit consumers of the installed headers too. Both `scst.h` and `scst_debug.h`
include `backport.h`. The interface hashes in
[`scst/src/Makefile`](../scst/src/Makefile) do not cover `backport.h`.
