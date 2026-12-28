# Upgrading SCST

Each section lists changes introduced in that release. If you skip
releases, read every section after your installed version up to and
including the version you plan to install.

## SCST 3.11

### Virtual disk mode page backups

#### Affected configurations

This change affects virtual disks with saved mode pages in
`/var/lib/scst/vdev_mode_pages/` when upgrading from SCST 3.10 or earlier
to SCST 3.11 or later.

For a disk named `disk`, the primary file is still `disk`. The backup name
changes from `disk1` to `disk.1`. For builds from `master` or releases with
backported fixes, follow these steps only if the upgrade introduces this
naming change.

A failed save may have left only the old backup. SCST no longer reads
`disk1` as a backup because it can be another disk's primary file.
**Losing the software write protection (SWP) setting can make a disk
writable.**

#### Before upgrading

1. Quiesce application I/O and back up the directory on each node.
   Keep application I/O stopped until all checks pass.
2. Confirm with the holder of any persistent reservation that each
   node's maintenance path permits MODE SENSE and, if recovery requires
   it, MODE SELECT. An Exclusive Access reservation can survive
   reattachment and block MODE SENSE even for the same initiator on a
   different target port.
3. Use MODE SENSE to record each disk's current (PC=0) and saved (PC=3)
   mode pages. The saved Control page reports the default for `TMF_ONLY`
   even when the saved bit is set. Use a known-good configuration or
   a backup verified to belong to that disk to determine and record
   the intended `TMF_ONLY` value.
4. For shared disks, follow the [cluster shutdown order](scst/README.dlm).
   Disable target ports and drain sessions and commands on all nodes
   before disabling `cluster_mode`.

#### After upgrading

If the primary file is intact, leave it in place. If only the old backup
survives, [verify and restore it](#recovery) **before attaching the disk**.

After attaching the disk, use MODE SENSE over an isolated maintenance
path on each node. Compare the current and saved values with your records.

- Check SWP on the Control page.
- Check WCE (write cache enable) if the Caching page is savable.
- Compare the current `TMF_ONLY` with the independent record you made
  before the upgrade.

If any value is wrong, follow [Recovery](#recovery) and repeat the checks.
For shared disks, verify every node before re-enabling `cluster_mode`.
Enable target ports last.

#### Recovery

**Restoring a file offline.** Check that the first line of the old
backup matches the exact device name and that the settings match your
records. With the disk detached, copy the verified file to the primary
path (`disk` in this example). Never rename `disk1` based on its suffix
alone. Reattach the disk and repeat the MODE SENSE checks.

**Restoring a savable page with MODE SELECT.** Use the isolated
maintenance path with `cluster_mode=0`. SCST rejects MODE SELECT in
cluster mode. **Set the Save Pages (SP) bit on the first attempt.**
With SP clear, only the current value changes. SCST can skip saving an
unchanged page even with SP set. For example, on a fileio disk with
`write_through=1` and `nv_cache=0`, requesting WCE=0 can leave the saved
WCE bit set. Check both values with MODE SENSE. If the saved value is
still wrong, restore the verified file offline.
