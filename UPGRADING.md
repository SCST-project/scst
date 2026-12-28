# Upgrading SCST

Each section lists changes introduced in that release. If you skip
releases, read every section after your installed version up to and
including the version you plan to install.

## SCST 3.11

### Minimum kernel version

SCST now requires upstream Linux 3.18 or later. Supported RHEL 7
kernels based on Linux 3.10 remain an exception. Before stopping SCST,
check the kernel you plan to boot on each node against the
[supported kernel list](nightly/conf/nightly.conf) (`ABT_KERNELS`).

### Virtual disk block size

`vdisk_blockio` now checks the block size when opening the backing
device. For a disk configured with `active=0`, the first attempt to
open the device may be during failover.

Before upgrading, check each disk's `blocksize` (default 512 bytes)
against both limits on every node. It must be a power of two.

- Use `lsblk -o NAME,LOG-SEC` to find the backing device's **logical**
  sector size. SCST rejects a block size smaller than that sector size.
- Check the maximum block size the planned kernel accepts. For example,
  on Linux 4.4.302 the SCST backport limits it to `PAGE_SIZE`. With
  4096-byte pages, an 8192-byte block size fails even on a device with
  4096-byte logical sectors. `getconf PAGESIZE` reports the page size
  of the running kernel.

Resolve any mismatch before upgrading. Changing `blocksize` on an
existing LUN changes the byte offsets addressed by the initiator's
logical block numbers.

### SRPT initiator names

For RDMA-CM connections, SRPT now uses the initiator's IP address as
the session name. SCST 3.10 used the target's IP address, so initiators
connecting to the same address shared a name.

If you used the target IP in an `INITIATOR` entry as a workaround,
list each intended initiator by its IP address instead. SCST matches
the address as text. For IPv6, use all eight groups of four hex digits,
for example `2001:0db8:0000:0000:0000:0000:0000:0001`. A compressed
address can leave the initiator in the default group.

On the upgraded target, compare each session's `initiator_name` in
sysfs with the configured rule. See “Session names” in the
[SRPT README](srpt/README). Before resuming application I/O, verify
which LUNs each initiator can see, including initiators that should
have no access.

### Legacy iSCSI access rules

If you use `/etc/initiators.allow` or `/etc/initiators.deny`, review
both files before upgrading. The iSCSI daemon now matches address
rules only within the peer's address family. IPv4 `/32` and IPv6 `/128`
match single addresses. Use `0.0.0.0/0` to match all IPv4 addresses.
With a nonzero network address, an IPv4 `/0` rule matches no peers.
Malformed prefix lengths no longer match.

Check discovery and login from both allowed and denied initiators
for each address family in use.

### Applying and saving configurations with scstadmin

On a successful reload without `-force`, `scstadmin -config` now leaves
an enabled target running if you omit its entire `TARGET` stanza or just
its `enabled` attribute. To disable a target, set `enabled 0` explicitly
and verify its state after reloading. Review all deletions before using
`-force`.

The SCST init script suppresses warnings from `scstadmin -config` for
both `reload` and `force-reload`. If that command fails, `reload` returns
an error. `force-reload` tries to restart SCST. Startup clears the
configuration before applying the file again, so an omitted target
can go offline.

`scstadmin -write_config` now requires a regular output file owned by
the effective user. It refuses to follow a symbolic link at the output
filename and sets permissions to `0600` even for an existing file.
Check the output path and ownership in your save scripts and verify
that your backup service can still read the saved configuration.

### Persistent reservation files

SCST still uses version 1 of the persistent reservation (PR) file
format and the `.1` backup suffix. No conversion is needed. SCST now
rejects incomplete records and may load an older state from the backup.
If a backup fails, SCST leaves the primary file unchanged. **PR OUT
can succeed even if saving the state fails.**

If you rely on persistent registrations across restarts, stop changes
to the PR state before shutdown. For devices using `cluster_mode`, follow
the [DLM startup and shutdown instructions](scst/README.dlm).

Record the following before shutdown and compare it after restart.
The same key can move to a different holder. With a Registrants Only
reservation, even registrants with the holder flag clear can write.

- Use PR IN `READ RESERVATION` to check whether a reservation exists
  and record its key, type and scope.
- Use PR IN `READ FULL STATUS` to record each registration's key,
  TransportID, relative target port ID and holder flag. On both reads,
  verify that the bytes received after the 8-byte header cover the
  entire reported additional length. If the response is short, retry
  with a larger allocation. SCST 3.10 can omit the last descriptor
  even when it fits exactly.
- On each node, record each target name and its `rel_tgt_id` in sysfs.
  Automatically assigned IDs can change with startup order. Preserve
  the IDs explicitly in the configuration and verify the mapping after
  restart.
- List each device's active mappings across all targets and transports
  on each node. In each session's sysfs directory, look for `lunN`
  directories. For example, if you see `lun2`, follow `luns/2/device` to
  identify the SCST device. Record the session name, LUN number,
  TransportID and the target's `rel_tgt_id` for each mapping.
- For [SRPT over RDMA-CM](#srpt-initiator-names), also record each
  initiator port's IP address. The SRP TransportID uses the initiator
  port ID from the SRP login.
- If you use the default SAS TransportID for `scst_local`, read it
  from the session's binary `transport_id` attribute in sysfs. It uses
  only the low eight bits of the session counter shared by all
  `scst_local` targets, so creation order matters and IDs can repeat.
- Before shutdown and again after restart, count the active mappings
  of the same SCST device that match each (TransportID, `rel_tgt_id`)
  pair in `READ FULL STATUS`. Count each LUN in a session separately.
  Also count each SRPT channel separately, even if the port IDs are
  identical. Compare iSCSI TransportID strings case-insensitively.
  If either ID contains only the initiator name, compare just the names.
- If more than one mapping matches a registration, keep application
  I/O stopped. SCST assigns the restored registration to the first
  match. If the order changes, write access can move to another LUN
  even when `READ FULL STATUS` is unchanged.
- After restart, match sessions by name on each target where names
  are stable, as with configured `scst_local` sessions. For SRPT over
  RDMA-CM, match each expected initiator port to its new session name
  using the initiator IP address you recorded.
- Verify that each initiator session still maps the same LUN numbers
  to the same SCST devices. Check manually assigned `copy_manager`
  LUNs the same way.
- For automatically assigned LUNs in `copy_manager_sess`
  (`auto_cm_assignment=1` by default), verify that the same set of SCST
  devices is present. Internal LUN numbers can change if the devices
  register in a different order.
- For every session, verify that its TransportID and the target's
  `rel_tgt_id` match your records.
  Look up both live IDs together in each device's `READ FULL STATUS`.
  Check each registrant's key and holder flag against your records.
  Verify that previously unregistered mappings still have no registration.

Before upgrading, back up the file named by `pr_file_name` and its
`.1` backup if present. Verify that SCST can write both paths. After
restarting, check the kernel log for PR file errors. Keep application
I/O stopped until the checks above pass.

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
