Synchronization of the Persistent Reservation Information via the DLM
=====================================================================

Introduction
------------

In an H.A. setup where multiple servers share data it is required that
the persistent reservation state is kept consistent across the cluster.
One possible approach is to use the DLM to keep the PR state synchronized
across nodes. Since the DLM can associate data with each DLM lock object,
DLM lock objects can be used to store PR data. The data that is associated
with a DLM lock object is called the Lock Value Block or LVB. The code in
scst_dlm.c uses the DLM to keep PR data synchronized across all nodes in
a cluster.


Dependencies and deployment
---------------------------

The SCST DLM integration requires a kernel built with DLM support and a
working DLM userspace and cluster-membership stack. SCST consumes the DLM
interfaces; it does not configure membership, quorum or fencing. Follow the
documentation shipped with the selected distribution and cluster stack for
those parts of the deployment.

Do not disable quorum handling or fencing merely to bring up an example.
Incorrect membership or failed-node exclusion can allow multiple nodes to
write shared storage without the required coordination and can corrupt data.
Validate fencing and recovery on a disposable cluster before exporting real
storage.

Enabling cluster_mode creates or joins a lockspace derived from the
device identifier supplied by the handler. SCST logs the message
"Created DLM lockspace" before it requests PR_LOCK. If nodes start
together, another node can acquire PR_LOCK first and supply the
initial reservation state. Joining nodes clear their local persistent
reservation files if they import an empty registration list or a
cleared APTPL flag, even if all registration keys match.

If the main reservation block or a registration block is marked invalid,
the joining node requests a fresh copy from its peers and reads it before
completing the join. A failed join leaves cluster_mode disabled. Restore
cluster membership and retry activation before enabling the target ports.

Each registration block holds a TransportID of at most 228 bytes,
including the header, iSCSI session suffix (if present), terminator and
padding. A longer ID prevents a node from seeding a new lockspace. In
cluster mode, SCST rejects such registrations with CHECK CONDITION
(INSUFFICIENT REGISTRATION RESOURCES) and refuses to restore them from
pr_state or a persistent reservation file.


Startup and shutdown ordering
-----------------------------

Use the following ordering as an integration constraint, not as a deployment
script:
* Configure and validate cluster membership, quorum, fencing and DLM according
  to the current cluster-stack documentation.
* Keep target ports disabled on every node. Before applying a saved
  scstadmin configuration, edit the startup file so it cannot reopen
  the ports after mapping LUNs. For iSCSI, set "enabled 0" in both
  the TARGET_DRIVER iscsi block and each TARGET block.
* In the same file, set "cluster_mode 0" for every shared device,
  including pass-through disks handled by scst_disk. A virtual disk
  can join during add_device. After attaching a pass-through disk,
  scstadmin can enable cluster mode before setting pr_file_name.
  In either case SCST can start the lockspace from the default PR
  files and reject a later path change.
* For a custom pr_file_name on a virtual disk, set the scst module
  parameter auto_cm_assignment=0 before creating the disk. By default
  the copy manager can map the disk during registration. Its internal
  session counts as an export, so a later path change fails with EBUSY
  even with target ports disabled.
* For any device with a custom PR path, omit its LUN mappings from
  the startup file, including copy_manager LUNs. Set pr_file_name
  and verify the path, registrations and reservation before mapping
  the device. Disabling automatic copy manager assignment affects all
  devices. Manually restore and verify the copy_manager mappings needed
  for EXTENDED COPY on every affected device before resuming I/O.
* Compare the identifier for each shared device across all nodes. Check
  t10_dev_id for scst_vdisk and the SCSI Unit Serial Number from VPD page
  0x80 on every path for scst_disk.
* Before enabling cluster_mode on any node, compute each lockspace
  name as scst- followed by up to the first 26 bytes of the identifier.
  Verify that different devices have distinct names across the cluster.
  A collision can cause a node to import another device's reservation
  state and clear its own PR files while target ports are still disabled.
* Before starting a new lockspace, compare pr_state across nodes and
  choose the node with the intended registrations and reservation.
  Check that each encoded TransportID is at most 228 bytes long.
  The entire pr_state snapshot must fit in one memory page. A read can
  fail with EOVERFLOW even when every TransportID fits in its own block.
  In that case, keep cluster_mode and target ports disabled until you
  independently verify the first node's complete state, including all
  TransportID lengths, against the saved PR IN READ FULL STATUS and
  READ RESERVATION records (see UPGRADING.md).
  If registrations must survive a restart, verify that this node loaded
  the expected state from its persistent reservation files with APTPL
  set. Do this even if all snapshots match. The pr_state text format
  neither reports nor restores APTPL.
* Enable cluster_mode separately on the chosen node for each shared
  device. Wait for cluster_mode=1 there before enabling cluster_mode
  on any other node for that device.
* Before enabling target ports, verify cluster_mode=1 and confirm that
  each node's kernel log shows the expected lockspace name for each device.
  Only then restore the intended "enabled" settings on the targets
  and drivers. Reapplying the startup file would disable cluster mode.
* During shutdown, disable target ports and wait for initiator sessions and
  commands to drain before disabling cluster_mode.
* Stop the DLM and cluster stack only after SCST has released its lockspaces.

Loading modules, writing cluster_mode, enabling targets and exercising failover
all change live storage or cluster state. Perform them only with an explicit
host, device, fencing and recovery plan.


Lockspace names
---------------

SCST prefixes the handler's identifier with scst- and keeps at most
31 bytes including the prefix. Check the "Created DLM lockspace" message
for each device. All paths to the same device must use the same name.
Different shared devices must have distinct names even after truncation.

Keep the identifier stable. SCST prevents changes to t10_dev_id while
cluster mode is enabled on a virtual disk.


Testing
-------

Two examples of test suites for the cluster PR support code are:
* The SCSI conformance tests in the libiscsi project.
* The Windows Cluster Validation Tests
  (https://technet.microsoft.com/en-us/library/Cc726064.aspx).


To do
-----

 * Ensure that PREEMPT AND ABORT affects all cluster nodes instead of
   only the cluster node that received this command.


See also
--------

* Bart Van Assche, Using the DLM as a distributed in-memory database, Linux
  Plumbers North America, Seattle, August 20, 2015
  (https://linuxplumbersconf.org/2015/ocw//system/presentations/2691/original/Using%20the%20DLM%20as%20a%20Distributed%20In-Memory%20Database.pdf).
* Andrew Beekhof, Pacemaker Configuration Explained, 2015
  (http://clusterlabs.org/doc/en-US/Pacemaker/1.1/html/Pacemaker_Explained/).
* Andrew Beekhof, Clusters from Scratch, 2015
  (http://clusterlabs.org/doc/en-US/Pacemaker/1.1-pcs/html/Clusters_from_Scratch/index.html).
