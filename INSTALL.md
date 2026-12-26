# Building and installing SCST

## Prerequisites

If the following packages have not yet been installed, install these now:

    which
    bzip2
    gcc
    kernel-devel or kernel-default-devel
    kernel-modules-extra (only on Fedora)
    libelf-dev, libelf-devel or elfutils-libelf-devel
    libperl-dev or perl-devel
    make
    openssl (if CONFIG_MODULE_SIG is enabled in the target kernel)
    perl
    perl-Data-Dumper
    perl-ExtUtils-MakeMaker (not needed on Debian systems)
    rpm-build (only on RPM-based systems)
    tar

## Supported kernel versions

Check the [kernel matrix](nightly/conf/nightly.conf) (`ABT_KERNELS`) and
the [support policy](README.md#supported-kernels) before building SCST.
GitHub Actions tests a subset of this matrix.

## Upgrading virtual disks with saved mode pages

For a virtual disk named `disk`, SCST now reads `disk` and its backup
`disk.1` in `/var/lib/scst/vdev_mode_pages/`. A failed save may have left
only the old backup, `disk1`. That name can also belong to another disk.
If the settings are lost, a disk with software write protection (SWP)
enabled can become writable.

1. Before upgrading, quiesce application I/O and back up the directory
   on each node. Before shutdown, confirm with the holder of any
   persistent reservation that each node's maintenance path will allow
   MODE SENSE and, if needed, MODE SELECT in steps 4 and 5. An Exclusive
   Access reservation can survive reattachment and block MODE SENSE even
   for the same initiator on a different target port.

   Record each disk's current and saved mode pages with
   MODE SENSE. The saved Control page (PC=3) reports the default for
   `TMF_ONLY` even when the saved bit is set. Establish the intended value
   from a known-good configuration or a backup verified to belong to
   that disk.
2. For shared disks, follow the [cluster shutdown order](scst/README.dlm).
   Disable target ports and drain sessions and commands on all nodes
   before disabling `cluster_mode`. Restore and check each node's settings
   before enabling cluster mode again. SCST rejects MODE SELECT while
   `cluster_mode=1`.
3. If only the old backup survives, check the exact device name on its
   first line and the settings against your records. While the disk is
   detached, restore a copy of the verified file as the primary file.
   Never rename `disk1` based on its suffix alone.
4. After attaching the disk, use an isolated maintenance path to check
   the mode pages. Use MODE SELECT only with `cluster_mode=0`. To restore
   a savable page, **set the Save Pages (SP) bit on the first attempt**.
   With SP clear, only the current value changes. Even with SP set, SCST
   can skip saving an unchanged page. For example, on a fileio disk
   with `write_through=1` and `nv_cache=0`,
   requesting WCE=0 can leave the saved WCE bit set. If the saved value
   is still wrong, restore the verified file offline and reattach.
5. Use MODE SENSE to compare the current and saved values with your
   records. Check SWP on the Control page and WCE (write cache enable)
   on the Caching page if it is savable. After reattaching the disk,
   check the current `TMF_ONLY` against the independent record from
   step 1. Keep application I/O stopped until all checks pass.

## Building SCST

The next step is to build and install SCST. How to do that depends on whether
or not your Linux distribution supports a package manager:

    make 2release
    if rpm -q glibc >/dev/null 2>&1; then
        rm -rf {,scstadmin/}rpmbuilddir
        make rpm
        sudo rpm -U $PWD/{,scstadmin/}rpmbuilddir/RPMS/*/*.rpm
    elif dpkg-query -s libc-bin >/dev/null 2>&1; then
        sudo apt install build-essential debhelper devscripts gcc make lintian quilt
        sudo apt install linux-headers-$(uname -r) || sudo apt install pve-headers-$(uname -r)
        make dpkg
        sudo dpkg -i $PWD/dpkg/{scst,iscsi-scst,scstadmin}_*.deb
    else
        make 2release
        BUILD_2X_MODULE=y CONFIG_SCSI_QLA_FC=y CONFIG_SCSI_QLA2XXX_TARGET=y make all
        sudo BUILD_2X_MODULE=y CONFIG_SCSI_QLA_FC=y CONFIG_SCSI_QLA2XXX_TARGET=y make -C "$PWD" install
    fi

Since the above step installs several kernel modules into directory
/lib/modules/$(uname -r), that step has to be repeated every time a new kernel
or a kernel update has been installed. If you want to avoid this, install the
scst-dkms package instead of the scst package.

For example, if you want to have dkms support for your SCST rpm install, then
you would use the following command to make your SCST packages:

    make rpm-dkms

or

    make scst-dkms-rpm

make rpm-dkms also builds scstadmin packages in addition to the SCST dkms
packages. Both make commands will create rpm packages that will cause SCST to be
automatically rebuilt and installed every time a new kernel version is
installed and booted for which the SCST kernel modules had not yet been built
so that SCST rpm packages will not need to be rebuilt after each kernel update.

## Configuring SCST

The easiest way to configure SCST is to create a configuration file
/etc/scst.conf and by using scstadmin to load that configuration file. The
/etc/init.d/scst script uses scstadmin to load the /etc/scst.conf file. The
following information is present in /etc/scst.conf:

* Which local storage has to be exported by SCST, e.g. a file, block device or
  SCSI device.
* Through which storage adapter ports SCST allows access to the local
  storage.
* Which initiator systems are allowed to log in.

For more information about scst.conf, see also
scstadmin/scstadmin.sysfs/man5/scst.conf.5.

On systems that use systemd, load the SCST kernel modules and apply the
/etc/scst.conf configuration as follows:

    systemctl restart scst

The installed systemd unit delegates these operations to the SCST init script.
On systems without systemd, use the init script directly:

    /etc/init.d/scst restart

After SCST has been loaded, configuration changes can be applied without
unloading and reloading the SCST kernel modules:

    scstadmin -config /etc/scst.conf

After the SCST configuration has been changed via scstadmin or by modifying the
SCST sysfs attributes, the new configuration can be saved e.g. as follows:

    scstadmin -write_config /etc/scst.conf.new

More information about the device handler and target driver sysfs attributes
can be found in the scst/README document. More detailed instructions about
iSCSI, QLogic FC, SRP and FCoE configuration can be found in the following
documents:

* iscsi-scst/README
* qla2x00t/doc/qla2x00t-howto.html
* srpt/README
* fcst/README
