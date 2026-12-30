/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Copyright (c) 2013 - 2014 Fusion-io, Inc. All rights reserved.
 * Copyright (C) 2014 - 2018 Western Digital Corporation.
 *
 * Synchronization of persistent registration data with DLM lock value blocks.
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License
 * as published by the Free Software Foundation, version 2
 * of the License.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU General Public License for more details.
 */

#ifndef __SCST_PRES_DLM_H
#define __SCST_PRES_DLM_H

#include <linux/dlm.h>
#include <linux/llist.h>
#include <linux/mutex.h>
#include <linux/workqueue.h>

#define SCST_DLM_LOCKSPACE_PFX	"scst-"

/*
 * DLM lock names
 */
#define PR_LOCK			"pr"
#define PR_DATA_LOCK		"pr_data"
#define PR_PRE_JOIN_LOCK	"pr_pre_join_%d"
#define PR_POST_JOIN_LOCK	"pr_post_join_%d"
#define PR_PRE_UPDATE_LOCK	"pr_pre_%d"
#define PR_POST_UPDATE_LOCK	"pr_post_%d"
#define PR_REG_LOCK		"pr_reg_%02d"
#define PR_REG_UA_LOCK		"pr_ua_%016llx_%04x"

/* Version 3 names UA locks by registration lifetime instead of slot. */
#define SCST_PR_LVB_VERSION	3

/*
 * Data members needed for managing PR data via the DLM.
 *
 * Lock order when using the DLM (from outer to inner):
 * - scst_mutex;
 * - ls_cr_mutex;
 * - PR_LOCK;
 * - ls_mutex;
 * - PR_PRE_UPDATE_LOCK, PR_POST_UPDATE_LOCK, PR_PRE_JOIN_LOCK,
 *   PR_POST_JOIN_LOCK;
 * - PR_DATA_LOCK;
 * - PR_REG_LOCK;
 * - dev_pr_mutex / dev_lock.
 *
 * Only lockspace creation may take PR_LOCK under ls_mutex. No peer
 * can be waiting on our notification locks before we create them.
 */
struct scst_pr_dlm_data {
	/* Backpointer to the SCST device. */
	struct scst_device *dev;

	/* Lockspace name suffix. */
	const char *cl_dev_id;

	/* Mutex that protects initialization of the lockspace pointer. */
	struct mutex ls_cr_mutex;

	/* Mutex that protects the lock status blocks. */
	struct mutex ls_mutex;

	/*
	 * Pointer to the DLM lockspace that contains the persistent
	 * reservation and SPC-2 reservation data for device @dev.
	 */
	dlm_lockspace_t *ls;

	/* Temporary locks still awaiting the final unlock callback. */
	struct llist_head retired;

	/* Time of the latest lockspace creation attempt. */
	unsigned long latest_lscr_attempt;

	/* Corosync node ID of the local node. */
	u32 local_nodeid;

	/* Number of elements in the nodeid array. */
	int participants;

	/* Corosync cluster node ID's. Protected by ls_mutex. */
	u32 *nodeid;

	/* Workqueue for copy_from_dlm_work. */
	struct workqueue_struct *from_wq;
	/* Workqueue for copy_to_dlm_work. */
	struct workqueue_struct *to_wq;
	/* Workqueue for lvb_upd_work. */
	struct workqueue_struct *upd_wq;

	struct work_struct pre_join_work;
	struct work_struct pre_upd_work;
	struct delayed_work retry_ua_work;
	struct work_struct copy_from_dlm_work;
	struct work_struct copy_to_dlm_work;
	struct work_struct lvb_upd_work;
	struct delayed_work reread_lvb_work;
	struct delayed_work release_work;
	struct delayed_work rearm_work;

	/* Protected by ls_mutex. Each handshake keeps either PRE or POST armed. */
	bool post_armed;
	bool post_join_armed;
	/* Cleanup takes over the last notification. */
	bool reread_pending;
	/* Last complete PR snapshot, protected by ls_mutex. */
	bool import_pending;
	/* Only a complete import can rule out an invalid registration LVB. */
	bool invalid_reg_lvb;
	__be64 pr_revision;

	/*
	 * DLM lock IDs of the locks used for persistent reservation data and
	 * the associated notification protocol.
	 */
	struct scst_lksb pre_join_lksb;
	struct scst_lksb post_join_lksb;
	struct scst_lksb data_lksb;
	struct scst_lksb pre_upd_lksb;
	struct scst_lksb post_upd_lksb;

	/* PR_DATA_LOCK LVB. */
	u8  lvb[PR_DLM_LVB_LEN];

	/* SPC-2 reservation state information. */
	u32 reserved_by_nodeid;
	u32 res_generation;
	/* Protected by dev_lock, including across res_lock and res_unlock. */
	bool res_locked;
	u32 release_nodeid;
	u32 release_generation;
};

/**
 * struct pr_lvb - PR_DATA_LOCK LVB data format
 * @nr_registrants: number of reservation keys that have been registered
 * @pr_generation:  persistent reservation generation
 * @version:	    version of this structure
 * @pr_is_set:	    whether the device has been reserved persistently
 * @pr_type:	    persistent reservation type
 * @pr_scope:	    persistent reservation scope
 * @pr_aptpl:	    persistent reservation APTPL
 * @reserved_by_nodeid: Corosync node ID of the node holding an SPC-2
 *                  reservation. Zero if no SPC-2 reservation is held.
 * @res_generation: Incremented on each new SPC-2 reservation, even when
 *                  the same node acquires it again.
 * @last_reg_id:    Last registration ID assigned under PR_DATA_LOCK.
 * @pr_revision:    Incremented on each full PR publication, including
 *                  RESERVE and RELEASE, which leave pr_generation unchanged.
 */
struct pr_lvb {
	__be32	nr_registrants;
	__be32	pr_generation;
	u8	version;
	u8	pr_is_set;
	u8	pr_type;
	u8	pr_scope;
	u8	pr_aptpl;
	u8      reserved[3];
	__be32  reserved_by_nodeid;
	__be32	res_generation;
	__be64	last_reg_id;
	__be64	pr_revision;
};

/**
 * struct pr_reg_lvb - PR_REG_LOCK LVB data format
 * @key:	reservation key
 * @rel_tgt_id:	relative target id
 * @version:	version of this structure
 * @is_holder:	whether or not holding the reservation
 * @tid:	transport ID - up to 228 bytes for iSCSI
 * @registered_by_nodeid: Corosync node ID of the UA recipient, initially
 *		the node that created the registration.
 * @next_rem_ua_idx: Index to be used when publishing the next UA
 * @pad:	Align the registration ID.
 * @reg_id:	Stable across key changes and slot compaction.
 */
struct pr_reg_lvb {
	__be64	key;
	__be16	rel_tgt_id;
	u8	version;
	u8	is_holder;
	u8	tid[228];
	__be32  registered_by_nodeid;
	__be16	next_rem_ua_idx;
	u8	pad[2];
	__be64	reg_id;
};

/**
 * struct dlm_ua_lvb - PR_REG_UA_LOCK LVB data format
 * @key:	sense key
 * @asc:	additional sense code
 * @ascq:	additional sense code qualifier
 */
struct dlm_ua_lvb {
	u8	version;
	u8	key;
	u8	asc;
	u8	ascq;
};

#endif /* __SCST_PRES_DLM_H */
