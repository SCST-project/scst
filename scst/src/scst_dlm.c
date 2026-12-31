// SPDX-License-Identifier: GPL-2.0-only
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

#include <linux/types.h>
#include <linux/dlm.h>
#include <linux/version.h>
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 14, 0)
#include <linux/umh.h>
#else
#include <linux/kmod.h>
#endif
#include <linux/vmalloc.h>
#ifdef INSIDE_KERNEL_TREE
#include <scst/scst.h>
#include <scst/scst_const.h>
#else
#include "scst.h"
#include "scst_const.h"
#endif
#include "scst_priv.h"
#include "scst_pres.h"
#include "scst_dlm.h"
#include "scst_dlm_test.h"

#if (defined(CONFIG_DLM) || defined(CONFIG_DLM_MODULE)) && \
	!defined(CONFIG_SCST_NO_DLM)

/*
 * UNIT ATTENTION that is to be delivered thru DLM to another (remote) node.
 */
struct scst_dlm_rem_ua {
	int key;
	int asc;
	int ascq;

	struct scst_lksb lksb;
	char lvb[PR_DLM_LVB_LEN];

	/*
	 * Keep the list entry name generic as expect to reuse the struct
	 * definition in multiple contexts, e.g. pending_rem_ua_list and
	 * sent_rem_ua_list in struct scst_dev_registrant
	 */
	struct list_head rem_ua_list_entry;
};

struct scst_dlm_waiter {
	struct scst_lksb lock;
	dlm_lockspace_t *ls;
	struct work_struct work;
	struct llist_node entry;
	/* Only a new PW request needs an LVB. */
	u8 lvb[] __aligned(8);
};

static int scst_dlm_acquire_waiter(struct scst_pr_dlm_data *pr_dlm, dlm_lockspace_t *ls,
				   int mode, const char *name, struct scst_dlm_waiter **owner);
static void scst_dlm_release_waiter(struct scst_dlm_waiter *waiter, const char *name);

static void scst_pr_dlm_cleanup(struct scst_device *dev);
static void scst_dlm_pre_bast(void *bastarg, int mode);
static void scst_dlm_post_bast(void *bastarg, int mode);
static void scst_dlm_post_ast(void *astarg);
static struct scst_dlm_rem_ua *scst_dlm_alloc_rem_ua(void);
static void scst_dlm_free_rem_ua(struct scst_dlm_rem_ua *ua);
static void scst_dlm_pr_reg_release_rem_ua(struct scst_dlm_rem_ua *ua);
static void scst_dlm_pr_reg_send_rem_ua(struct scst_device *dev,
					dlm_lockspace_t *ls,
					struct scst_dev_registrant *reg,
					struct scst_dlm_rem_ua *ua);
static void scst_dlm_rm_rem_ua_ls(dlm_lockspace_t *ls, struct scst_dlm_rem_ua *ua);
#ifndef SCST_KUNIT_ENABLED
static void scst_dlm_remove_lock(dlm_lockspace_t *ls, struct scst_lksb *lksb,
				 const char *name);
#endif

static inline void compile_time_size_checks(void)
{
	BUILD_BUG_ON(sizeof(struct pr_lvb) > PR_DLM_LVB_LEN);
	BUILD_BUG_ON(sizeof(struct pr_lvb) != 20);
	BUILD_BUG_ON(sizeof(struct pr_reg_lvb) > PR_DLM_LVB_LEN);
	BUILD_BUG_ON(sizeof(struct pr_reg_lvb) != 248);
}

SCST_KUNIT_VISIBLE
void scst_dlm_ast(void *astarg)
{
	struct scst_lksb *lksb = astarg;

	/* A delayed grant must never satisfy the wait for destruction. */
	if (lksb->lksb.sb_status == -DLM_EUNLOCK)
		complete(&lksb->drained);
	else
		complete(&lksb->completion);
}

SCST_KUNIT_VISIBLE
int scst_dlm_unlock(dlm_lockspace_t *ls, struct scst_lksb *lksb, int flags)
{
	SCST_KUNIT_REDIRECT(scst_dlm_unlock, ls, lksb, flags);
	return dlm_unlock(ls, lksb->lksb.sb_lkid, flags, &lksb->lksb, lksb);
}

/*
 * Wait for the destroying CAST before freeing the lock status block.
 * DLM delivers callbacks in order for a lock. A grant or downgrade may
 * still be queued and update sb_status just before the unlock AST runs.
 */
static void scst_dlm_force_unlock_and_drain(dlm_lockspace_t *ls,
					    struct scst_lksb *lksb,
					    const char *name)
{
	unsigned long start = jiffies;
	u32 lkid = lksb->lksb.sb_lkid;
	int flags = DLM_LKF_FORCEUNLOCK;

	init_completion(&lksb->drained);
	for (;;) {
		int res = scst_dlm_unlock(ls, lksb, flags);

		if (!res)
			break;
		PRINT_ERROR("dlm_unlock(flags=%x, lkid=%08x, name=%s) submission failed: %d",
			    flags, lkid, name ? : "?", res);
		/*
		 * A failed send can leave FORCEUNLOCK set on the lock.
		 * DLM rejects a second FORCEUNLOCK. Retry a normal unlock
		 * until the lock has no outstanding operation.
		 */
		flags = 0;
		schedule_timeout_uninterruptible(HZ);
	}

	while (!wait_for_completion_timeout(&lksb->drained, 60 * HZ))
		PRINT_WARNING("draining unlock (lkid=%08x name=%s, %ums)",
			      lkid, name ? : "?",
			      jiffies_to_msecs(jiffies - start));
}

/*
 * A queued grant AST can be lost on allocation failure, leaving a granted
 * lock for which CANCEL is a no-op. DLM accepts a conversion only on an
 * idle granted lock. Drop it to NL without publishing an unread LVB, then
 * drain the unlock even if the original grant was merely delayed.
 */
SCST_KUNIT_VISIBLE
int scst_dlm_drop_grant(dlm_lockspace_t *ls, struct scst_lksb *lksb, void (*bast)(void *, int))
{
	SCST_KUNIT_REDIRECT(scst_dlm_drop_grant, ls, lksb, bast);
	return dlm_lock(ls, DLM_LOCK_NL, &lksb->lksb, DLM_LKF_CONVERT, NULL, 0, 0,
			scst_dlm_ast, lksb, bast);
}

/*
 * See commit 986ae3c2a8df ("dlm: fix race between final callback and
 * remove") # v6.10. Only probe a conversion if DLM captures the AST
 * when queuing it. Older kernels can call the new AST for the old grant.
 */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 10, 0)
/*
 * A delayed PW grant must not satisfy the wait for our return to CR.
 * The next conversion reinstalls scst_dlm_ast().
 */
SCST_KUNIT_VISIBLE
void scst_dlm_revert_ast(void *arg)
{
	struct scst_lksb *lksb = arg;

	complete(&lksb->drained);
}

SCST_KUNIT_VISIBLE
int scst_dlm_revert_pw(dlm_lockspace_t *ls, struct scst_lksb *lksb)
{
	SCST_KUNIT_REDIRECT(scst_dlm_revert_pw, ls, lksb);
	/* Do not write an LVB that the command has never inspected. */
	return dlm_lock(ls, DLM_LOCK_CR, &lksb->lksb, DLM_LKF_CONVERT, NULL, 0, 0,
			scst_dlm_revert_ast, lksb, NULL);
}
#endif

SCST_KUNIT_VISIBLE
int scst_dlm_submit_lock(dlm_lockspace_t *ls, int mode, struct scst_lksb *lock, int flags,
			 const char *name, void (*bast)(void *, int))
{
	SCST_KUNIT_REDIRECT(scst_dlm_submit_lock, ls, mode, lock, flags, name, bast);
	return dlm_lock(ls, mode, &lock->lksb, flags, (void *)name, name ? strlen(name) : 0,
			0, scst_dlm_ast, lock, bast);
}

/*
 * DLM can recycle an ID before it delivers the cancellation AST. Invalidate
 * the old request before a probe can convert the new owner's grant to NL.
 * Cover every new lock in the lockspace, including registrant and UA locks.
 * Neither a command nor the reaper may wait for an AST under request_mutex.
 */
static int scst_dlm_new_lock(dlm_lockspace_t *ls, int mode, struct scst_lksb *lock, int flags,
			     const char *name, void (*bast)(void *, int))
{
	struct scst_pr_dlm_data *pr_dlm = lock->pr_dlm;
	struct scst_lksb *old;
	int res;

	mutex_lock(&pr_dlm->request_mutex);
	res = scst_dlm_submit_lock(ls, mode, lock, flags, name, bast);
	if (!res) {
		hlist_for_each_entry(old, &pr_dlm->pending, pending) {
			if (old->lksb.sb_lkid == lock->lksb.sb_lkid) {
				hlist_del_init(&old->pending);
				break;
			}
		}
		hlist_add_head(&lock->pending, &pr_dlm->pending);
	}
	mutex_unlock(&pr_dlm->request_mutex);
	return res;
}

static void scst_dlm_forget_request(struct scst_lksb *lock)
{
	mutex_lock(&lock->pr_dlm->request_mutex);
	hlist_del_init(&lock->pending);
	mutex_unlock(&lock->pr_dlm->request_mutex);
}

static int scst_dlm_cancel(dlm_lockspace_t *ls, struct scst_lksb *lock, int flags)
{
	int cancel = DLM_LKF_CANCEL | (flags & DLM_LKF_VALBLK);
	int res = -ENOENT;

	if (flags & DLM_LKF_CONVERT)
		return scst_dlm_unlock(ls, lock, cancel);

	mutex_lock(&lock->pr_dlm->request_mutex);
	if (!hlist_unhashed(&lock->pending))
		res = scst_dlm_unlock(ls, lock, cancel);
	mutex_unlock(&lock->pr_dlm->request_mutex);
	return res;
}

static int scst_dlm_probe(dlm_lockspace_t *ls, struct scst_lksb *lock, void (*bast)(void *, int))
{
	int res = -ENOENT;

	mutex_lock(&lock->pr_dlm->request_mutex);
	if (!hlist_unhashed(&lock->pending))
		res = scst_dlm_drop_grant(ls, lock, bast);
	mutex_unlock(&lock->pr_dlm->request_mutex);
	return res;
}

/* Only scst_dlm_acquire_waiter() can retire a request after its ID vanishes. */
static bool scst_dlm_private_waiter(struct scst_lksb *lock, int mode, int flags,
				    void (*bast)(void *, int))
{
	if (bast)
		return false;
	if (mode == DLM_LOCK_PW)
		return flags == DLM_LKF_VALBLK && lock != &lock->pr_dlm->data_lksb;
	return !flags && (mode == DLM_LOCK_EX || mode == DLM_LOCK_PR);
}

/*
 * A grant can win the race with cancellation. Only a new request can
 * be abandoned. A conversion must preserve the caller's existing lock
 * and report the actual mode change. Only private waiters can outlive
 * the caller after -EINPROGRESS.
 */
static int scst_dlm_wait_for_grant(dlm_lockspace_t *ls, int mode, struct scst_lksb *lksb,
				   int flags, void (*bast)(void *, int), unsigned long timeout)
{
	struct scst_pr_dlm_data *pr_dlm = lksb->pr_dlm;
	int res;

	if (!wait_for_completion_timeout(&lksb->completion, timeout)) {
		res = scst_dlm_cancel(ls, lksb, flags);
		timeout = min_t(unsigned long, timeout, 10 * HZ);
		while (!wait_for_completion_timeout(&lksb->completion, timeout)) {
			int probe;

			PRINT_WARNING("Waiting for DLM lock %08x after cancellation (res=%d)",
				      lksb->lksb.sb_lkid, res);
			if (!(flags & DLM_LKF_CONVERT)) {
				/* A failed send leaves CANCEL set even on a queued lock. */
				if (res == -ENOBUFS)
					goto abandon;
				probe = scst_dlm_probe(ls, lksb, bast);
				if (!probe)
					goto abandon;
				/*
				 * DLM can accept CANCEL before the request reply and
				 * then fail to send it. Only a PR_LOCK waiter can
				 * leave a busy request to the reaper. Notifications
				 * must stay ordered until the request is gone.
				 */
				if (mode == DLM_LOCK_EX && !flags && !bast && probe == -EBUSY) {
					if (try_wait_for_completion(&lksb->completion))
						break;
					return -EINPROGRESS;
				}
				if (probe == -ENOENT) {
					/* The cancellation AST can still be queued. */
					if (try_wait_for_completion(&lksb->completion))
						break;
					/* A failed join drains the embedded data lock. */
					if (lksb == &pr_dlm->data_lksb && !pr_dlm->ls) {
						pr_dlm->data_ast_pending = true;
						return -ETIMEDOUT;
					}
					if (scst_dlm_private_waiter(lksb, mode, flags, bast)) {
						scst_dlm_forget_request(lksb);
						lksb->lksb.sb_lkid = 0;
						return -EINPROGRESS;
					}
				}
			}
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 10, 0)
			if ((flags & DLM_LKF_CONVERT) && mode == DLM_LOCK_PW) {
				init_completion(&lksb->drained);
				if (!scst_dlm_revert_pw(ls, lksb)) {
					wait_for_completion(&lksb->drained);
					return lksb->lksb.sb_status ?: -ETIMEDOUT;
				}
			}
#endif
			if (res < 0 && res != -ENOBUFS)
				res = scst_dlm_cancel(ls, lksb, flags);
		}
	}

	return lksb->lksb.sb_status;

abandon:
	scst_dlm_force_unlock_and_drain(ls, lksb, NULL);
	return -ETIMEDOUT;
}

SCST_KUNIT_VISIBLE
int scst_dlm_lock_wait_timeout(dlm_lockspace_t *ls, int mode, struct scst_lksb *lock, int flags,
			       const char *name, void (*bast)(void *, int), unsigned long timeout)
{
	int res;

	init_completion(&lock->completion);
	if (flags & DLM_LKF_CONVERT) {
		res = scst_dlm_submit_lock(ls, mode, lock, flags, name, bast);
		if (res < 0)
			return res;
		return scst_dlm_wait_for_grant(ls, mode, lock, flags, bast, timeout);
	}

	res = scst_dlm_new_lock(ls, mode, lock, flags, name, bast);
	if (!res) {
		res = scst_dlm_wait_for_grant(ls, mode, lock, flags, bast, timeout);
		if (res == -EINPROGRESS)
			return res;
		scst_dlm_forget_request(lock);
	}
	/* DLM can assign an ID before rejecting a new request. */
	if (res < 0)
		lock->lksb.sb_lkid = 0;
	return res;
}

/**
 * scst_dlm_lock_wait - Wait until a DLM lock has been granted
 * @ls:     DLM lock space.
 * @mode:   DLM lock mode.
 * @lksb:   DLM lock status block.
 * @flags:  DLM flags.
 * @name:   DLM lock name. Only required for non-conversion requests.
 * @bast:   AST to be invoked in case this lock blocks another one.
 */
SCST_KUNIT_VISIBLE
int scst_dlm_lock_wait(dlm_lockspace_t *ls, int mode, struct scst_lksb *lksb, int flags,
		       const char *name, void (*bast)(void *, int))
{
	SCST_KUNIT_REDIRECT(scst_dlm_lock_wait, ls, mode, lksb, flags, name, bast);
	return scst_dlm_lock_wait_timeout(ls, mode, lksb, flags, name, bast, 60 * HZ);
}

/* DLM-specific registrant initialization. */
static void scst_dlm_pr_init_reg(struct scst_device *dev,
				 struct scst_dev_registrant *reg)
{
	reg->lksb.lksb.sb_lvbptr = (void *)reg->lvb;
	reg->lksb.lksb.sb_lkid = 0;
	reg->dlm_idx = -1;
	reg->registered_by_nodeid = -1;
	INIT_LIST_HEAD(&reg->pending_rem_ua_list);
	INIT_LIST_HEAD(&reg->sent_rem_ua_list);
}

SCST_KUNIT_VISIBLE
void scst_dlm_clear_pending_uas(struct scst_dev_registrant *reg)
{
	struct scst_dlm_rem_ua *ua, *tmp;

	list_for_each_entry_safe(ua, tmp, &reg->pending_rem_ua_list, rem_ua_list_entry)
		scst_dlm_pr_reg_release_rem_ua(ua);
}

static void scst_dlm_clear_sent_uas(dlm_lockspace_t *ls, struct scst_dev_registrant *reg)
{
	struct scst_dlm_rem_ua *ua, *tmp;

	list_for_each_entry_safe(ua, tmp, &reg->sent_rem_ua_list, rem_ua_list_entry) {
		scst_dlm_rm_rem_ua_ls(ls, ua);
		scst_dlm_pr_reg_release_rem_ua(ua);
	}
}

static void scst_dlm_pr_rm_reg_ls(dlm_lockspace_t *ls,
				  struct scst_dev_registrant *reg,
				  bool include_rem_ua)
{
	if (include_rem_ua) {
		scst_dlm_clear_pending_uas(reg);
		reg->next_rem_ua_idx = 0;
		scst_dlm_clear_sent_uas(ls, reg);
	}

	if (!reg->lksb.lksb.sb_lkid)
		return;
	scst_dlm_remove_lock(ls, &reg->lksb, NULL);
	reg->dlm_idx = -1;
}

/* DLM-specific registrant cleanup. */
static void scst_dlm_pr_rm_reg(struct scst_device *dev,
			       struct scst_dev_registrant *reg)
{
	lockdep_assert_pr_write_lock_held(dev);
	scst_dlm_pr_rm_reg_ls(dev->pr_dlm->ls, reg, true);
}

/* Correct an abandoned SPC-2 reservation before publishing the main block. */
static bool scst_dlm_prepare_res(struct scst_device *dev, struct pr_lvb *lvb)
{
	struct scst_pr_dlm_data *pr_dlm = dev->pr_dlm;
	bool clear;

	spin_lock_bh(&dev->dev_lock);
	clear = !dev->reserved_by && be32_to_cpu(lvb->reserved_by_nodeid) == pr_dlm->local_nodeid;
	spin_unlock_bh(&dev->dev_lock);
	if (clear) {
		PRINT_WARNING("%s: dropping stale SPC-2 reservation for node %u",
			      dev->virt_name, pr_dlm->local_nodeid);
		lvb->reserved_by_nodeid = 0;
	}
	return clear;
}

/* Commit the SPC-2 state only after the data lock has returned to CR. */
static void scst_copy_res_from_dlm(struct scst_device *dev, const struct pr_lvb *lvb)
{
	struct scst_pr_dlm_data *const pr_dlm = dev->pr_dlm;

	spin_lock_bh(&dev->dev_lock);
	pr_dlm->reserved_by_nodeid = be32_to_cpu(lvb->reserved_by_nodeid);
	if (dev->reserved_by &&
	    pr_dlm->reserved_by_nodeid != pr_dlm->local_nodeid) {
		PRINT_WARNING("%s: dropping SPC-2 reservation for %s (due to split-brain ?) because node %d holds a reservation",
			      dev->virt_name,
			      dev->reserved_by->initiator_name,
			      pr_dlm->reserved_by_nodeid);
		dev->reserved_by = NULL;
	}
	/* Teardown can drop the local holder while we wait for the downgrade. */
	if (!dev->reserved_by && pr_dlm->reserved_by_nodeid == pr_dlm->local_nodeid)
		pr_dlm->reserved_by_nodeid = 0;
	/*
	 * To do: something like scst_do_nexus_loss_sess() for the session that
	 * held the dropped reservation. That needs a session reference taken
	 * here with percpu_ref_tryget(), not scst_sess_get(): the holder may
	 * already be unregistered, with its refcount at zero.
	 */
	spin_unlock_bh(&dev->dev_lock);
}

/* Keep new records unlinked until the entire set can replace the local PR state. */
struct scst_dlm_reg_import {
	struct scst_dlm_waiter *waiter;
	struct pr_reg_lvb *lvb;
	struct scst_dev_registrant *old;
	struct scst_dev_registrant *replacement;
	u16 incoming;
};

static int scst_dlm_prepare_regs(struct scst_device *dev, const struct pr_lvb *lvb,
				 struct scst_dlm_reg_import *slots, u32 count)
{
	bool individual = lvb->pr_type != TYPE_WRITE_EXCLUSIVE_ALL_REG &&
			  lvb->pr_type != TYPE_EXCLUSIVE_ACCESS_ALL_REG;
	u32 i, j, holders = 0;

	lockdep_assert_pr_write_lock_held(dev);
	for (i = 0; i < count; i++) {
		struct scst_dlm_reg_import *slot = &slots[i];
		const struct pr_reg_lvb *src = slot->lvb;
		u16 id = be16_to_cpu(src->rel_tgt_id);

		if (!scst_dlm_tid_fits(scst_tid_size(src->tid)))
			return -EINVAL;
		if (src->is_holder)
			holders++;
		/* Check the peer's set independently of any local registrations. */
		for (j = 0; j < i; j++) {
			const struct pr_reg_lvb *prev = slots[j].lvb;

			if (src->rel_tgt_id == prev->rel_tgt_id && tid_equal(src->tid, prev->tid))
				return -EINVAL;
		}
		/*
		 * Several distinct ISIDs can match one name-only iSCSI record.
		 * Reuse a match only within the same TransportID format.
		 */
		slot->old = scst_pr_find_reg(dev, src->tid, id);
		if (slot->old && slot->old->key == src->key &&
		    slot->old->transport_id[0] == src->tid[0] &&
		    scst_dlm_tid_fits(scst_tid_size(slot->old->transport_id)))
			continue;

		slot->replacement = scst_pr_prepare_registrant(src->tid, id, src->key, GFP_KERNEL);
		if (!slot->replacement)
			return -ENOMEM;
	}

	/* All Registrants reservations have no individual holder bit. */
	if (lvb->pr_is_set && (!count || (individual && holders != 1)))
		return -EINVAL;
	return 0;
}

static int scst_dlm_downgrade_data(struct scst_pr_dlm_data *pr_dlm, dlm_lockspace_t *ls,
				   bool publish)
{
	int res;

	res = scst_dlm_lock_wait(ls, DLM_LOCK_CR, &pr_dlm->data_lksb,
				 DLM_LKF_CONVERT | (publish ? DLM_LKF_VALBLK : 0),
				 PR_DATA_LOCK, NULL);
	/* Never leave a live member blocking the next writer in PW. */
	if (res && pr_dlm->ls)
		scst_dlm_remove_lock(ls, &pr_dlm->data_lksb, PR_DATA_LOCK);
	/* Reserve -EINVAL for corrupt data that a peer may be able to repair. */
	return res == -EINVAL ? -EIO : res;
}

/*
 * PR_LOCK still excludes the sender while we drain an acknowledged queue.
 * Even if a later conversion fails, deliver these UAs to the original nexus.
 */
static void scst_dlm_receive_uas(struct scst_device *dev, dlm_lockspace_t *ls,
				 struct scst_dev_registrant *reg, u32 slot, u16 count)
{
	int j;

	if (!count || !reg || !reg->tgt_dev)
		return;
	for (j = 0; j < count; j++) {
		struct scst_dlm_waiter *waiter;
		struct dlm_ua_lvb ua;
		char name[32];
		bool invalid;

		snprintf(name, sizeof(name), PR_REG_UA_LOCK, slot, j);
		if (scst_dlm_acquire_waiter(dev->pr_dlm, ls, DLM_LOCK_PW, name, &waiter)) {
			PRINT_ERROR("locking %s.%s failed", dev->virt_name, name);
			continue;
		}
		invalid = waiter->lock.lksb.sb_flags & DLM_SBF_VALNOTVALID;
		memcpy(&ua, waiter->lvb, sizeof(ua));
		scst_dlm_release_waiter(waiter, name);
		if (invalid)
			PRINT_WARNING("%s.%s has an invalid LVB", dev->virt_name, name);
		else if (ua.version != 1)
			PRINT_ERROR("%s.%s.version = %d instead of 1", dev->virt_name, name,
				    ua.version);
		else
			scst_pr_send_ua_reg(dev, reg, ua.key, ua.asc, ua.ascq);
	}
}

static void scst_dlm_apply_regs(struct scst_device *dev, dlm_lockspace_t *ls,
				struct scst_dlm_reg_import *slots, u32 nr_registrants)
{
	const struct pr_lvb *lvb = (const void *)dev->pr_dlm->lvb;
	struct scst_dev_registrant *reg, *tmp_reg, *holder = NULL;
	u32 i;

	lockdep_assert_pr_write_lock_held(dev);
	scst_copy_res_from_dlm(dev, lvb);
	/*
	 * Only reused records received a new lock ID. Retire the rest once
	 * and free their nexus bindings before linking any replacements.
	 */
	list_for_each_entry_safe(reg, tmp_reg, &dev->dev_registrants_list,
				 dev_registrants_list_entry)
		if (!reg->lksb.lksb.sb_lkid)
			scst_pr_discard_registrant(dev, reg);

	for (i = 0; i < nr_registrants; i++) {
		struct scst_dlm_reg_import *slot = &slots[i];
		const struct pr_reg_lvb *reg_lvb = slot->lvb;

		reg = slot->replacement ?: slot->old;
		if (slot->replacement) {
			scst_pr_link_registrant(dev, reg, false);
			/* Linking initializes the DLM fields, including the lock ID. */
			reg->lksb.lksb.sb_lkid = slot->waiter->lock.lksb.sb_lkid;
		}
		reg->dlm_idx = i;
		reg->registered_by_nodeid = be32_to_cpu(reg_lvb->registered_by_nodeid);
		reg->next_rem_ua_idx = be16_to_cpu(reg_lvb->next_rem_ua_idx);
		if (reg_lvb->is_holder)
			holder = reg;

		scst_dlm_receive_uas(dev, ls, reg, i, slot->incoming);
	}

	/*
	 * Replacing the last key is not a release. All Registrants reservations
	 * are recorded in the main LVB without an individual holder.
	 */
	dev->pr_aptpl = lvb->pr_aptpl;
	dev->pr_generation = be32_to_cpu(lvb->pr_generation);
	dev->pr_holder = NULL;
	if (lvb->pr_is_set)
		scst_pr_set_holder(dev, holder, lvb->pr_scope, lvb->pr_type);
	else if (dev->pr_is_set)
		scst_pr_clear_reservation(dev);

	scst_pr_sync_device_file(dev);
}

/*
 * Enter in PW and return to CR before changing local reservations or files.
 * Until then the importer owns all new lock IDs and replacement records.
 */
static int scst_copy_from_dlm(struct scst_device *dev, dlm_lockspace_t *ls,
			      bool *modified_lvb)
{
	struct scst_pr_dlm_data *const pr_dlm = dev->pr_dlm;
	struct pr_lvb *lvb = (void *)pr_dlm->lvb;
	struct scst_dlm_reg_import *slots = NULL;
	struct scst_dev_registrant *reg;
	u32 i, nr_registrants = 0, transferred = 0;
	bool was_reserved, clear_res;
	int res, err = 0;

	lockdep_assert_held(&pr_dlm->ls_mutex);

	if (pr_dlm->data_lksb.lksb.sb_flags & DLM_SBF_VALNOTVALID) {
		res = -EINVAL;
		goto downgrade;
	}
	if (lvb->version != 1) {
		res = -EPROTONOSUPPORT;
		goto downgrade;
	}
	nr_registrants = be32_to_cpu(lvb->nr_registrants);
	if (nr_registrants) {
		slots = vcalloc(nr_registrants, sizeof(*slots));
		if (!slots) {
			res = -ENOMEM;
			goto downgrade;
		}
	}

	for (i = 0; i < nr_registrants; i++) {
		struct scst_dlm_reg_import *slot = &slots[i];
		char reg_name[32];

		snprintf(reg_name, sizeof(reg_name), PR_REG_LOCK, i);
		res = scst_dlm_acquire_waiter(pr_dlm, ls, DLM_LOCK_PW, reg_name, &slot->waiter);
		if (res < 0) {
			PRINT_ERROR("locking %s.%s failed (%d)", dev->virt_name, reg_name, res);
			if (res == -EINVAL)
				res = -EIO;
			goto discard;
		}
		slot->lvb = (void *)slot->waiter->lvb;
		if (slot->waiter->lock.lksb.sb_flags & DLM_SBF_VALNOTVALID) {
			res = -EINVAL;
			PRINT_WARNING("%s.%s has an invalid lock value block",
				      dev->virt_name, reg_name);
			goto discard;
		} else if (slot->lvb->version != 1) {
			res = -EPROTONOSUPPORT;
			PRINT_ERROR("%s.%s.version = %d instead of 1",
				    dev->virt_name, reg_name,
				    slot->lvb->version);
			goto discard;
		}
	}

	scst_pr_write_lock(dev);

	/* Make the lockless check in __scst_check_local_events() wait for the import. */
	was_reserved = dev->pr_is_set;
	if (lvb->pr_is_set)
		dev->pr_is_set = 1;
	res = scst_dlm_prepare_regs(dev, lvb, slots, nr_registrants);
	if (res) {
		PRINT_ERROR("%s: failed to prepare PR registrations (%d)", dev->virt_name, res);
		goto rollback;
	}

	/* All replacement locks are held. Retire the old IDs before reusing their storage. */
	list_for_each_entry(reg, &dev->dev_registrants_list,
			    dev_registrants_list_entry)
		scst_dlm_pr_rm_reg_ls(ls, reg, false);

	for (i = 0; i < nr_registrants; i++) {
		struct scst_dlm_reg_import *slot = &slots[i];
		u16 incoming = 0;

		if (be32_to_cpu(slot->lvb->registered_by_nodeid) == pr_dlm->local_nodeid) {
			incoming = be16_to_cpu(slot->lvb->next_rem_ua_idx);
			slot->lvb->next_rem_ua_idx = 0;
		}
		/* DLM retains the status block and LVB after the import array is freed. */
		reg = slot->replacement ?: slot->old;
		memcpy(reg->lvb, slot->waiter->lvb, sizeof(reg->lvb));
		reg->lksb.lksb.sb_lvbptr = (void *)reg->lvb;
		reg->lksb.lksb.sb_lkid = slot->waiter->lock.lksb.sb_lkid;
		transferred++;
		res = scst_dlm_lock_wait(ls, DLM_LOCK_CR, &reg->lksb,
					 DLM_LKF_CONVERT | DLM_LKF_VALBLK, NULL, NULL);
		if (res) {
			if (res == -EINVAL)
				res = -EIO;
			goto rollback;
		}
		slot->incoming = incoming;
		/* The slot is already visible even if a later downgrade fails. */
		if (incoming)
			pr_dlm->ua_ack_pending = true;
	}

	clear_res = scst_dlm_prepare_res(dev, lvb);
	err = scst_dlm_downgrade_data(pr_dlm, ls, true);
	if (err)
		goto rollback;

	scst_dlm_apply_regs(dev, ls, slots, nr_registrants);
	*modified_lvb = clear_res || pr_dlm->ua_ack_pending;
	scst_pr_write_unlock(dev);
	goto free_slots;

rollback:
	dev->pr_is_set = was_reserved;
	for (i = 0; i < transferred; i++) {
		struct scst_dev_registrant *old = slots[i].old;

		reg = slots[i].replacement ?: old;
		scst_dlm_remove_lock(ls, &reg->lksb, NULL);
		/* A name-only record may be bound to a different ISID. */
		if (slots[i].incoming && old && old->tgt_dev &&
		    tid_equal(old->tgt_dev->sess->transport_id, slots[i].lvb->tid))
			scst_dlm_receive_uas(dev, ls, old, i, slots[i].incoming);
	}
	scst_pr_write_unlock(dev);
discard:
	for (i = 0; i < nr_registrants && slots[i].waiter; i++) {
		if (i >= transferred)
			scst_dlm_remove_lock(ls, &slots[i].waiter->lock, NULL);
		if (slots[i].replacement)
			scst_pr_free_registrant(slots[i].replacement);
	}
downgrade:
	if (!err)
		err = scst_dlm_downgrade_data(pr_dlm, ls, false);
free_slots:
	/* Converted locks now use the registrants' storage. All other IDs are gone. */
	if (slots) {
		for (i = 0; i < nr_registrants && slots[i].waiter; i++)
			kfree(slots[i].waiter);
		vfree(slots);
	}
	return err ?: res;
}

static struct scst_dev_registrant*
scst_get_reg_by_dlm_idx(struct scst_device *dev, int i)
{
	struct scst_dev_registrant *reg;

	lockdep_assert_pr_read_lock_held(dev);

	list_for_each_entry(reg, &dev->dev_registrants_list,
			    dev_registrants_list_entry)
		if (reg->dlm_idx == i)
			return reg;

	return NULL;
}

static int scst_get_available_dlm_idx(struct scst_device *dev)
{
	int i = 0;

	lockdep_assert_pr_read_lock_held(dev);

	while (scst_get_reg_by_dlm_idx(dev, i))
		i++;

	return i;
}

/* Copy SPC-2 reservation state for @dev into the DLM LVB @lvb. */
static void scst_copy_res_to_dlm(struct scst_device *dev, struct pr_lvb *lvb)
{
	struct scst_pr_dlm_data *const pr_dlm = dev->pr_dlm;

	spin_lock_bh(&dev->dev_lock);
	lvb->reserved_by_nodeid = cpu_to_be32(pr_dlm->reserved_by_nodeid);
	spin_unlock_bh(&dev->dev_lock);
}

/*
 * Update PR and registrant information in the DLM LVB's. Caller must hold
 * PR_DATA_LOCK in PW mode.
 */
static int scst_copy_to_dlm(struct scst_device *dev, dlm_lockspace_t *ls)
{
	struct scst_pr_dlm_data *const pr_dlm = dev->pr_dlm;
	struct pr_lvb *lvb = (void *)pr_dlm->lvb;
	struct pr_reg_lvb *reg_lvb;
	struct scst_dev_registrant *reg;
	struct scst_dlm_rem_ua *ua;
	char reg_name[32];
	u32 nr_registrants = 0, tid_size;

	lockdep_assert_held(&pr_dlm->ls_mutex);

	scst_copy_res_to_dlm(dev, lvb);

	scst_pr_write_lock(dev);

	/* A new lockspace may inherit registrations made outside cluster mode. */
	list_for_each_entry(reg, &dev->dev_registrants_list, dev_registrants_list_entry) {
		tid_size = scst_tid_size(reg->transport_id);
		if (!scst_dlm_tid_fits(tid_size)) {
			PRINT_ERROR("%s: %u-byte TransportID exceeds the DLM limit of %zu bytes",
				    dev->virt_name, tid_size, sizeof(reg_lvb->tid));
			scst_pr_write_unlock(dev);
			return -E2BIG;
		}
		nr_registrants++;
	}

	lvb->version = 1;
	lvb->pr_is_set = dev->pr_is_set;
	lvb->pr_type = dev->pr_type;
	lvb->pr_scope = dev->pr_scope;
	lvb->pr_aptpl = dev->pr_aptpl;
	lvb->nr_registrants = cpu_to_be32(nr_registrants);
	lvb->pr_generation = cpu_to_be32(dev->pr_generation);

	list_for_each_entry(reg, &dev->dev_registrants_list,
			    dev_registrants_list_entry) {
		if (reg->dlm_idx >= nr_registrants)
			scst_dlm_pr_rm_reg_ls(ls, reg, false);
		if (reg->dlm_idx < 0) {
			int i = scst_get_available_dlm_idx(dev);

			reg->lksb.pr_dlm = pr_dlm;
			snprintf(reg_name, sizeof(reg_name), PR_REG_LOCK, i);
			if (scst_dlm_lock_wait(ls, DLM_LOCK_NL,
					       &reg->lksb, 0, reg_name, NULL)
			    >= 0) {
				reg->dlm_idx = i;
				reg->registered_by_nodeid = pr_dlm->local_nodeid;
				reg->next_rem_ua_idx = 0;
			}
		}
	}

	list_for_each_entry(reg, &dev->dev_registrants_list,
			    dev_registrants_list_entry) {
		if (WARN_ON(!reg->lksb.lksb.sb_lkid))
			continue;
		snprintf(reg_name, sizeof(reg_name), PR_REG_LOCK, reg->dlm_idx);
		if (scst_dlm_lock_wait(ls, DLM_LOCK_PW, &reg->lksb,
				       DLM_LKF_VALBLK | DLM_LKF_CONVERT,
				       reg_name, NULL) >= 0) {
			reg_lvb = (void *)reg->lksb.lksb.sb_lvbptr;
			/*
			 * A new command can win PR_LOCK before the recipient's
			 * reread worker. Honor a cleared queue in the slot we
			 * just locked before appending any new UAs.
			 */
			if (reg->next_rem_ua_idx &&
			    !(reg->lksb.lksb.sb_flags & DLM_SBF_VALNOTVALID) &&
			    reg_lvb->version == 1 && !reg_lvb->next_rem_ua_idx &&
			    reg_lvb->registered_by_nodeid == cpu_to_be32(reg->registered_by_nodeid))
				reg->next_rem_ua_idx = 0;

			memset(reg->lvb, 0, sizeof(reg->lvb));
			reg_lvb->key = reg->key;
			reg_lvb->rel_tgt_id = cpu_to_be16(reg->rel_tgt_id);
			reg_lvb->version = 1;
			reg_lvb->is_holder = dev->pr_holder == reg;
			reg_lvb->registered_by_nodeid = cpu_to_be32(reg->registered_by_nodeid);
			tid_size = scst_tid_size(reg->transport_id);
			memcpy(reg_lvb->tid, reg->transport_id, tid_size);

			/*
			 * If the destination has consumed all the UAs, then
			 * remove any that we sent and recorded.
			 */
			if (reg->next_rem_ua_idx == 0)
				scst_dlm_clear_sent_uas(ls, reg);

			/*
			 * Do we have UA's to deliver for this registrant?
			 *
			 * If so, generate a lock and keep a record of it.
			 */
			while (!list_empty(&reg->pending_rem_ua_list)) {
				ua = list_first_entry(&reg->pending_rem_ua_list,
						      struct scst_dlm_rem_ua, rem_ua_list_entry);

				list_del_init(&ua->rem_ua_list_entry);

				/*
				 * Create new lock, add the entry to sent_rem_ua_list and increment
				 * next_rem_ua_idx.
				 */
				scst_dlm_pr_reg_send_rem_ua(dev, ls, reg, ua);
			}

			/*
			 * We may have just increased next_rem_ua_idx in the above loop
			 * (scst_dlm_pr_reg_send_rem_ua)
			 */
			reg_lvb->next_rem_ua_idx = cpu_to_be16(reg->next_rem_ua_idx);

			scst_dlm_lock_wait(ls, DLM_LOCK_CR, &reg->lksb,
					   DLM_LKF_CONVERT | DLM_LKF_VALBLK,
					   reg_name, NULL);
		} else {
			PRINT_ERROR("Failed to lock %s.%s", dev->virt_name,
				    reg_name);
		}
	}

	scst_pr_write_unlock(dev);
	return 0;
}

/* Return a live member's data lock to CR without publishing a partial image. */
static void scst_dlm_write_data(struct scst_device *dev, dlm_lockspace_t *ls, bool update)
{
	int flags = DLM_LKF_CONVERT;

	if (!update || !scst_copy_to_dlm(dev, ls))
		flags |= DLM_LKF_VALBLK;
	scst_dlm_lock_wait(ls, DLM_LOCK_CR, &dev->pr_dlm->data_lksb, flags, PR_DATA_LOCK, NULL);
}

/*
 * Read the contents of a file, copy it into a buffer and terminate the buffer
 * with '\0'.
 */
static int scst_read_file(const char *path, char *buf, int buf_len)
{
	struct file *f;
	loff_t pos;
	int ret;

	f = scst_filp_open(path, 0, 0400);
	if (IS_ERR(f)) {
		ret = PTR_ERR(f);
		goto out;
	}
	pos = 0;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 10, 0)
	/*
	 * Commit 4d03e3cc5982 ("fs: don't allow kernel reads and writes
	 * without iter ops") made kernel_read() depend on .read_iter.
	 */
	WARN_ON_ONCE(!f->f_op->read_iter);
#endif
	ret = kernel_read(f, buf, buf_len, &pos);
	if (ret >= 0)
		buf[min(ret, buf_len - 1)] = '\0';
	filp_close(f, NULL);
out:
	return ret;
}

struct scst_dlm_readdir_context {
	struct dir_context ctx;
	char *entries;
};

/* Append the name of each directory entry to the buffer @arg points to. */
#if LINUX_VERSION_CODE < KERNEL_VERSION(3, 19, 0)
static int scst_dlm_filldir(void *arg, const char *name_arg, int name_len,
			    loff_t curr_pos, u64 inode, unsigned int dtype)
#else

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
/*
 * See also commit 25885a35a720 ("Change calling conventions for filldir_t")
 * # v6.1.
 */
#define DLM_FILLDIR_RET bool
#else
#define DLM_FILLDIR_RET int
#endif

static DLM_FILLDIR_RET
scst_dlm_filldir(struct dir_context *arg, const char *name_arg,
		 int name_len, loff_t curr_pos, u64 inode,
		 unsigned int dtype)
#endif
{
	char *p, *q, name[64];
#if LINUX_VERSION_CODE < KERNEL_VERSION(3, 19, 0)
	struct scst_dlm_readdir_context *ctx =
		container_of((struct dir_context *)arg, typeof(*ctx), ctx);
#else
	struct scst_dlm_readdir_context *ctx =
		container_of(arg, typeof(*ctx), ctx);
#endif
	char **entries = &ctx->entries;
	int i;
	size_t len;

	snprintf(name, sizeof(name), "%.*s", name_len, name_arg);
	if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0 || !*entries)
		goto out;
	for (p = *entries; *p; p += strlen(p) + 1)
		;
	i = p - *entries;
	q = *entries;
	len = strlen(name);
	*entries = krealloc(q, i + len + 2, GFP_KERNEL);
	if (!*entries) {
		kfree(q);
		goto out;
	}
	memcpy(*entries + i, name, len + 1);
	i += len;
	(*entries)[i + 1] = '\0';

out:
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 1, 0)
	return *entries ? 0 : -ENOMEM;
#else
	return *entries ? true : false;
#endif
}

static const char scst_dlm_comms_dir[] = "/sys/kernel/config/dlm/cluster/comms";

/* The caller owns *entries even when reading the directory fails. */
SCST_KUNIT_VISIBLE
int scst_dlm_read_nodeids(char **entries)
{
	struct scst_dlm_readdir_context ctx = {
		.ctx.actor = scst_dlm_filldir,
	};
	struct file *comms;
	int ret;

	SCST_KUNIT_REDIRECT(scst_dlm_read_nodeids, entries);

	*entries = kzalloc(1, GFP_KERNEL);
	if (!*entries)
		return -ENOMEM;

	comms = scst_filp_open(scst_dlm_comms_dir, 0, 0400);
	if (IS_ERR(comms))
		return PTR_ERR(comms);
	ctx.entries = *entries;
	ret = iterate_dir(comms, &ctx.ctx);
	*entries = ctx.entries;
	filp_close(comms, NULL);
	return ret;
}

/*
 * scst_dlm_update_nodeids - Update the Corosync node ID array pr_dlm->nodeid[]
 */
SCST_KUNIT_VISIBLE
int scst_dlm_update_nodeids(struct scst_pr_dlm_data *pr_dlm)
{
	char *p, *entries = NULL;
	unsigned long nodeid;
	u32 *new;
	int i, ret, num_nodes = 0;
	char path[256], buf[64];

	lockdep_assert_held(&pr_dlm->ls_mutex);

	ret = scst_dlm_read_nodeids(&entries);
	if (ret < 0)
		goto out;
	ret = -ENOMEM;
	if (!entries)
		goto out;
	for (p = entries; *p; p += strlen(p) + 1)
		num_nodes++;
	new = krealloc(pr_dlm->nodeid, sizeof(*pr_dlm->nodeid) * num_nodes,
		       GFP_KERNEL);
	if (!new)
		goto out;
	pr_dlm->nodeid = new;
	pr_dlm->participants = num_nodes;
	for (i = 0, p = entries; *p; i++, p += strlen(p) + 1) {
		ret = kstrtoul(p, 0, &nodeid);
		if (WARN_ON_ONCE(ret < 0))
			continue;
		snprintf(path, sizeof(path), "%s/%s/local", scst_dlm_comms_dir, p);
		if (scst_read_file(path, buf, sizeof(buf)) >= 0 &&
		    strcmp(buf, "1\n") == 0)
			pr_dlm->local_nodeid = nodeid;
		pr_dlm->nodeid[i] = nodeid;
	}
	if (WARN_ON_ONCE(pr_dlm->local_nodeid == 0))
		ret = -EINVAL;
	else
		ret = 0;

out:
	kfree(entries);
	return ret;
}

/*
 * Toggle all non-local DLM locks with name format @fmt from NL to PR and back
 * to NL.
 */
static void scst_pr_toggle_lock(struct scst_pr_dlm_data *pr_dlm,
				dlm_lockspace_t *ls, const char *fmt)
{
	struct scst_dlm_waiter *waiter;
	int i, res;
	char lock_name[32];

	lockdep_assert_held(&pr_dlm->ls_mutex);

	for (i = 0; i < pr_dlm->participants; i++) {
		if (pr_dlm->nodeid[i] == pr_dlm->local_nodeid)
			continue;
		/* Preserve the signed node-ID representation in existing lock names. */
		snprintf(lock_name, sizeof(lock_name), fmt, (int)pr_dlm->nodeid[i]);
		res = scst_dlm_acquire_waiter(pr_dlm, ls, DLM_LOCK_PR, lock_name, &waiter);
		if (res < 0)
			PRINT_WARNING("Locking %s.%s failed (%d)",
				      pr_dlm->dev->virt_name, lock_name, res);
		else
			scst_dlm_release_waiter(waiter, lock_name);
	}
}

/*
 * scst_dlm_remove_lock - Remove a lock from the local DLM lockspace instance.
 *
 * Contract: when this function returns, the lkb has been destroyed and DLM
 * no longer holds a reference to @lksb. No further AST can fire for it, so
 * the containing storage may be freed.
 *
 * The clean-release idiom for a lock that may be held in EX or PW is to
 * convert to NL first (signals "I'm done writing; LVB state is settled")
 * and then unlock. The convert is best-effort: on failure we proceed
 * to a FORCEUNLOCK regardless, so the contract is still met. The final
 * scst_dlm_force_unlock_and_drain() waits for the destroying CAST before
 * returning.
 */
SCST_KUNIT_VISIBLE
void scst_dlm_remove_lock(dlm_lockspace_t *ls, struct scst_lksb *lksb, const char *name)
{
	unsigned long start;
	int res;

	SCST_KUNIT_REDIRECT(scst_dlm_remove_lock, ls, lksb, name);
	if (!lksb->lksb.sb_lkid)
		return;

	start = jiffies;

	res = scst_dlm_lock_wait(ls, DLM_LOCK_NL, lksb, DLM_LKF_CONVERT, name,
				 NULL);
	if (res < 0)
		PRINT_WARNING("convert-to-NL failed (lkid=%08x, name=%s, res=%d, %ums)",
			      lksb->lksb.sb_lkid, name ? : "?", res,
			      jiffies_to_msecs(jiffies - start));

	scst_dlm_force_unlock_and_drain(ls, lksb, name);
	lksb->lksb.sb_lkid = 0;
}

static void scst_dlm_remove_locks(struct scst_pr_dlm_data *pr_dlm,
				  dlm_lockspace_t *ls)
{
	struct scst_device *dev = pr_dlm->dev;
	struct scst_dev_registrant *reg;

	lockdep_assert_held(&pr_dlm->ls_mutex);

	scst_pr_write_lock(dev);
	list_for_each_entry(reg, &dev->dev_registrants_list,
			    dev_registrants_list_entry)
		scst_dlm_pr_rm_reg_ls(ls, reg, true);
	scst_pr_write_unlock(dev);

	scst_dlm_remove_lock(ls, &pr_dlm->pre_join_lksb, NULL);
	scst_dlm_remove_lock(ls, &pr_dlm->post_join_lksb, NULL);
	scst_dlm_remove_lock(ls, &pr_dlm->pre_upd_lksb, NULL);
	scst_dlm_remove_lock(ls, &pr_dlm->post_upd_lksb, NULL);
	scst_dlm_remove_lock(ls, &pr_dlm->data_lksb, PR_DATA_LOCK);
}

/*
 * If two or more nodes are present in the cluster, tell each other node to
 * update the local state information from the DLM lock value blocks. The
 * caller must hold PR_LOCK in EX mode.
 */
static void scst_trigger_reread_lvb(struct scst_pr_dlm_data *const pr_dlm,
				    dlm_lockspace_t *ls)
{
	scst_pr_toggle_lock(pr_dlm, ls, PR_POST_UPDATE_LOCK);
	scst_pr_toggle_lock(pr_dlm, ls, PR_PRE_UPDATE_LOCK);
	scst_pr_toggle_lock(pr_dlm, ls, PR_POST_UPDATE_LOCK);
	pr_dlm->ua_ack_pending = false;
}

/*
 * If two or more nodes are present in the cluster, tell each other node to
 * refresh the DLM lock value blocks. The caller must hold PR_LOCK in EX mode.
 */
static void scst_trigger_lvb_update(struct scst_pr_dlm_data *const pr_dlm,
				    dlm_lockspace_t *ls)
{
	PRINT_INFO("%s: about to trigger an LVB update",
		   pr_dlm->dev->virt_name);
	scst_pr_toggle_lock(pr_dlm, ls, PR_POST_JOIN_LOCK);
	scst_pr_toggle_lock(pr_dlm, ls, PR_PRE_JOIN_LOCK);
	scst_pr_toggle_lock(pr_dlm, ls, PR_POST_JOIN_LOCK);
	PRINT_INFO("%s: finished triggering an LVB update",
		   pr_dlm->dev->virt_name);
}

static void dump_lockspace(const char *cl_dev_id)
{
	char *argv0 = kstrdup("/bin/bash", GFP_KERNEL);
	char *argv1 = kstrdup("-c", GFP_KERNEL);
	char *argv2 = kasprintf(GFP_KERNEL,
				"{ echo lockspace-dump-start;"
				" grep -aH '' /sys/kernel/debug/dlm/%s%s*;"
				" echo lockspace-dump-end; } 2>&1 | while read line; do logger \"$line\"; done",
				SCST_DLM_LOCKSPACE_PFX, cl_dev_id);
	/*
	 * The usermode-helper arrays contain per-invocation allocated strings,
	 * are passed as char **, and are freed after UMH_WAIT_PROC; static
	 * storage would share mutable lifetime across calls.
	 */
	/* checkpatch-suppress STATIC_CONST_CHAR_ARRAY ; See the contract above. */
	char *argv[] = { argv0, argv1, argv2, NULL };
	/*
	 * The usermode-helper arrays contain per-invocation allocated strings,
	 * are passed as char **, and are freed after UMH_WAIT_PROC; static
	 * storage would share mutable lifetime across calls.
	 */
	/* checkpatch-suppress STATIC_CONST_CHAR_ARRAY ; See the contract above. */
	char *envp[] = {
		kstrdup("PATH=/usr/bin:/bin:/usr/sbin:/sbin", GFP_KERNEL),
		NULL
	};

	if (!argv[0] || !argv[1] || !argv[2] || !envp[0]) {
		PRINT_ERROR("%s: out of memory", __func__);
		goto out;
	}

	PRINT_INFO("Invoking %s", argv2);

	call_usermodehelper(argv0, argv, envp, UMH_WAIT_PROC);

out:
	kfree(envp[0]);
	kfree(argv[2]);
	kfree(argv[1]);
	kfree(argv[0]);
}

SCST_KUNIT_VISIBLE
int scst_dlm_release_lockspace(dlm_lockspace_t *ls, const char *cl_dev_id)
{
	int res;

	SCST_KUNIT_REDIRECT(scst_dlm_release_lockspace, ls, cl_dev_id);
	res = dlm_release_lockspace(ls, 1);
	if (res) {
		PRINT_ERROR("releasing lockspace for %s failed: %d",
			    cl_dev_id, res);
		dump_lockspace(cl_dev_id);
	}
	if (res == -EBUSY) {
		/*
		 * Releasing a lockspace fails if one or more local instances
		 * of DLM locks still exist in the lockspace. If that
		 * happens try to release the lockspace forcibly.
		 */
		res = dlm_release_lockspace(ls, 2);
		if (res)
			PRINT_ERROR("forcibly releasing lockspace for %s failed: %d",
				    cl_dev_id, res);
	}
	if (res == 0)
		PRINT_INFO("released lockspace for %s", cl_dev_id);
	return res;
}

static int scst_dlm_read_data(struct scst_pr_dlm_data *pr_dlm, dlm_lockspace_t *ls,
			      bool *modified)
{
	struct scst_lksb *data = &pr_dlm->data_lksb;
	struct scst_dlm_waiter *waiter = NULL;
	int res;

	lockdep_assert_held(&pr_dlm->ls_mutex);
	if (data->lksb.sb_lkid) {
		res = scst_dlm_lock_wait(ls, DLM_LOCK_PW, data, DLM_LKF_CONVERT | DLM_LKF_VALBLK,
					 PR_DATA_LOCK, NULL);
	} else {
		/* A failed downgrade dropped the lock. Isolate each new request from late ASTs. */
		res = scst_dlm_acquire_waiter(pr_dlm, ls, DLM_LOCK_PW, PR_DATA_LOCK, &waiter);
	}
	if (res < 0)
		return res == -EINVAL ? -EIO : res;

	if (waiter) {
		data->lksb.sb_lkid = waiter->lock.lksb.sb_lkid;
		data->lksb.sb_flags = waiter->lock.lksb.sb_flags;
		memcpy(pr_dlm->lvb, waiter->lvb, sizeof(pr_dlm->lvb));
	}
	/* Every exit converts the lock with the embedded block or drains it. */
	res = scst_copy_from_dlm(pr_dlm->dev, ls, modified);
	kfree(waiter);
	return res;
}

/*
 * Enter with PR_DATA_LOCK in CR mode and keep PR_LOCK until we have
 * imported the repair. A responder may leave before its queued reread.
 */
static int scst_dlm_repair_data(struct scst_pr_dlm_data *pr_dlm, dlm_lockspace_t *ls)
{
	bool modified = false;
	int res;

	lockdep_assert_held(&pr_dlm->ls_mutex);
	scst_trigger_lvb_update(pr_dlm, ls);
	res = scst_dlm_read_data(pr_dlm, ls, &modified);
	if (!res && modified)
		scst_trigger_reread_lvb(pr_dlm, ls);
	return res;
}

SCST_KUNIT_VISIBLE
void scst_dlm_schedule_import(struct scst_pr_dlm_data *pr_dlm, unsigned long delay)
{
	SCST_KUNIT_REDIRECT(scst_dlm_schedule_import, pr_dlm, delay);
	queue_delayed_work(pr_dlm->upd_wq, &pr_dlm->lvb_upd_work, delay);
}

static void scst_dlm_import_failed(struct scst_pr_dlm_data *pr_dlm, int res)
{
	lockdep_assert_held(&pr_dlm->ls_mutex);
	/* Stop serving the old state before acknowledging the peer update. */
	smp_store_release(&pr_dlm->import_pending, true);
	PRINT_WARNING("%s: failed to import PR state (%d), retrying", pr_dlm->dev->virt_name, res);
	scst_dlm_schedule_import(pr_dlm, HZ);
}

static void scst_dlm_import_complete(struct scst_pr_dlm_data *pr_dlm)
{
	lockdep_assert_held(&pr_dlm->ls_mutex);
	/* Publish the new SPC-2 holder and PR state to lockless command checks. */
	smp_store_release(&pr_dlm->import_pending, false);
}

/* Start with PR_DATA_LOCK in PW mode. Drop to CR while peers publish their copy. */
SCST_KUNIT_VISIBLE
int scst_dlm_join_data(struct scst_device *dev, dlm_lockspace_t *ls)
{
	struct scst_pr_dlm_data *pr_dlm = dev->pr_dlm;
	const struct pr_lvb *lvb = (const void *)pr_dlm->lvb;
	bool modified = false;
	int res;

	lockdep_assert_held(&pr_dlm->ls_mutex);
	if (!(pr_dlm->data_lksb.lksb.sb_flags & DLM_SBF_VALNOTVALID) && lvb->version == 0) {
		/* Only a new resource can seed the lockspace from this node. */
		res = scst_copy_to_dlm(dev, ls);
		return scst_dlm_downgrade_data(pr_dlm, ls, !res) ?: res;
	}

	res = scst_copy_from_dlm(dev, ls, &modified);
	if (res == -EINVAL)
		return scst_dlm_repair_data(pr_dlm, ls);
	if (!res && modified)
		scst_trigger_reread_lvb(pr_dlm, ls);
	return res;
}

/*
 * A busy probe cannot distinguish a queued waiter from an in-flight
 * cancellation. Let the holder finish its abort on scsi_tm. Only unlock
 * after a grant AST or an accepted conversion proves we own the lock.
 */
SCST_KUNIT_VISIBLE
void scst_dlm_reap_waiter(dlm_lockspace_t *ls, struct scst_lksb *lock, unsigned long timeout)
{
	for (;;) {
		int res;

		if (wait_for_completion_timeout(&lock->completion, timeout)) {
			if (lock->lksb.sb_status < 0)
				goto out;
			break;
		}
		res = scst_dlm_probe(ls, lock, NULL);
		if (res == -ENOENT)
			goto out;
		if (!res)
			break;
	}
	scst_dlm_force_unlock_and_drain(ls, lock, PR_LOCK);
out:
	scst_dlm_forget_request(lock);
}

static void scst_dlm_reap_work(struct work_struct *work)
{
	struct scst_dlm_waiter *waiter = container_of(work, struct scst_dlm_waiter, work);

	scst_dlm_reap_waiter(waiter->ls, &waiter->lock, HZ);
}

SCST_KUNIT_VISIBLE
void scst_dlm_queue_reap(struct work_struct *work)
{
	SCST_KUNIT_REDIRECT(scst_dlm_queue_reap, work);
	queue_work(system_unbound_wq, work);
}

SCST_KUNIT_VISIBLE
void scst_dlm_flush_reap(struct work_struct *work)
{
	SCST_KUNIT_REDIRECT(scst_dlm_flush_reap, work);
	flush_work(work);
}

/* Finish using ls before shutdown, but keep AST storage until DLM has drained it. */
SCST_KUNIT_VISIBLE
void scst_dlm_release_waiters(struct scst_pr_dlm_data *pr_dlm, dlm_lockspace_t *ls)
{
	struct llist_node *retired = llist_del_all(&pr_dlm->retired);
	struct scst_dlm_waiter *waiter, *tmp;

	llist_for_each_entry(waiter, retired, entry)
		scst_dlm_flush_reap(&waiter->work);
	if (scst_dlm_release_lockspace(ls, pr_dlm->cl_dev_id))
		return;
	pr_dlm->data_ast_pending = false;
	llist_for_each_entry_safe(waiter, tmp, retired, entry)
		kfree(waiter);
}

/*
 * A cancellation can remove the lock ID before its AST runs, or lose
 * the AST altogether. Retain the status block until lockspace shutdown
 * in either case. Only a request with a live ID needs a reaper.
 */
static int scst_dlm_acquire_waiter(struct scst_pr_dlm_data *pr_dlm, dlm_lockspace_t *ls,
				   int mode, const char *name, struct scst_dlm_waiter **owner)
{
	struct scst_dlm_waiter *waiter;
	int flags = mode == DLM_LOCK_PW ? DLM_LKF_VALBLK : 0;
	int res;

	*owner = NULL;
	/* Once a command has changed the LVB it cannot skip the final POST. */
	waiter = kzalloc_flex(*waiter, lvb, flags ? PR_DLM_LVB_LEN : 0,
			      GFP_KERNEL | (mode == DLM_LOCK_PR ? __GFP_NOFAIL : 0));
	if (!waiter)
		return -ENOMEM;
	waiter->ls = ls;
	waiter->lock.pr_dlm = pr_dlm;
	if (flags)
		waiter->lock.lksb.sb_lvbptr = (void *)waiter->lvb;
	res = scst_dlm_lock_wait(ls, mode, &waiter->lock, flags, name, NULL);
	if (res == -EINPROGRESS) {
		INIT_WORK(&waiter->work, scst_dlm_reap_work);
		llist_add(&waiter->entry, &pr_dlm->retired);
		if (waiter->lock.lksb.sb_lkid)
			scst_dlm_queue_reap(&waiter->work);
		return -ETIMEDOUT;
	}
	if (res < 0) {
		kfree(waiter);
		return res;
	}
	*owner = waiter;
	return 0;
}

static void scst_dlm_release_waiter(struct scst_dlm_waiter *waiter, const char *name)
{
	scst_dlm_remove_lock(waiter->ls, &waiter->lock, name);
	kfree(waiter);
}

static int scst_dlm_acquire_pr(struct scst_pr_dlm_data *pr_dlm, dlm_lockspace_t *ls,
			       struct scst_dlm_waiter **owner)
{
	return scst_dlm_acquire_waiter(pr_dlm, ls, DLM_LOCK_EX, PR_LOCK, owner);
}

/* Keep PR_LOCK through the last import and publication of the lockspace. */
SCST_KUNIT_VISIBLE
int scst_dlm_join_lockspace(struct scst_device *dev, dlm_lockspace_t *ls)
{
	struct scst_pr_dlm_data *const pr_dlm = dev->pr_dlm;
	struct scst_dlm_waiter *waiter;
	char lock_name[32];
	int res;

	lockdep_assert_held(&pr_dlm->ls_mutex);
	res = scst_dlm_acquire_pr(pr_dlm, ls, &waiter);
	if (res < 0)
		return res;

	snprintf(lock_name, sizeof(lock_name), PR_POST_JOIN_LOCK,
		 (int)pr_dlm->local_nodeid);
	pr_dlm->post_join_lksb.pr_dlm = pr_dlm;
	res = scst_dlm_lock_wait(ls, DLM_LOCK_NL,
				 &pr_dlm->post_join_lksb, 0, lock_name,
				 scst_dlm_post_bast);
	if (res < 0)
		goto remove_locks;

	snprintf(lock_name, sizeof(lock_name), PR_PRE_JOIN_LOCK,
		 (int)pr_dlm->local_nodeid);
	pr_dlm->pre_join_lksb.pr_dlm = pr_dlm;
	res = scst_dlm_lock_wait(ls, DLM_LOCK_EX,
				 &pr_dlm->pre_join_lksb, 0, lock_name,
				 scst_dlm_pre_bast);
	if (res < 0)
		goto remove_locks;

	res = scst_dlm_lock_wait(ls, DLM_LOCK_PW, &pr_dlm->data_lksb,
				 DLM_LKF_VALBLK, PR_DATA_LOCK, NULL);
	if (res < 0)
		goto remove_locks;

	snprintf(lock_name, sizeof(lock_name), PR_POST_UPDATE_LOCK,
		 (int)pr_dlm->local_nodeid);
	pr_dlm->post_upd_lksb.pr_dlm = pr_dlm;
	res = scst_dlm_lock_wait(ls, DLM_LOCK_NL,
				 &pr_dlm->post_upd_lksb, 0, lock_name,
				 scst_dlm_post_bast);
	if (res < 0)
		goto remove_locks;

	snprintf(lock_name, sizeof(lock_name), PR_PRE_UPDATE_LOCK,
		 (int)pr_dlm->local_nodeid);
	pr_dlm->pre_upd_lksb.pr_dlm = pr_dlm;
	res = scst_dlm_lock_wait(ls, DLM_LOCK_EX, &pr_dlm->pre_upd_lksb,
				 0, lock_name, scst_dlm_pre_bast);
	if (res < 0)
		goto remove_locks;

	res = scst_dlm_join_data(dev, ls);
	if (res < 0)
		goto remove_locks;

	pr_dlm->ls = ls;
	goto unlock_dlm_pr;

remove_locks:
	scst_dlm_remove_locks(pr_dlm, ls);
unlock_dlm_pr:
	scst_dlm_release_waiter(waiter, PR_LOCK);
	return res;
}

/* Called with command execution suspended, before enabling cluster mode. */
static int scst_dlm_join(struct scst_device *dev)
{
	struct scst_pr_dlm_data *const pr_dlm = dev->pr_dlm;
	dlm_lockspace_t *ls;
	char lsp_name[32];
	int res;
	u32 flags;

	mutex_lock(&pr_dlm->ls_mutex);

	res = scst_dlm_update_nodeids(pr_dlm);
	if (res < 0) {
		PRINT_ERROR("scst_dlm_update_nodeids(%s) failed: %d",
			    dev->virt_name, res);
		goto out_unlock_ls;
	}
	if (pr_dlm->participants == 0) {
		res = -ENOTCONN;
		goto out_unlock_ls;
	}

	snprintf(lsp_name, sizeof(lsp_name), "%s%s", SCST_DLM_LOCKSPACE_PFX,
		 pr_dlm->cl_dev_id);

	flags = DLM_LSFL_NEWEXCL;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 11, 0)
	/*
	 * Commit f328a26eeb53 ("dlm: introduce DLM_LSFL_SOFTIRQ_SAFE").
	 * Our callbacks only signal completions or queue work. Avoid
	 * allocating a callback for every grant and unlock outside recovery.
	 */
	flags |= DLM_LSFL_SOFTIRQ;
#endif
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 1, 0)
	/*
	 * See also commit 12cda13cfd53 ("fs: dlm: remove DLM_LSFL_FS from uapi")
	 * # v6.1.
	 */
	flags |= DLM_LSFL_FS;
#endif

	res = scst_dlm_new_lockspace(lsp_name, strlen(lsp_name), &ls,
				     flags, PR_DLM_LVB_LEN);
	if (res) {
		PRINT_ERROR("Creating DLM lockspace %s failed: %d", lsp_name,
			    res);
		goto out_unlock_ls;
	}

	PRINT_INFO("Created DLM lockspace %s for %s", lsp_name, dev->virt_name);

	res = scst_dlm_join_lockspace(dev, ls);
	if (!res)
		goto out_unlock_ls;
	mutex_unlock(&pr_dlm->ls_mutex);

	cancel_work_sync(&pr_dlm->copy_from_dlm_work);
	cancel_work_sync(&pr_dlm->copy_to_dlm_work);
	cancel_delayed_work_sync(&pr_dlm->lvb_upd_work);
	cancel_work_sync(&pr_dlm->reread_lvb_work);

	scst_dlm_release_waiters(pr_dlm, ls);
	return res;

out_unlock_ls:
	mutex_unlock(&pr_dlm->ls_mutex);
	return res;
}

static void scst_dlm_unlock_command(struct scst_pr_dlm_data *pr_dlm)
{
	struct scst_dlm_waiter *waiter = pr_dlm->command;

	lockdep_assert_held(&pr_dlm->ls_mutex);
	pr_dlm->command = NULL;
	mutex_unlock(&pr_dlm->ls_mutex);
	scst_dlm_release_waiter(waiter, PR_LOCK);
}

/*
 * DLM assigns an ID before it grants PR_LOCK. In particular a LUN reset
 * can time out while the holder is waiting for the task management thread
 * to run an abort. Do not wait on the holder's ls_mutex after cancellation.
 * Record the owner only once both locks have been granted.
 */
static void scst_dlm_lock_command(struct scst_device *dev, struct scst_lksb *pr_lksb,
				  bool notify)
{
	struct scst_pr_dlm_data *const pr_dlm = dev->pr_dlm;
	dlm_lockspace_t *ls = pr_dlm->ls;
	struct scst_dlm_waiter *waiter;
	int res;

	memset(pr_lksb, 0, sizeof(*pr_lksb));
	if (!ls)
		return;

	if (scst_dlm_acquire_pr(pr_dlm, ls, &waiter))
		return;

	mutex_lock(&pr_dlm->ls_mutex);
	pr_dlm->command = waiter;
	/* A peer update may have failed while this command waited for PR_LOCK. */
	if (pr_dlm->import_pending) {
		scst_dlm_unlock_command(pr_dlm);
		return;
	}
	if (notify) {
		scst_pr_toggle_lock(pr_dlm, ls, PR_POST_UPDATE_LOCK);
		scst_pr_toggle_lock(pr_dlm, ls, PR_PRE_UPDATE_LOCK);
	}
	res = scst_dlm_lock_wait(ls, DLM_LOCK_PW, &pr_dlm->data_lksb,
				 DLM_LKF_CONVERT | DLM_LKF_VALBLK, PR_DATA_LOCK, NULL);
	if (res < 0) {
		if (notify)
			scst_pr_toggle_lock(pr_dlm, ls, PR_POST_UPDATE_LOCK);
		scst_dlm_unlock_command(pr_dlm);
		return;
	}
	pr_lksb->pr_dlm = pr_dlm;
}

static void scst_dlm_pr_write_lock(struct scst_device *dev,
				   struct scst_lksb *pr_lksb)
{
	scst_dlm_lock_command(dev, pr_lksb, true);
	scst_pr_write_lock(dev);
}

static void scst_dlm_pr_write_unlock(struct scst_device *dev,
				     const struct scst_lksb *pr_lksb)
{
	struct scst_pr_dlm_data *const pr_dlm = dev->pr_dlm;
	dlm_lockspace_t *ls = pr_dlm->ls;

	scst_pr_write_unlock(dev);

	if (!pr_lksb->pr_dlm)
		return;

	scst_dlm_write_data(dev, ls, true);
	scst_pr_toggle_lock(pr_dlm, ls, PR_POST_UPDATE_LOCK);
	scst_dlm_unlock_command(pr_dlm);
}

static bool scst_dlm_reserved(struct scst_device *dev)
{
	WARN_ON_ONCE(in_hardirq() || irqs_disabled());

	return dev->reserved_by || dev->pr_dlm->reserved_by_nodeid;
}

static void scst_dlm_res_lock(struct scst_device *dev,
			      struct scst_lksb *pr_lksb)
	__acquires(&dev->dev_lock)
{
	WARN_ON_ONCE(in_hardirq() || irqs_disabled());
	scst_dlm_lock_command(dev, pr_lksb, false);
	spin_lock_bh(&dev->dev_lock);
	dev->pr_dlm->had_local_reservation = !!dev->reserved_by;
}

SCST_KUNIT_VISIBLE
void scst_dlm_schedule_release(struct scst_pr_dlm_data *pr_dlm, unsigned long delay)
{
	SCST_KUNIT_REDIRECT(scst_dlm_schedule_release, pr_dlm, delay);
	queue_delayed_work(pr_dlm->upd_wq, &pr_dlm->release_work, delay);
}

static void scst_dlm_res_unlock(struct scst_device *dev,
				const struct scst_lksb *pr_lksb)
	__releases(&dev->dev_lock)
{
	struct scst_pr_dlm_data *const pr_dlm = dev->pr_dlm;
	dlm_lockspace_t *ls = pr_dlm->ls;
	struct pr_lvb *lvb = (void *)pr_dlm->lvb;
	bool released = pr_dlm->had_local_reservation && !dev->reserved_by;
	bool update_lvb = pr_lksb->pr_dlm &&
			  be32_to_cpu(lvb->reserved_by_nodeid) != pr_dlm->reserved_by_nodeid;

	spin_unlock_bh(&dev->dev_lock);
	if (!pr_lksb->pr_dlm) {
		/* Session teardown cannot retry the operation like a command. */
		if (released && ls)
			scst_dlm_schedule_release(pr_dlm, 0);
		return;
	}

	scst_dlm_write_data(dev, ls, update_lvb);
	if (update_lvb) {
		scst_pr_toggle_lock(pr_dlm, ls, PR_PRE_UPDATE_LOCK);
		scst_pr_toggle_lock(pr_dlm, ls, PR_POST_UPDATE_LOCK);
	}
	scst_dlm_unlock_command(pr_dlm);
}

/*
 * A reset or disconnect can clear a local holder after a real cancellation.
 * Retry without a session reference. PR_LOCK serializes us with the next
 * reservation. Only clear our own node ID if it still has no local holder.
 */
SCST_KUNIT_VISIBLE
void scst_dlm_release_work(struct work_struct *work)
{
	struct scst_pr_dlm_data *pr_dlm = container_of(work, struct scst_pr_dlm_data,
						      release_work.work);
	struct scst_device *dev = pr_dlm->dev;
	dlm_lockspace_t *ls;
	struct pr_lvb *lvb = (void *)pr_dlm->lvb;
	struct scst_lksb pr_lksb;
	bool invalid, release;
	int res;

	scst_dlm_lock_command(dev, &pr_lksb, false);
	if (!pr_lksb.pr_dlm) {
		scst_dlm_schedule_release(pr_dlm, HZ);
		return;
	}
	ls = pr_dlm->ls;

	invalid = (pr_dlm->data_lksb.lksb.sb_flags & DLM_SBF_VALNOTVALID) || lvb->version != 1;
	spin_lock_bh(&dev->dev_lock);
	release = !invalid && !dev->reserved_by &&
		  be32_to_cpu(lvb->reserved_by_nodeid) == pr_dlm->local_nodeid;
	if (release)
		lvb->reserved_by_nodeid = 0;
	spin_unlock_bh(&dev->dev_lock);

	res = scst_dlm_lock_wait(ls, DLM_LOCK_CR, &pr_dlm->data_lksb,
				 DLM_LKF_CONVERT | (release ? DLM_LKF_VALBLK : 0),
				 PR_DATA_LOCK, NULL);
	/*
	 * A failed conversion leaves PW granted. Asking for PW again with
	 * VALBLK would write the cleared holder without notifying peers.
	 * Retry CR under the same PR_LOCK. On a second failure drop PW
	 * and let a fresh import correct any abandoned reservation.
	 */
	if (res)
		res = scst_dlm_downgrade_data(pr_dlm, ls, release);
	if (!res && release)
		scst_trigger_reread_lvb(pr_dlm, ls);
	else if (!res && invalid)
		res = scst_dlm_repair_data(pr_dlm, ls);
	if (res)
		scst_dlm_import_failed(pr_dlm, res);

	scst_dlm_unlock_command(pr_dlm);
}

/*
 * The registered callback retains the mutable parameter type required by its
 * interface.
 */
/* cppcheck-suppress constParameterCallback symbolName=dev */
/* cppcheck-suppress-begin constParameterCallback symbolName=sess */
static bool scst_dlm_is_rsv_holder(struct scst_device *dev,
				   struct scst_session *sess)
{
	/* cppcheck-suppress-end constParameterCallback symbolName=sess */
	return dev->reserved_by == sess;
}

/*
 * The registered callback retains the mutable parameter type required by
 * its interface.
 */
/* cppcheck-suppress-begin constParameterCallback symbolName=sess */
static bool scst_dlm_is_not_rsv_holder(struct scst_device *dev,
				       struct scst_session *sess)
{
	/* cppcheck-suppress-end constParameterCallback symbolName=sess */
	return dev->pr_dlm->reserved_by_nodeid && dev->reserved_by != sess;
}

static void scst_dlm_reserve(struct scst_device *dev, struct scst_session *sess)
{
	dev->reserved_by = sess;
	dev->pr_dlm->reserved_by_nodeid = sess ? dev->pr_dlm->local_nodeid : 0;
}

static void scst_dlm_pre_bast(void *bastarg, int mode)
{
	struct scst_lksb *pre_lksb = bastarg;
	struct scst_pr_dlm_data *pr_dlm = pre_lksb->pr_dlm;
	const bool join = pre_lksb == &pr_dlm->pre_join_lksb;

	/* An AST must not block, so execute further work asynchronously. */
	if (join)
		queue_work(pr_dlm->to_wq, &pr_dlm->pre_join_work);
	else
		queue_work(pr_dlm->from_wq, &pr_dlm->pre_upd_work);
}

static void scst_pre_join_work(struct work_struct *work)
{
	struct scst_pr_dlm_data *pr_dlm = container_of(work,
				struct scst_pr_dlm_data, pre_join_work);
	dlm_lockspace_t *ls;

	mutex_lock(&pr_dlm->ls_mutex);
	ls = pr_dlm->ls;
	if (ls) {
		scst_dlm_lock_wait(ls, DLM_LOCK_EX, &pr_dlm->post_join_lksb,
				   DLM_LKF_CONVERT, NULL, scst_dlm_post_bast);
		scst_dlm_lock_wait(ls, DLM_LOCK_NL, &pr_dlm->pre_join_lksb,
				   DLM_LKF_CONVERT, NULL, scst_dlm_pre_bast);
	}
	mutex_unlock(&pr_dlm->ls_mutex);
}

SCST_KUNIT_VISIBLE
void scst_pre_upd_work(struct work_struct *work)
{
	struct scst_pr_dlm_data *pr_dlm = container_of(work,
				struct scst_pr_dlm_data, pre_upd_work);
	dlm_lockspace_t *ls;

	mutex_lock(&pr_dlm->ls_mutex);
	ls = pr_dlm->ls;
	if (ls) {
		scst_dlm_lock_wait(ls, DLM_LOCK_EX, &pr_dlm->post_upd_lksb,
				   DLM_LKF_CONVERT, NULL, scst_dlm_post_bast);
		scst_dlm_lock_wait(ls, DLM_LOCK_NL, &pr_dlm->pre_upd_lksb,
				   DLM_LKF_CONVERT, NULL, scst_dlm_pre_bast);
	}
	mutex_unlock(&pr_dlm->ls_mutex);
}

static void scst_dlm_post_bast(void *bastarg, int mode)
{
	struct scst_lksb *post_lksb = bastarg;
	struct scst_pr_dlm_data *pr_dlm = post_lksb->pr_dlm;
	const bool join = post_lksb == &pr_dlm->post_join_lksb;

	/* An AST must not block, so execute further work asynchronously. */
	if (join)
		queue_work(pr_dlm->to_wq, &pr_dlm->copy_to_dlm_work);
	else
		queue_work(pr_dlm->from_wq, &pr_dlm->copy_from_dlm_work);
}

SCST_KUNIT_VISIBLE
void scst_dlm_convert_post(dlm_lockspace_t *ls, int mode, struct scst_lksb *post)
{
	SCST_KUNIT_REDIRECT(scst_dlm_convert_post, ls, mode, post);
	dlm_lock(ls, mode, &post->lksb, DLM_LKF_CONVERT, NULL, 0, 0,
		 scst_dlm_post_ast, post, scst_dlm_post_bast);
}

SCST_KUNIT_VISIBLE
void scst_dlm_schedule_reread(struct scst_pr_dlm_data *pr_dlm)
{
	SCST_KUNIT_REDIRECT(scst_dlm_schedule_reread, pr_dlm);
	queue_work(pr_dlm->upd_wq, &pr_dlm->reread_lvb_work);
}

/*
 * Note: the node that has invoked scst_trigger_lvb_update() holds PR_LOCK
 * in EX mode and waits until this function has finished.
 */
SCST_KUNIT_VISIBLE
void scst_copy_to_dlm_work(struct work_struct *work)
{
	struct scst_pr_dlm_data *pr_dlm = container_of(work,
				struct scst_pr_dlm_data, copy_to_dlm_work);
	struct scst_device *dev = pr_dlm->dev;
	dlm_lockspace_t *ls;
	int res;

	PRINT_INFO("Copying PR state to the DLM");

	mutex_lock(&pr_dlm->ls_mutex);
	ls = pr_dlm->ls;
	if (!ls)
		goto unlock_ls;
	scst_dlm_lock_wait(ls, DLM_LOCK_EX, &pr_dlm->pre_join_lksb,
			   DLM_LKF_CONVERT, NULL, scst_dlm_pre_bast);
	/* Let another member supply the repair while our local copy is stale. */
	if (pr_dlm->import_pending)
		goto unlock_pr;
	res = scst_dlm_lock_wait(ls, DLM_LOCK_PW, &pr_dlm->data_lksb,
				 DLM_LKF_CONVERT | DLM_LKF_VALBLK, PR_DATA_LOCK,
				 NULL);
	if (res < 0) {
		PRINT_WARNING("dlm_lock(%s.%s) returned %d", dev->virt_name,
			      PR_DATA_LOCK, res);
		goto unlock_pr;
	}

	/*
	 * Note: whether or not the PR_DATA_LOCK LVB is valid does not matter
	 * here since we are going to overwrite it anyway.
	 */
	if (pr_dlm->data_lksb.lksb.sb_flags & DLM_SBF_VALNOTVALID)
		PRINT_INFO("%s.%s LVB not valid\n", dev->virt_name,
			   PR_DATA_LOCK);

	scst_dlm_write_data(dev, ls, true);

unlock_pr:
	scst_dlm_convert_post(ls, DLM_LOCK_NL, &pr_dlm->post_join_lksb);

	PRINT_INFO("Finished copying PR state to the DLM");

	scst_dlm_update_nodeids(pr_dlm);

	/*
	 * Dropping the post-join lock lets the joining node release PR_LOCK.
	 * Serialize our notification with the next command via the reread
	 * worker instead of waiting for peer locks under ls_mutex alone.
	 */
	if (!pr_dlm->import_pending)
		scst_dlm_schedule_reread(pr_dlm);

unlock_ls:
	mutex_unlock(&pr_dlm->ls_mutex);
}

/* The peer holds PR_LOCK until we drop our post-update lock. */
SCST_KUNIT_VISIBLE
void scst_dlm_import_update(struct scst_pr_dlm_data *pr_dlm, dlm_lockspace_t *ls)
{
	bool modified = false;
	int res;

	res = scst_dlm_read_data(pr_dlm, ls, &modified);
	if (res) {
		scst_dlm_import_failed(pr_dlm, res);
		return;
	}
	scst_dlm_import_complete(pr_dlm);
	if (modified)
		scst_dlm_schedule_reread(pr_dlm);
}

/*
 * Note: the scst_copy_from_dlm() call below runs outside command context. It
 * is protected against device removal because scst_pr_dlm_cleanup() is
 * invoked before a device is removed and that last function waits until this
 * function has finished and additionally prevents new invocations of this
 * function. The scst_copy_from_dlm() call below is protected against tgt_dev
 * addition or removal (e.g. due to a cable pull) because
 * scst_pr_init_tgt_dev() and scst_pr_clear_tgt_dev() in scst_pres.c protect
 * these manipulations by locking the PR data structures for writing.
 */
SCST_KUNIT_VISIBLE
void scst_copy_from_dlm_work(struct work_struct *work)
{
	struct scst_pr_dlm_data *pr_dlm = container_of(work,
				struct scst_pr_dlm_data, copy_from_dlm_work);
	dlm_lockspace_t *ls;

	mutex_lock(&pr_dlm->ls_mutex);
	ls = pr_dlm->ls;
	if (!ls)
		goto unlock_ls;
	scst_dlm_lock_wait(ls, DLM_LOCK_EX, &pr_dlm->pre_upd_lksb,
			   DLM_LKF_CONVERT, NULL, scst_dlm_pre_bast);
	scst_dlm_import_update(pr_dlm, ls);

	scst_dlm_convert_post(ls, DLM_LOCK_NL, &pr_dlm->post_upd_lksb);

	scst_dlm_update_nodeids(pr_dlm);

unlock_ls:
	mutex_unlock(&pr_dlm->ls_mutex);
}

/*
 * The registered callback retains the mutable parameter type required by its
 * interface.
 */
/* cppcheck-suppress constParameterCallback symbolName=astarg */
static void scst_dlm_post_ast(void *astarg)
{
}

/*
 * A peer holding PR_LOCK may be waiting for our pre-update worker to
 * downgrade its lock. Keep ls_mutex available to that worker while we
 * wait. Cleanup cancels both work items synchronously before releasing
 * the lockspace, but may have detached it by the time we get PR_LOCK.
 */
static void scst_dlm_notify_peers(struct scst_pr_dlm_data *pr_dlm, bool reread)
{
	struct scst_dlm_waiter *waiter;
	dlm_lockspace_t *ls;
	int res;

	mutex_lock(&pr_dlm->ls_mutex);
	ls = pr_dlm->ls;
	mutex_unlock(&pr_dlm->ls_mutex);
	if (!ls)
		return;

	res = scst_dlm_acquire_pr(pr_dlm, ls, &waiter);
	mutex_lock(&pr_dlm->ls_mutex);
	if (pr_dlm->ls != ls)
		goto out;
	if (reread) {
		if (!res && !pr_dlm->import_pending)
			scst_trigger_reread_lvb(pr_dlm, ls);
	} else if (pr_dlm->import_pending) {
		bool modified = false;

		/* A transient failure needs a fresh read, not a peer overwrite. */
		if (!res) {
			res = scst_dlm_read_data(pr_dlm, ls, &modified);
			if (res == -EINVAL)
				res = scst_dlm_repair_data(pr_dlm, ls);
		}
		if (res) {
			scst_dlm_import_failed(pr_dlm, res);
		} else {
			scst_dlm_import_complete(pr_dlm);
			if (modified)
				scst_trigger_reread_lvb(pr_dlm, ls);
		}
	}
out:
	mutex_unlock(&pr_dlm->ls_mutex);
	if (waiter)
		scst_dlm_release_waiter(waiter, PR_LOCK);
}

/* Tell other nodes to refresh their local state from the lock value blocks. */
SCST_KUNIT_VISIBLE
void scst_reread_lvb_work(struct work_struct *work)
{
	struct scst_pr_dlm_data *pr_dlm = container_of(work,
				struct scst_pr_dlm_data, reread_lvb_work);

	scst_dlm_notify_peers(pr_dlm, true);
}

/* Retry a failed live import under PR_LOCK, asking peers to repair invalid data. */
SCST_KUNIT_VISIBLE
void scst_lvb_upd_work(struct work_struct *work)
{
	struct scst_pr_dlm_data *pr_dlm = container_of(work,
				struct scst_pr_dlm_data, lvb_upd_work.work);

	scst_dlm_notify_peers(pr_dlm, false);
}

SCST_KUNIT_VISIBLE
struct workqueue_struct *scst_dlm_create_wq(const char *name, const char *suffix)
{
	SCST_KUNIT_REDIRECT(scst_dlm_create_wq, name, suffix);
	return alloc_ordered_workqueue("%s_%s", WQ_MEM_RECLAIM, name, suffix);
}

/*
 * Caller must ensure that no commands are being executed for device @dev,
 * e.g. by suspending commands before calling this function.
 */
static int scst_pr_dlm_init(struct scst_device *dev, const char *cl_dev_id)
{
	struct scst_pr_dlm_data *pr_dlm;
	struct scst_dev_registrant *reg;
	int res = -ENOMEM;

	compile_time_size_checks();

	list_for_each_entry(reg, &dev->dev_registrants_list,
			    dev_registrants_list_entry)
		scst_dlm_pr_init_reg(dev, reg);

	pr_dlm = kzalloc_obj(*dev->pr_dlm);
	if (!pr_dlm)
		goto out;
	dev->pr_dlm = pr_dlm;
	pr_dlm->dev = dev;
	mutex_init(&pr_dlm->ls_mutex);
	mutex_init(&pr_dlm->request_mutex);
	INIT_HLIST_HEAD(&pr_dlm->pending);
	pr_dlm->data_lksb.pr_dlm = pr_dlm;
	init_llist_head(&pr_dlm->retired);
	pr_dlm->data_lksb.lksb.sb_lvbptr = pr_dlm->lvb;
	INIT_WORK(&pr_dlm->pre_join_work, scst_pre_join_work);
	INIT_WORK(&pr_dlm->pre_upd_work, scst_pre_upd_work);
	INIT_WORK(&pr_dlm->copy_from_dlm_work, scst_copy_from_dlm_work);
	INIT_WORK(&pr_dlm->copy_to_dlm_work, scst_copy_to_dlm_work);
	INIT_DELAYED_WORK(&pr_dlm->lvb_upd_work, scst_lvb_upd_work);
	INIT_WORK(&pr_dlm->reread_lvb_work, scst_reread_lvb_work);
	INIT_DELAYED_WORK(&pr_dlm->release_work, scst_dlm_release_work);

	pr_dlm->cl_dev_id = kstrdup(cl_dev_id, GFP_KERNEL);
	if (!pr_dlm->cl_dev_id)
		goto err_free;

	pr_dlm->from_wq = scst_dlm_create_wq(dev->virt_name, "from_dlm");
	if (!pr_dlm->from_wq)
		goto err_free;

	pr_dlm->to_wq = scst_dlm_create_wq(dev->virt_name, "to_dlm");
	if (!pr_dlm->to_wq)
		goto err_free;

	pr_dlm->upd_wq = scst_dlm_create_wq(dev->virt_name, "upd_dlm");
	if (!pr_dlm->upd_wq)
		goto err_free;

	/*
	 * Instantiate the lockspace such that APTPL registration information
	 * is also made persistent on this node even if this node does not
	 * receive any medium or PR SCSI commands.
	 */
	res = scst_dlm_join(dev);
	if (res)
		goto err_free;

out:
	return res;

err_free:
	scst_pr_dlm_cleanup(dev);
	goto out;
}

/* Caller holds scst_mutex and suspends command execution during teardown. */
static void scst_pr_dlm_cleanup(struct scst_device *dev)
{
	struct scst_pr_dlm_data *const pr_dlm = dev->pr_dlm;
	struct scst_dlm_waiter *waiter;
	dlm_lockspace_t *ls;

	if (!pr_dlm)
		return;
	ls = pr_dlm->ls;
	if (ls) {
		/* No more producers. Finish a pending release before detaching. */
		flush_delayed_work(&pr_dlm->release_work);
		cancel_delayed_work_sync(&pr_dlm->release_work);
		/* Even a drained timeout leaves us without exclusion. */
		while (scst_dlm_acquire_pr(pr_dlm, ls, &waiter))
			schedule_timeout_uninterruptible(HZ);
		mutex_lock(&pr_dlm->ls_mutex);
		scst_dlm_remove_locks(pr_dlm, ls);
		pr_dlm->ls = NULL;
		mutex_unlock(&pr_dlm->ls_mutex);
		scst_dlm_release_waiter(waiter, PR_LOCK);

		if (pr_dlm->from_wq)
			cancel_work_sync(&pr_dlm->copy_from_dlm_work);
		if (pr_dlm->to_wq)
			cancel_work_sync(&pr_dlm->copy_to_dlm_work);
		if (pr_dlm->upd_wq) {
			cancel_delayed_work_sync(&pr_dlm->lvb_upd_work);
			cancel_work_sync(&pr_dlm->reread_lvb_work);
		}
		scst_dlm_release_waiters(pr_dlm, ls);
	} else {
		struct scst_dev_registrant *reg;

		/* Discard pending UAs when rolling back a failed join. */
		scst_pr_write_lock(dev);
		list_for_each_entry(reg, &dev->dev_registrants_list, dev_registrants_list_entry)
			scst_dlm_clear_pending_uas(reg);
		scst_pr_write_unlock(dev);
	}
	if (pr_dlm->upd_wq)
		destroy_workqueue(pr_dlm->upd_wq);
	if (pr_dlm->to_wq)
		destroy_workqueue(pr_dlm->to_wq);
	if (pr_dlm->from_wq)
		destroy_workqueue(pr_dlm->from_wq);
	kfree(pr_dlm->nodeid);
	kfree(pr_dlm->cl_dev_id);
	/* A failed lockspace release cannot rule out a late cancellation. */
	if (!pr_dlm->data_ast_pending)
		kfree(pr_dlm);
	dev->pr_dlm = NULL;
}

static struct scst_dlm_rem_ua *scst_dlm_alloc_rem_ua(void)
{
	struct scst_dlm_rem_ua *ua = NULL;

	ua = kzalloc_obj(struct scst_dlm_rem_ua);
	if (!ua) {
		PRINT_ERROR("Unable to allocate unit attention");
		goto out;
	}

	TRACE_MEM("Allocated dlm ua %p", ua);

	ua->lksb.lksb.sb_lvbptr = (void *)ua->lvb;
	ua->lksb.lksb.sb_lkid = 0;

out:
	return ua;
}

static void scst_dlm_free_rem_ua(struct scst_dlm_rem_ua *ua)
{
	TRACE_MEM("Freeing dlm ua %p", ua);
	kfree(ua);
}

/*
 * scst_dlm_pr_reg_queue_rem_ua - queue a remote unit attention for transmission to the remote node
 */
static void scst_dlm_pr_reg_queue_rem_ua(struct scst_device *dev,
					 struct scst_dev_registrant *reg,
					 int key, int asc, int ascq)
{
	struct scst_dlm_rem_ua *ua = NULL;

	TRACE_ENTRY();
	lockdep_assert_pr_write_lock_held(dev);

	ua = scst_dlm_alloc_rem_ua();
	if (!ua) {
		PRINT_ERROR("Unable to allocate unit attention for dlm registrant");
		return;
	}

	ua->key = key;
	ua->asc = asc;
	ua->ascq = ascq;

	/* Both DLM copy paths access this list under dev_pr_mutex. */
	list_add_tail(&ua->rem_ua_list_entry, &reg->pending_rem_ua_list);

	TRACE_EXIT();
}

/*
 * scst_dlm_pr_reg_release_rem_ua - remove from list and free remote unit attention data structure
 */
static void scst_dlm_pr_reg_release_rem_ua(struct scst_dlm_rem_ua *ua)
{
	TRACE_ENTRY();

	TRACE_DBG("Releasing dlm ua %p", ua);
	list_del(&ua->rem_ua_list_entry);
	scst_dlm_free_rem_ua(ua);

	TRACE_EXIT();
}

/*
 * scst_dlm_pr_reg_send_rem_ua - send a unit attention to the registrant on a remote node
 *
 * This will create a lock containing the necessary UA information, increment next_rem_ua_idx and
 * add the struct scst_dlm_rem_ua to the registrant's sent_rem_ua_list.
 */
static void scst_dlm_pr_reg_send_rem_ua(struct scst_device *dev, dlm_lockspace_t *ls,
					struct scst_dev_registrant *reg, struct scst_dlm_rem_ua *ua)
{
	char reg_ua_name[32];
	struct dlm_ua_lvb *ua_lvb;

	TRACE_ENTRY();

	snprintf(reg_ua_name, sizeof(reg_ua_name), PR_REG_UA_LOCK, reg->dlm_idx,
		 reg->next_rem_ua_idx);

	/* Always create a new lock. */
	ua->lksb.pr_dlm = dev->pr_dlm;
	if (scst_dlm_lock_wait(ls, DLM_LOCK_NL, &ua->lksb, 0, reg_ua_name, NULL) < 0) {
		PRINT_ERROR("Failed to lock (NL) %s.%s", dev->virt_name, reg_ua_name);
		goto out;
	}

	if (scst_dlm_lock_wait(ls, DLM_LOCK_PW, &ua->lksb,
			       DLM_LKF_VALBLK | DLM_LKF_CONVERT,
			       reg_ua_name, NULL) < 0) {
		PRINT_ERROR("Failed to lock %s.%s", dev->virt_name, reg_ua_name);
		goto out;
	}

	ua_lvb = (void *)ua->lksb.lksb.sb_lvbptr;

	memset(ua->lvb, 0, sizeof(ua->lvb));
	ua_lvb->version = 1;
	ua_lvb->key = ua->key;
	ua_lvb->asc = ua->asc;
	ua_lvb->ascq = ua->ascq;

	scst_dlm_lock_wait(ls, DLM_LOCK_CR, &ua->lksb,
			   DLM_LKF_CONVERT | DLM_LKF_VALBLK,
			   reg_ua_name, NULL);
	reg->next_rem_ua_idx++;
	list_add_tail(&ua->rem_ua_list_entry, &reg->sent_rem_ua_list);

out:
	TRACE_EXIT();
}

/*
 * scst_dlm_rm_rem_ua_ls - Remove the DLM lock associated with a remote unit
 * attention. After this returns, no further AST can fire for &ua->lksb, so
 * the rem_ua may be freed.
 */
static void scst_dlm_rm_rem_ua_ls(dlm_lockspace_t *ls, struct scst_dlm_rem_ua *ua)
{
	if (!ua->lksb.lksb.sb_lkid)
		return;
	scst_dlm_remove_lock(ls, &ua->lksb, NULL);
}

const struct scst_cl_ops scst_dlm_cl_ops = {
	.pr_init		= scst_pr_dlm_init,
	.pr_cleanup		= scst_pr_dlm_cleanup,
	.pr_init_reg		= scst_dlm_pr_init_reg,
	.pr_rm_reg		= scst_dlm_pr_rm_reg,
	.pr_write_lock		= scst_dlm_pr_write_lock,
	.pr_write_unlock	= scst_dlm_pr_write_unlock,
	.reserved		= scst_dlm_reserved,
	.res_lock		= scst_dlm_res_lock,
	.res_unlock		= scst_dlm_res_unlock,
	.is_rsv_holder		= scst_dlm_is_rsv_holder,
	.is_not_rsv_holder	= scst_dlm_is_not_rsv_holder,
	.reserve		= scst_dlm_reserve,
	.pr_reg_queue_rem_ua	= scst_dlm_pr_reg_queue_rem_ua,
};

#endif
