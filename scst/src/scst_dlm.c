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
	u16 index;

	struct scst_lksb lksb;
	char lvb[PR_DLM_LVB_LEN];

	/*
	 * Keep the list entry name generic as expect to reuse the struct
	 * definition in multiple contexts, e.g. pending_rem_ua_list and
	 * sent_rem_ua_list in struct scst_dev_registrant
	 */
	struct list_head rem_ua_list_entry;
};

/*
 * PR_LOCK and peer requests have no LVB or blocking callback. Only DLM
 * needs their status after unlock submission. Keep it off the issuing
 * thread's stack so a lost unlock callback cannot stall task management.
 */
struct scst_dlm_temp {
	struct scst_lksb lock;
	struct llist_node node;
	dlm_lockspace_t *ls;
	bool pending;
};

static void scst_pr_dlm_cleanup(struct scst_device *dev);
static void scst_dlm_pre_bast(void *bastarg, int mode);
static void scst_dlm_post_bast(void *bastarg, int mode);
static struct scst_dlm_rem_ua *scst_dlm_alloc_rem_ua(void);
static void scst_dlm_free_rem_ua(struct scst_dlm_rem_ua *ua);
static void scst_dlm_pr_reg_release_rem_ua(struct scst_dlm_rem_ua *ua);
static int scst_dlm_pr_reg_send_rem_ua(struct scst_device *dev, dlm_lockspace_t *ls,
				       struct scst_dev_registrant *reg, struct scst_dlm_rem_ua *ua);
static void scst_dlm_rm_rem_ua_ls(dlm_lockspace_t *ls, struct scst_dlm_rem_ua *ua);
static int scst_dlm_read_rem_ua(struct scst_device *dev, dlm_lockspace_t *ls,
				const struct scst_dev_registrant *reg, int index,
				struct scst_dlm_rem_ua *ua);
#ifndef SCST_KUNIT_ENABLED
static void scst_dlm_remove_lock(dlm_lockspace_t *ls, struct scst_lksb *lksb,
				 const char *name);
#endif

static inline void compile_time_size_checks(void)
{
	BUILD_BUG_ON(sizeof(struct pr_lvb) > PR_DLM_LVB_LEN);
	BUILD_BUG_ON(sizeof(struct pr_lvb) != 40);
	BUILD_BUG_ON(sizeof(struct pr_reg_lvb) > PR_DLM_LVB_LEN);
	BUILD_BUG_ON(sizeof(struct pr_reg_lvb) != 256);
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
static void scst_dlm_force_unlock_and_drain(dlm_lockspace_t *ls, struct scst_lksb *lksb,
					    const char *name, unsigned long timeout)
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
		 * Repeating it trips a DLM warning. A normal unlock can
		 * be retried until the lock has no outstanding operation.
		 */
		flags = 0;
		schedule_timeout_uninterruptible(HZ);
	}

	if (!lksb->temp)
		timeout = 60 * HZ;
	while (!wait_for_completion_timeout(&lksb->drained, timeout)) {
		PRINT_WARNING("draining unlock (lkid=%08x name=%s, %ums)",
			      lkid, name ? : "?",
			      jiffies_to_msecs(jiffies - start));
		if (lksb->temp) {
			lksb->temp->pending = true;
			return;
		}
	}
}

/*
 * DLM accepts a conversion only on an idle grant. Drop abandoned requests
 * to NL, but keep at least CR on live data throughout recovery. Drain the
 * unlock even if the original callback was merely delayed.
 */
SCST_KUNIT_VISIBLE
int scst_dlm_drop_grant(dlm_lockspace_t *ls, int mode, struct scst_lksb *lksb, int flags,
			void (*bast)(void *, int))
{
	SCST_KUNIT_REDIRECT(scst_dlm_drop_grant, ls, mode, lksb, flags, bast);
	return dlm_lock(ls, mode, &lksb->lksb, flags, NULL, 0, 0, scst_dlm_ast, lksb, bast);
}

static void scst_dlm_replace_grant(dlm_lockspace_t *ls, struct scst_lksb *lksb, const char *name);

/*
 * Use the caller's flags here. A new lock can be abandoned on timeout,
 * even when acquired by converting our temporary NL grant. A conversion
 * of an existing lock must instead preserve it for the caller.
 */
SCST_KUNIT_VISIBLE
int scst_dlm_wait_for_grant(dlm_lockspace_t *ls, int mode, struct scst_lksb *lksb,
			    int flags, const char *name, void (*bast)(void *, int),
			    unsigned long timeout)
{
	bool new_lock = !(flags & DLM_LKF_CONVERT);
	int res = 0;

	if (wait_for_completion_timeout(&lksb->completion, timeout))
		return lksb->lksb.sb_status;

	/* Never cancel the initial NL request. It cannot queue behind a holder. */
	if (!new_lock || mode != DLM_LOCK_NL)
		res = scst_dlm_unlock(ls, lksb, DLM_LKF_CANCEL | (flags & DLM_LKF_VALBLK));
	/*
	 * A failed send can leave CANCEL set. Repeating it is invalid, and
	 * the PR_LOCK holder can be waiting for this task management thread.
	 * A temporary lock with no LVB is safe to destroy even while queued.
	 */
	if (res < 0 && new_lock && !(flags & DLM_LKF_VALBLK))
		goto destroy;

	timeout = min_t(unsigned long, timeout, 10 * HZ);
	while (!wait_for_completion_timeout(&lksb->completion, timeout)) {
		PRINT_WARNING("Waiting for DLM lock %08x (res=%d)", lksb->lksb.sb_lkid, res);
		if (new_lock) {
			if (!scst_dlm_drop_grant(ls, DLM_LOCK_NL, lksb, DLM_LKF_CONVERT, bast))
				goto destroy;
			continue;
		}
		/*
		 * Older DLM workers look up the current AST even for a
		 * queued grant. Drain the notification lock and let the
		 * handoff acquire a fresh one under the opposite EX grant.
		 */
		if (bast)
			goto destroy;
		/* Only removal converts to NL without a blocking callback. */
		if (mode == DLM_LOCK_NL)
			return -ETIMEDOUT;
		/* Only finish a pending write. An upgrade never publishes data. */
		if (mode != DLM_LOCK_CR)
			flags = DLM_LKF_CONVERT;
		if (!scst_dlm_drop_grant(ls, DLM_LOCK_CR, lksb, flags, NULL)) {
			scst_dlm_replace_grant(ls, lksb, name);
			return mode == DLM_LOCK_CR ? 0 : -ETIMEDOUT;
		}
	}
	return lksb->lksb.sb_status;

destroy:
	scst_dlm_force_unlock_and_drain(ls, lksb, NULL, timeout);
	lksb->lksb.sb_lkid = 0;
	return -ETIMEDOUT;
}

SCST_KUNIT_VISIBLE
int scst_dlm_submit_lock(dlm_lockspace_t *ls, int mode, struct scst_lksb *lksb, int flags,
			 const char *name, void (*bast)(void *, int))
{
	SCST_KUNIT_REDIRECT(scst_dlm_submit_lock, ls, mode, lksb, flags, name, bast);
	init_completion(&lksb->completion);
	return dlm_lock(ls, mode, &lksb->lksb, flags, (void *)name, name ? strlen(name) : 0, 0,
			scst_dlm_ast, lksb, bast);
}

/*
 * Cancelling a queued new request destroys its ID, so a lost cancellation
 * callback leaves nothing to probe. Convert an expedited NL grant instead.
 * Both cancellation and NOQUEUE rejection then leave the NL grant alive.
 */
SCST_KUNIT_VISIBLE
int scst_dlm_acquire(dlm_lockspace_t *ls, int mode, struct scst_lksb *lksb, int flags,
		     const char *name, void (*bast)(void *, int), unsigned long timeout)
{
	bool new_lock = !(flags & DLM_LKF_CONVERT);
	int res;

	if (new_lock) {
		res = scst_dlm_submit_lock(ls, DLM_LOCK_NL, lksb, DLM_LKF_EXPEDITE, name, bast);
		if (!res)
			res = scst_dlm_wait_for_grant(ls, DLM_LOCK_NL, lksb, 0, name, bast,
						      timeout);
		if (res < 0)
			lksb->lksb.sb_lkid = 0;
		if (res < 0 || mode == DLM_LOCK_NL)
			return res;
	}

	res = scst_dlm_submit_lock(ls, mode, lksb, flags | DLM_LKF_CONVERT, NULL, bast);
	if (!res)
		res = scst_dlm_wait_for_grant(ls, mode, lksb, flags, name, bast, timeout);
	if (res < 0 && new_lock && lksb->lksb.sb_lkid) {
		/* Submission failed or cancellation completed. We still own NL. */
		scst_dlm_force_unlock_and_drain(ls, lksb, name, timeout);
		lksb->lksb.sb_lkid = 0;
	}
	return res;
}

/**
 * scst_dlm_lock_wait - Wait until a DLM lock has been granted
 * @ls:     DLM lock space.
 * @mode:   DLM lock mode.
 * @lksb:   DLM lock status block.
 * @flags:  DLM flags.
 * @name:   Resource name for new locks and recovery of data conversions.
 * @bast:   AST to be invoked in case this lock blocks another one.
 */
SCST_KUNIT_VISIBLE
int scst_dlm_lock_wait(dlm_lockspace_t *ls, int mode, struct scst_lksb *lksb, int flags,
		       const char *name, void (*bast)(void *, int))
{
	SCST_KUNIT_REDIRECT(scst_dlm_lock_wait, ls, mode, lksb, flags, name, bast);
	return scst_dlm_acquire(ls, mode, lksb, flags, name, bast, 60 * HZ);
}

/*
 * A late unlock can race retirement. Only consume completed entries
 * until dlm_release_lockspace() has stopped the callback workers.
 */
SCST_KUNIT_VISIBLE
void scst_dlm_reap_locks(struct scst_pr_dlm_data *pr_dlm, const dlm_lockspace_t *stopped)
{
	struct llist_node *head = llist_del_all(&pr_dlm->retired);

	while (head) {
		struct scst_dlm_temp *temp = llist_entry(head, struct scst_dlm_temp, node);

		head = head->next;
		if (temp->ls == stopped || try_wait_for_completion(&temp->lock.drained))
			kfree(temp);
		else
			llist_add(&temp->node, &pr_dlm->retired);
	}
}

static void scst_dlm_put_temp(struct scst_pr_dlm_data *pr_dlm, struct scst_lksb *handle)
{
	struct scst_dlm_temp *temp = handle->temp;

	handle->temp = NULL;
	if (temp->pending)
		llist_add(&temp->node, &pr_dlm->retired);
	else
		kfree(temp);
}

static int scst_dlm_lock_temp(struct scst_pr_dlm_data *pr_dlm, dlm_lockspace_t *ls,
			      struct scst_lksb *handle, int mode, int flags, const char *name)
{
	struct scst_dlm_temp *temp;
	int res;

	if (!llist_empty(&pr_dlm->retired))
		scst_dlm_reap_locks(pr_dlm, NULL);
	temp = kzalloc_obj(*temp);
	if (!temp)
		return -ENOMEM;
	/* The caller holds the handle. Only the embedded lock goes to DLM. */
	handle->temp = temp;
	temp->ls = ls;
	temp->lock.temp = temp;
	res = scst_dlm_lock_wait(ls, mode, &temp->lock, flags, name, NULL);
	handle->lksb.sb_lkid = temp->lock.lksb.sb_lkid;
	if (res < 0)
		scst_dlm_put_temp(pr_dlm, handle);
	return res;
}

SCST_KUNIT_VISIBLE
void scst_dlm_unlock_temp(struct scst_pr_dlm_data *pr_dlm, dlm_lockspace_t *ls,
			  struct scst_lksb *handle, const char *name)
{
	if (!handle->temp)
		return;
	scst_dlm_remove_lock(ls, &handle->temp->lock, name);
	handle->lksb.sb_lkid = 0;
	scst_dlm_put_temp(pr_dlm, handle);
}

/*
 * Once local PR state has changed, finish every slot before publishing
 * the data LVB. Skipping a slot can expose its old holder with the new
 * registrant count, even to our own UA retry worker.
 */
static void scst_dlm_lock_retry(dlm_lockspace_t *ls, int mode, struct scst_lksb *lksb,
				int flags, const char *name)
{
	for (;;) {
		int res = scst_dlm_lock_wait(ls, mode, lksb, flags, name, NULL);

		if (res >= 0)
			return;
		PRINT_WARNING("Retrying lock %s (lkid=%08x, mode=%d, res=%d)",
			      name ? : "?", lksb->lksb.sb_lkid, mode, res);
		schedule_timeout_uninterruptible(HZ / 10);
	}
}

/*
 * Older DLM workers look up the current AST when dispatching a queued
 * callback. A second conversion on the same ID cannot distinguish its
 * completion from the delayed original. Keep the LVB alive with a
 * separate CR grant until the old ID has drained and a fresh CR grant
 * has taken its place. A peer probing for the last user of PR_DATA_LOCK
 * must still see us during the handoff. Neither request publishes the LVB.
 */
static void scst_dlm_replace_grant(dlm_lockspace_t *ls, struct scst_lksb *lksb, const char *name)
{
	struct scst_lksb pin = {};

	scst_dlm_lock_retry(ls, DLM_LOCK_CR, &pin, 0, name);
	scst_dlm_force_unlock_and_drain(ls, lksb, name, 60 * HZ);
	lksb->lksb.sb_lkid = 0;
	scst_dlm_lock_retry(ls, DLM_LOCK_CR, lksb, 0, name);
	scst_dlm_force_unlock_and_drain(ls, &pin, name, 60 * HZ);
}

/*
 * A rejected conversion leaves the PW grant in place. A peer can take
 * PR_LOCK as soon as we release it and then block on that grant. Finish
 * the conversion here, including any pending LVB write, before handoff.
 */
static void scst_dlm_downgrade(dlm_lockspace_t *ls, struct scst_lksb *lksb,
			       const char *name, bool publish)
{
	int flags = DLM_LKF_CONVERT | (publish ? DLM_LKF_VALBLK : 0);

	scst_dlm_lock_retry(ls, DLM_LOCK_CR, lksb, flags, name);
}

/* Number of persistent reservation registrants. */
static u32 scst_pr_num_regs(struct scst_device *dev)
{
	struct scst_dev_registrant *reg;
	u32 num_regs = 0;

	lockdep_assert_pr_read_lock_held(dev);

	list_for_each_entry(reg, &dev->dev_registrants_list,
			    dev_registrants_list_entry)
		num_regs++;

	return num_regs;
}

/* DLM-specific registrant initialization. */
static void scst_dlm_pr_init_reg(struct scst_device *dev,
				 struct scst_dev_registrant *reg)
{
	reg->lksb.lksb.sb_lvbptr = (void *)reg->lvb;
	reg->lksb.lksb.sb_lkid = 0;
	reg->dlm_idx = -1;
	memset(reg->lvb, 0, sizeof(reg->lvb));
	reg->registered_by_nodeid = U32_MAX;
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

/* Copy SPC-2 reservation state from the DLM LVB into @dev. */
static bool scst_copy_res_from_dlm(struct scst_device *dev, struct pr_lvb *lvb)
{
	struct scst_pr_dlm_data *const pr_dlm = dev->pr_dlm;
	bool modified_lvb = false;

	spin_lock_bh(&dev->dev_lock);
	pr_dlm->reserved_by_nodeid = be32_to_cpu(lvb->reserved_by_nodeid);
	pr_dlm->res_generation = be32_to_cpu(lvb->res_generation);
	if (dev->reserved_by &&
	    pr_dlm->reserved_by_nodeid != pr_dlm->local_nodeid) {
		PRINT_WARNING("%s: dropping SPC-2 reservation for %s (due to split-brain ?) because node %d holds a reservation",
			      dev->virt_name,
			      dev->reserved_by->initiator_name,
			      pr_dlm->reserved_by_nodeid);
		dev->reserved_by = NULL;
	}
	if (!dev->reserved_by &&
	    pr_dlm->reserved_by_nodeid == pr_dlm->local_nodeid) {
		PRINT_WARNING("%s: dropping SPC-2 reservation (due to restart or split-brain ?) and triggering LVB update because of inconstency (holder %d / not rsrvd)",
			      dev->virt_name, pr_dlm->reserved_by_nodeid);
		pr_dlm->reserved_by_nodeid = 0;
		lvb->reserved_by_nodeid = 0;
		modified_lvb = true;
	}
	if (dev->reserved_by)
		WARN_ONCE(pr_dlm->reserved_by_nodeid != pr_dlm->local_nodeid,
			  "%d != %d\n", pr_dlm->reserved_by_nodeid,
			  pr_dlm->local_nodeid);
	else
		WARN_ON_ONCE(pr_dlm->reserved_by_nodeid ==
			     pr_dlm->local_nodeid);
	/*
	 * To do: something like scst_do_nexus_loss_sess() for the session that
	 * held the dropped reservation. That needs a session reference taken
	 * here with percpu_ref_tryget(), not scst_sess_get(): the holder may
	 * already be unregistered, with its refcount at zero.
	 */
	spin_unlock_bh(&dev->dev_lock);

	return modified_lvb;
}

static u64 scst_dlm_reg_id(const struct scst_dev_registrant *reg)
{
	const struct pr_reg_lvb *lvb = (const void *)reg->lvb;

	return be64_to_cpu(lvb->reg_id);
}

SCST_KUNIT_VISIBLE
void scst_dlm_schedule_ua_retry(struct scst_pr_dlm_data *pr_dlm)
{
	SCST_KUNIT_REDIRECT(scst_dlm_schedule_ua_retry, pr_dlm);
	queue_delayed_work(pr_dlm->upd_wq, &pr_dlm->retry_ua_work, HZ);
}

/*
 * Called under scst_mutex after attach_tgt, sysfs and list insertion.
 * A replacement may not own the registration until its predecessor
 * drains. Look up the nexus rather than relying on tgt_dev->registrant.
 */
void scst_dlm_tgt_dev_linked(struct scst_tgt_dev *tgt_dev)
{
	struct scst_device *dev = tgt_dev->dev;
	struct scst_session *sess = tgt_dev->sess;
	struct scst_dev_registrant *reg;

	if (!dev->pr_dlm || !sess->transport_id)
		return;

	lockdep_assert_held(&scst_mutex);
	scst_pr_write_lock(dev);
	reg = scst_pr_find_reg(dev, sess->transport_id, sess->tgt->rel_tgt_id);
	if (reg) {
		/* A peer may have registered between PR setup and insertion. */
		if (!reg->tgt_dev) {
			reg->tgt_dev = tgt_dev;
			tgt_dev->registrant = reg;
		}
		if (reg->next_rem_ua_idx)
			scst_dlm_schedule_ua_retry(dev->pr_dlm);
	}
	scst_pr_write_unlock(dev);
}

/*
 * Only dev_tgt_dev_list contains mappings that survived attach and
 * sysfs creation and have not yet been removed. Keep dev_lock through
 * local delivery so LUN replacement cannot unlink the chosen mapping.
 */
static struct scst_tgt_dev *scst_dlm_find_nexus(struct scst_device *dev,
						const struct scst_dev_registrant *reg)
{
	struct scst_tgt_dev *t, *found = NULL;

	lockdep_assert_held(&dev->dev_lock);
	list_for_each_entry(t, &dev->dev_tgt_dev_list, dev_tgt_dev_list_entry) {
		if (test_bit(SCST_TGT_DEV_UNLINKED, &t->tgt_dev_flags) ||
		    READ_ONCE(t->sess->shut_phase) != SCST_SESS_SPH_READY ||
		    t->sess->tgt->rel_tgt_id != reg->rel_tgt_id ||
		    !tid_equal(t->sess->transport_id, reg->transport_id))
			continue;
		if (READ_ONCE(t->sess->init_phase) != SCST_SESS_IPH_READY) {
			if (!found)
				found = ERR_PTR(-EAGAIN);
			continue;
		}
		found = t;
		if (t == reg->tgt_dev)
			break;
	}
	return found;
}

static int scst_dlm_deliver_batch(struct scst_device *dev, const struct scst_dev_registrant *reg,
				  const struct dlm_ua_lvb *batch, int count)
{
	struct scst_tgt_dev *t;
	const struct list_head *last;
	u8 sense[SCST_STANDARD_SENSE_LEN];
	int i, ret = 0;

	spin_lock_bh(&dev->dev_lock);
	t = scst_dlm_find_nexus(dev, reg);
	if (IS_ERR_OR_NULL(t)) {
		ret = t ? PTR_ERR(t) : -ENODEV;
		goto out;
	}

	spin_lock(&t->tgt_dev_lock);
	last = t->UA_list.prev;
	for (i = 0; i < count; i++) {
		scst_set_sense(sense, sizeof(sense), dev->d_sense, batch[i].key,
			       batch[i].asc, batch[i].ascq);
		if (scst_check_set_UA_locked(t, sense, sizeof(sense), 0))
			continue;
		/* Roll back only entries appended by this attempt. */
		while (t->UA_list.prev != last) {
			struct scst_tgt_dev_UA *ua;

			ua = list_last_entry(&t->UA_list, struct scst_tgt_dev_UA, UA_list_entry);
			scst_tgt_dev_del_free_UA(t, ua);
		}
		ret = -ENOMEM;
		break;
	}
	spin_unlock(&t->tgt_dev_lock);
out:
	spin_unlock_bh(&dev->dev_lock);
	return ret;
}

/*
 * Both copy paths hold the registration in PW mode. In particular a
 * retry can publish after importing the current key, slot and tail.
 * Stop on the first failure so later entries cannot overtake it.
 */
static bool scst_dlm_publish_pending(struct scst_device *dev, dlm_lockspace_t *ls,
				     struct scst_dev_registrant *reg)
{
	struct scst_dlm_rem_ua *ua, *tmp;
	bool published = false;

	if (!reg->next_rem_ua_idx)
		scst_dlm_clear_sent_uas(ls, reg);

	list_for_each_entry_safe(ua, tmp, &reg->pending_rem_ua_list, rem_ua_list_entry) {
		int ret = scst_dlm_pr_reg_send_rem_ua(dev, ls, reg, ua);

		if (ret < 0) {
			if (ret != -EPROTONOSUPPORT)
				scst_dlm_schedule_ua_retry(dev->pr_dlm);
			break;
		}
		published = true;
	}
	return published;
}

/*
 * A transient failure after the first entry must not expose a prefix to
 * the initiator. The next attempt starts at the beginning of the queue.
 */
static bool scst_dlm_receive_remote_uas(struct scst_device *dev, dlm_lockspace_t *ls,
					const struct scst_dev_registrant *reg)
{
	struct scst_dlm_rem_ua *ua;
	struct dlm_ua_lvb *batch;
	int i, count = 0, ret = -ENOMEM;

	ua = scst_dlm_alloc_rem_ua();
	batch = kvmalloc_array(reg->next_rem_ua_idx, sizeof(*batch), GFP_KERNEL);
	if (!ua || !batch)
		goto out;

	for (i = 0; i < reg->next_rem_ua_idx; i++) {
		ret = scst_dlm_read_rem_ua(dev, ls, reg, i, ua);
		scst_dlm_rm_rem_ua_ls(ls, ua);
		if (ret < 0)
			goto out;
		if (ret)
			memcpy(&batch[count++], ua->lvb, sizeof(*batch));
	}

	ret = scst_dlm_deliver_batch(dev, reg, batch, count);
out:
	scst_dlm_free_rem_ua(ua);
	kvfree(batch);
	if (ret < 0 && ret != -EPROTONOSUPPORT && ret != -ENODEV)
		scst_dlm_schedule_ua_retry(dev->pr_dlm);
	return ret >= 0;
}

/*
 * Acknowledging a UA changes only its registration LVB. Even a peer
 * with the same PR revision can have missed the last acknowledgment.
 * Only a complete import of valid slots can restore write access.
 */
static int scst_dlm_invalid_slot(struct scst_pr_dlm_data *pr_dlm, const char *name)
{
	pr_dlm->invalid_reg_lvb = true;
	PRINT_ERROR_RATELIMITED("%s.%s: invalid registration, cannot recover remote UA state",
				pr_dlm->dev->virt_name, name);
	return -ENOTRECOVERABLE;
}

/*
 * Update local PR and registrant information from the content of the DLM LVB's.
 * Caller must hold PR_DATA_LOCK in PW mode.
 */
SCST_KUNIT_VISIBLE
int scst_copy_from_dlm(struct scst_device *dev, dlm_lockspace_t *ls, bool *modified_lvb)
{
	struct scst_pr_dlm_data *const pr_dlm = dev->pr_dlm;
	struct pr_lvb *lvb = (void *)pr_dlm->lvb;
	struct scst_lksb *reg_lksb = NULL;
	struct scst_dev_registrant *reg, *tmp_reg;
	int i, res = -ENOMEM;
	u32 nr_registrants;
	u8 *reg_lvb_content = NULL;
	bool incomplete = false;

	lockdep_assert_held(&pr_dlm->ls_mutex);

	nr_registrants = be32_to_cpu(lvb->nr_registrants);
	if (nr_registrants) {
		reg_lksb = vcalloc(nr_registrants, sizeof(*reg_lksb) + PR_DLM_LVB_LEN);
		if (!reg_lksb) {
			PRINT_ERROR("%s: failed to allocate %u * %zu bytes of memory",
				    __func__, nr_registrants,
				    sizeof(*reg_lksb) + PR_DLM_LVB_LEN);
			goto out;
		}
		reg_lvb_content = (u8 *)(reg_lksb + nr_registrants);
	}

	for (i = 0; i < nr_registrants; i++) {
		char reg_name[32];
		struct pr_reg_lvb *reg_lvb;

		snprintf(reg_name, sizeof(reg_name), PR_REG_LOCK, i);
		reg_lvb = (struct pr_reg_lvb *)(reg_lvb_content + i * PR_DLM_LVB_LEN);
		reg_lksb[i].lksb.sb_lvbptr = (void *)reg_lvb;
		res = scst_dlm_lock_wait(ls, DLM_LOCK_PW, &reg_lksb[i],
					 DLM_LKF_VALBLK, reg_name, NULL);
		if (res < 0) {
			res = -EFAULT;
			PRINT_ERROR("locking %s.%s failed", dev->virt_name,
				    reg_name);
			goto cancel;
		} else if (reg_lksb[i].lksb.sb_flags & DLM_SBF_VALNOTVALID) {
			res = scst_dlm_invalid_slot(pr_dlm, reg_name);
			goto cancel;
		} else if (reg_lvb->version != SCST_PR_LVB_VERSION || !reg_lvb->reg_id) {
			res = -EPROTONOSUPPORT;
			PRINT_ERROR("%s.%s: bad registration version %d or ID %llu",
				    dev->virt_name, reg_name, reg_lvb->version,
				    be64_to_cpu(reg_lvb->reg_id));
			goto cancel;
		}
	}

	*modified_lvb = scst_copy_res_from_dlm(dev, lvb);

	scst_pr_write_lock(dev);

	dev->pr_aptpl = lvb->pr_aptpl;
	dev->pr_generation = be32_to_cpu(lvb->pr_generation);
	dev->pr_is_set = lvb->pr_is_set;
	dev->pr_type = lvb->pr_type;
	dev->pr_scope = lvb->pr_scope;
	dev->pr_holder = NULL;

	list_for_each_entry(reg, &dev->dev_registrants_list,
			    dev_registrants_list_entry)
		scst_dlm_pr_rm_reg_ls(ls, reg, false);

	for (i = 0; i < nr_registrants; i++) {
		struct pr_reg_lvb *reg_lvb;
		char reg_name[32];
		u16 rel_tgt_id;

		snprintf(reg_name, sizeof(reg_name), PR_REG_LOCK, i);
		reg_lvb = (struct pr_reg_lvb *)reg_lksb[i].lksb.sb_lvbptr;
		rel_tgt_id = be16_to_cpu(reg_lvb->rel_tgt_id);
/* checkpatch-suppress IF_0 ; Retain the existing debug or alternative implementation. */
#if 0
		PRINT_INFO("Transport ID in %s." PR_REG_LOCK " (len %d):",
			   dev->virt_name, i, scst_tid_size(reg_lvb->tid));
		print_hex_dump(KERN_DEBUG, "", DUMP_PREFIX_OFFSET, 16, 1,
			       reg_lvb->tid, scst_tid_size(reg_lvb->tid), 1);
#endif
		reg = scst_pr_find_reg(dev, reg_lvb->tid, rel_tgt_id);
		if (reg) {
			bool new_id = scst_dlm_reg_id(reg) != be64_to_cpu(reg_lvb->reg_id);

			/*
			 * Removing the last nexus would clear an ALL REGISTRANTS
			 * reservation on rejoin. Keep the nexus and discard its
			 * remote UAs only when the registration ID changes.
			 */
			scst_dlm_pr_rm_reg_ls(ls, reg, new_id);
		} else {
			reg = scst_pr_add_registrant(dev, reg_lvb->tid,
						     rel_tgt_id, reg_lvb->key,
						     false);
		}
		if (reg) {
			reg->lksb.lksb.sb_lkid = reg_lksb[i].lksb.sb_lkid;
			reg->dlm_idx = i;
			reg->key = reg_lvb->key;
			reg->registered_by_nodeid = be32_to_cpu(reg_lvb->registered_by_nodeid);
			reg->next_rem_ua_idx = be16_to_cpu(reg_lvb->next_rem_ua_idx);
			memcpy(reg->lvb, reg_lvb, sizeof(reg->lvb));
			if (reg_lvb->is_holder) {
				if (dev->pr_is_set)
					scst_pr_clear_holder(dev);
				scst_pr_set_holder(dev, reg, lvb->pr_scope,
						   lvb->pr_type);
			}
		} else {
			PRINT_ERROR("pr_add_registrant %s.%s failed\n",
				    dev->virt_name, reg_name);
			scst_dlm_remove_lock(ls, &reg_lksb[i], reg_name);
			incomplete = true;
			scst_dlm_schedule_ua_retry(pr_dlm);
			continue;
		}

		if (scst_dlm_publish_pending(dev, ls, reg)) {
			reg_lvb->next_rem_ua_idx = cpu_to_be16(reg->next_rem_ua_idx);
			memcpy(reg->lvb, reg_lvb, sizeof(reg->lvb));
			*modified_lvb = true;
		}

		/*
		 * An ALL_TG_PT registration can still name its creator if
		 * the session logged in after the last write. Only the node
		 * with the nexus can deliver and acknowledge its UAs.
		 */
		if (unlikely(reg->tgt_dev && reg->next_rem_ua_idx) &&
		    scst_dlm_receive_remote_uas(dev, ls, reg)) {
			reg->registered_by_nodeid = pr_dlm->local_nodeid;
			reg_lvb->registered_by_nodeid = cpu_to_be32(pr_dlm->local_nodeid);
			reg->next_rem_ua_idx = 0;
			reg_lvb->next_rem_ua_idx = 0;
			memcpy(reg->lvb, reg_lvb, sizeof(reg->lvb));
			*modified_lvb = true;
			scst_dlm_clear_sent_uas(ls, reg);
		}

		scst_dlm_downgrade(ls, &reg->lksb, reg_name, true);
	}

	/* Remove all registrants not found in any DLM LVB */
	list_for_each_entry_safe(reg, tmp_reg, &dev->dev_registrants_list,
				 dev_registrants_list_entry)
		if (reg->lksb.lksb.sb_lkid == 0)
			scst_pr_remove_registrant(dev, reg);

	scst_pr_sync_device_file(dev);

	scst_pr_write_unlock(dev);

	res = 0;

out:
	pr_dlm->import_pending = res < 0 || incomplete;
	if (!pr_dlm->import_pending) {
		pr_dlm->invalid_reg_lvb = false;
		pr_dlm->pr_revision = lvb->pr_revision;
	}
	vfree(reg_lksb);
	return res;

cancel:
	for (i = 0; i < nr_registrants; i++)
		scst_dlm_remove_lock(ls, &reg_lksb[i], NULL);

	goto out;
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
	lvb->res_generation = cpu_to_be32(pr_dlm->res_generation);
	spin_unlock_bh(&dev->dev_lock);
}

/*
 * PR_DATA_LOCK and all attached slots are already in PW. A moved
 * registration keeps the tail read from its source, never the tail
 * left by the previous occupant of its destination.
 */
static void scst_dlm_write_table(struct scst_device *dev, dlm_lockspace_t *ls)
{
	struct scst_pr_dlm_data *const pr_dlm = dev->pr_dlm;
	struct pr_lvb *lvb = (void *)pr_dlm->lvb;
	struct pr_reg_lvb *reg_lvb;
	struct scst_dev_registrant *reg;
	char reg_name[32];
	u32 nr_registrants, tid_size;

	lockdep_assert_held(&pr_dlm->ls_mutex);
	lockdep_assert_pr_write_lock_held(dev);

	scst_copy_res_to_dlm(dev, lvb);

	nr_registrants = scst_pr_num_regs(dev);
	lvb->version = SCST_PR_LVB_VERSION;
	lvb->pr_is_set = dev->pr_is_set;
	lvb->pr_type = dev->pr_type;
	lvb->pr_scope = dev->pr_scope;
	lvb->pr_aptpl = dev->pr_aptpl;
	lvb->pr_generation = cpu_to_be32(dev->pr_generation);

	list_for_each_entry(reg, &dev->dev_registrants_list,
			    dev_registrants_list_entry) {
		if (reg->dlm_idx >= 0 && reg->dlm_idx >= nr_registrants)
			scst_dlm_pr_rm_reg_ls(ls, reg, false);
		if (reg->dlm_idx < 0) {
			int i = scst_get_available_dlm_idx(dev);

			snprintf(reg_name, sizeof(reg_name), PR_REG_LOCK, i);
			scst_dlm_lock_retry(ls, DLM_LOCK_NL, &reg->lksb, 0, reg_name);
			scst_dlm_lock_retry(ls, DLM_LOCK_PW, &reg->lksb, DLM_LKF_CONVERT,
					    reg_name);
			reg->dlm_idx = i;
		}
	}

	list_for_each_entry(reg, &dev->dev_registrants_list,
			    dev_registrants_list_entry) {
		u64 id = scst_dlm_reg_id(reg);

		snprintf(reg_name, sizeof(reg_name), PR_REG_LOCK, reg->dlm_idx);
		reg_lvb = (void *)reg->lvb;
		if (!id) {
			id = be64_to_cpu(lvb->last_reg_id) + 1;
			lvb->last_reg_id = cpu_to_be64(id);
		}
		memset(reg->lvb, 0, sizeof(reg->lvb));
		reg_lvb->reg_id = cpu_to_be64(id);
		reg_lvb->key = reg->key;
		reg_lvb->rel_tgt_id = cpu_to_be16(reg->rel_tgt_id);
		reg_lvb->version = SCST_PR_LVB_VERSION;
		reg_lvb->is_holder = dev->pr_holder == reg;
		/*
		 * ALL_TG_PT can create a registration on another node.
		 * An attached nexus identifies the local recipient. Keep
		 * the known remote recipient across slot changes.
		 */
		if (reg->registered_by_nodeid == U32_MAX) {
			reg->registered_by_nodeid = pr_dlm->local_nodeid;
		} else if (reg->tgt_dev) {
			spin_lock_bh(&dev->dev_lock);
			if (!IS_ERR_OR_NULL(scst_dlm_find_nexus(dev, reg)))
				reg->registered_by_nodeid = pr_dlm->local_nodeid;
			spin_unlock_bh(&dev->dev_lock);
		}
		reg_lvb->registered_by_nodeid = cpu_to_be32(reg->registered_by_nodeid);
		tid_size = scst_tid_size(reg->transport_id);
/* checkpatch-suppress IF_0 ; Retain the existing debug or alternative implementation. */
#if 0
		PRINT_INFO("Copying transport ID into %s." PR_REG_LOCK
			   " (len %d)", dev->virt_name, reg->dlm_idx,
			   tid_size);
		print_hex_dump(KERN_DEBUG, "", DUMP_PREFIX_OFFSET, 16,
			       1, reg->transport_id, tid_size, 1);
#endif
		if (WARN(tid_size > sizeof(reg_lvb->tid),
			 "tid_size %d > %zd\n", tid_size,
			 sizeof(reg_lvb->tid)))
			tid_size = sizeof(reg_lvb->tid);
		memcpy(reg_lvb->tid, reg->transport_id, tid_size);

		scst_dlm_publish_pending(dev, ls, reg);
		reg_lvb->next_rem_ua_idx = cpu_to_be16(reg->next_rem_ua_idx);

		scst_dlm_downgrade(ls, &reg->lksb, reg_name, true);
	}
	lvb->nr_registrants = cpu_to_be32(nr_registrants);
	lvb->pr_revision = cpu_to_be64(be64_to_cpu(lvb->pr_revision) + 1);
	pr_dlm->pr_revision = lvb->pr_revision;
}

/*
 * Validate every attached slot before writing any of them. A command
 * also needs an exact match with the shared table before it may change
 * local state. Publication can include new registrations or slot moves.
 */
static int scst_dlm_lock_slots(struct scst_device *dev, dlm_lockspace_t *ls,
			       const struct pr_lvb *table)
{
	struct scst_pr_dlm_data *pr_dlm = dev->pr_dlm;
	struct scst_dev_registrant *reg;
	u32 count = table ? be32_to_cpu(table->nr_registrants) : 0;
	u32 locked = 0;
	char name[32];
	int res = -EAGAIN;

	lockdep_assert_held(&pr_dlm->ls_mutex);
	lockdep_assert_pr_write_lock_held(dev);
	list_for_each_entry(reg, &dev->dev_registrants_list, dev_registrants_list_entry) {
		struct pr_reg_lvb *lvb = (void *)reg->lvb;
		__be64 id = lvb->reg_id;
		bool same_id;
		int ret = 0;

		if (!table && reg->dlm_idx < 0)
			continue;
		if (table && (reg->dlm_idx < 0 || reg->dlm_idx >= count))
			goto unwind;
		snprintf(name, sizeof(name), PR_REG_LOCK, reg->dlm_idx);
		if (table)
			ret = scst_dlm_lock_wait(ls, DLM_LOCK_PW, &reg->lksb,
						 DLM_LKF_VALBLK | DLM_LKF_CONVERT, name, NULL);
		else
			scst_dlm_lock_retry(ls, DLM_LOCK_PW, &reg->lksb,
					    DLM_LKF_VALBLK | DLM_LKF_CONVERT, name);
		/* A failed read must not reassign the local UA queue. */
		same_id = lvb->reg_id == id;
		lvb->reg_id = id;
		if (ret < 0)
			goto unwind;
		locked++;
		if (reg->lksb.lksb.sb_flags & DLM_SBF_VALNOTVALID) {
			res = scst_dlm_invalid_slot(pr_dlm, name);
			goto unwind;
		}
		if (lvb->version != SCST_PR_LVB_VERSION || !id || !same_id)
			goto unwind;
		reg->next_rem_ua_idx = be16_to_cpu(lvb->next_rem_ua_idx);
	}
	if (table && locked != count)
		goto unwind;
	return 0;

unwind:
	list_for_each_entry(reg, &dev->dev_registrants_list, dev_registrants_list_entry) {
		if (!locked)
			break;
		if (reg->dlm_idx < 0)
			continue;
		snprintf(name, sizeof(name), PR_REG_LOCK, reg->dlm_idx);
		scst_dlm_downgrade(ls, &reg->lksb, name, false);
		locked--;
	}
	return res;
}

SCST_KUNIT_VISIBLE
int scst_copy_to_dlm(struct scst_device *dev, dlm_lockspace_t *ls)
{
	int res;

	scst_pr_write_lock(dev);
	res = scst_dlm_lock_slots(dev, ls, NULL);
	if (!res)
		scst_dlm_write_table(dev, ls);
	scst_pr_write_unlock(dev);
	return res;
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
static bool scst_pr_toggle_lock(struct scst_pr_dlm_data *pr_dlm,
				dlm_lockspace_t *ls, const char *fmt)
{
	struct scst_lksb lksb;
	bool success = true;
	int i, res;
	char lock_name[32];

	lockdep_assert_held(&pr_dlm->ls_mutex);

	memset(&lksb, 0, sizeof(lksb));
	for (i = 0; i < pr_dlm->participants; i++) {
		if (pr_dlm->nodeid[i] == pr_dlm->local_nodeid)
			continue;
		/* Preserve the signed node-ID representation in existing lock names. */
		snprintf(lock_name, sizeof(lock_name), fmt, (int)pr_dlm->nodeid[i]);
		lksb.lksb.sb_lkid = 0;
		res = scst_dlm_lock_temp(pr_dlm, ls, &lksb, DLM_LOCK_PR, 0, lock_name);
		if (res < 0) {
			success = false;
			PRINT_WARNING("Locking %s.%s failed (%d)",
				      pr_dlm->dev->virt_name, lock_name, res);
		}
		scst_dlm_unlock_temp(pr_dlm, ls, &lksb, lock_name);
	}
	return success;
}

SCST_KUNIT_VISIBLE
void scst_dlm_schedule_reread(struct scst_pr_dlm_data *pr_dlm, unsigned long delay)
{
	SCST_KUNIT_REDIRECT(scst_dlm_schedule_reread, pr_dlm, delay);
	queue_delayed_work(pr_dlm->upd_wq, &pr_dlm->reread_lvb_work, delay);
}

/*
 * A published UA is no longer pending. Even an unchanged LVB needs
 * another notification if a peer missed PRE or the final POST. Replay
 * the whole handshake so the first POST also releases a waiting peer.
 */
static void scst_pr_toggle_update(struct scst_pr_dlm_data *pr_dlm, dlm_lockspace_t *ls,
				  const char *fmt)
{
	if (!scst_pr_toggle_lock(pr_dlm, ls, fmt)) {
		pr_dlm->reread_pending = true;
		scst_dlm_schedule_reread(pr_dlm, HZ);
	}
}

/*
 * scst_dlm_remove_lock - Remove a lock from the local DLM lockspace instance.
 *
 * Drain embedded status blocks before returning. For temporary locks
 * scst_dlm_put_temp() retains the block if a callback is outstanding.
 *
 * The clean-release idiom for a lock that may be held in EX or PW is to
 * convert to NL first (signals "I'm done writing; LVB state is settled")
 * and then unlock. The convert is best-effort: on failure we proceed
 * to a FORCEUNLOCK regardless.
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

	scst_dlm_force_unlock_and_drain(ls, lksb, name, 60 * HZ);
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
static void scst_dlm_notify_peers(struct scst_pr_dlm_data *pr_dlm, dlm_lockspace_t *ls)
{
	bool success;

	/* Always send the final POST to peers that received PRE. */
	success = scst_pr_toggle_lock(pr_dlm, ls, PR_POST_UPDATE_LOCK);
	success &= scst_pr_toggle_lock(pr_dlm, ls, PR_PRE_UPDATE_LOCK);
	success &= scst_pr_toggle_lock(pr_dlm, ls, PR_POST_UPDATE_LOCK);
	pr_dlm->reread_pending = !success;
}

static void scst_trigger_reread_lvb(struct scst_pr_dlm_data *pr_dlm, dlm_lockspace_t *ls)
{
	scst_dlm_notify_peers(pr_dlm, ls);
	if (pr_dlm->reread_pending)
		scst_dlm_schedule_reread(pr_dlm, HZ);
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

static void release_lockspace(struct scst_pr_dlm_data *pr_dlm, dlm_lockspace_t *ls)
{
	const char *cl_dev_id = pr_dlm->cl_dev_id;
	int res;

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
	if (res == 0) {
		scst_dlm_reap_locks(pr_dlm, ls);
		PRINT_INFO("released lockspace for %s", cl_dev_id);
	}
}

/* The initial request and a replacement must name the same local resource. */
static int scst_dlm_request_notify(struct scst_pr_dlm_data *pr_dlm, dlm_lockspace_t *ls,
				   int mode, struct scst_lksb *lksb, void (*bast)(void *, int))
{
	const char *fmt;
	char name[32];

	if (lksb == &pr_dlm->pre_join_lksb)
		fmt = PR_PRE_JOIN_LOCK;
	else if (lksb == &pr_dlm->post_join_lksb)
		fmt = PR_POST_JOIN_LOCK;
	else if (lksb == &pr_dlm->pre_upd_lksb)
		fmt = PR_PRE_UPDATE_LOCK;
	else
		fmt = PR_POST_UPDATE_LOCK;
	snprintf(name, sizeof(name), fmt, (int)pr_dlm->local_nodeid);
	lksb->pr_dlm = pr_dlm;
	return scst_dlm_lock_wait(ls, mode, lksb, 0, name, bast);
}

SCST_KUNIT_VISIBLE
void scst_dlm_schedule_rearm(struct scst_pr_dlm_data *pr_dlm)
{
	SCST_KUNIT_REDIRECT(scst_dlm_schedule_rearm, pr_dlm);
	queue_delayed_work(pr_dlm->upd_wq, &pr_dlm->rearm_work, 60 * HZ);
}

/*
 * Every joined node retains at least CR. Under PR_LOCK no new node can
 * join, so only a successful EX conversion proves we are alone. Keep
 * EX on success for initialization or teardown.
 */
static bool scst_dlm_last_node(struct scst_pr_dlm_data *pr_dlm, dlm_lockspace_t *ls)
{
	lockdep_assert_held(&pr_dlm->ls_mutex);
	return scst_dlm_lock_wait(ls, DLM_LOCK_EX, &pr_dlm->data_lksb,
				  DLM_LKF_CONVERT | DLM_LKF_NOQUEUE, PR_DATA_LOCK, NULL) == 0;
}

/* PR_LOCK is held, but the new lockspace is not visible to commands yet. */
SCST_KUNIT_VISIBLE
int scst_dlm_join_data(struct scst_device *dev, dlm_lockspace_t *ls)
{
	struct scst_pr_dlm_data *pr_dlm = dev->pr_dlm;
	const struct pr_lvb *lvb = (const void *)pr_dlm->lvb;
	bool modified_lvb = false;
	int res;

	lockdep_assert_held(&pr_dlm->ls_mutex);
	/* A fresh resource can leave the buffer from a failed join untouched. */
	memset(pr_dlm->lvb, 0, sizeof(pr_dlm->lvb));
	res = scst_dlm_lock_wait(ls, DLM_LOCK_PW, &pr_dlm->data_lksb,
				 DLM_LKF_VALBLK, PR_DATA_LOCK, NULL);
	if (res < 0)
		return res;

	/* Recovery can return a survivor's bytes and still mark them invalid. */
	if (pr_dlm->data_lksb.lksb.sb_flags & DLM_SBF_VALNOTVALID) {
		PRINT_ERROR("%s.%s lock value block not valid", dev->virt_name, PR_DATA_LOCK);
		res = -ENOTRECOVERABLE;
	} else if (!memchr_inv(lvb, 0, sizeof(*lvb))) {
		/* PW is compatible with a peer's CR, even for an empty LVB. */
		if (pr_dlm->import_pending || !scst_dlm_last_node(pr_dlm, ls))
			res = -EAGAIN;
		else
			res = scst_copy_to_dlm(dev, ls);
	} else if (lvb->version == SCST_PR_LVB_VERSION) {
		res = scst_copy_from_dlm(dev, ls, &modified_lvb);
		if (!res && pr_dlm->import_pending)
			res = -ENOMEM;
	} else {
		PRINT_ERROR("%s: Wrong PR LVB version %d", dev->virt_name, lvb->version);
		res = -EPROTONOSUPPORT;
	}

	scst_dlm_downgrade(ls, &pr_dlm->data_lksb, PR_DATA_LOCK, !res);
	if (!res && modified_lvb)
		scst_trigger_reread_lvb(pr_dlm, ls);
	return res;
}

/* Initialize DLM lockspace. */
static dlm_lockspace_t *get_lockspace(struct scst_device *dev)
{
	struct scst_pr_dlm_data *const pr_dlm = dev->pr_dlm;
	dlm_lockspace_t *ls;
	struct scst_lksb pr_lksb;
	char lsp_name[32];
	int res;
	u32 flags;

	if (pr_dlm->ls || !pr_dlm->cl_dev_id || in_interrupt() ||
	    time_is_after_jiffies(pr_dlm->latest_lscr_attempt + 1 * HZ))
		goto out;

	mutex_lock(&pr_dlm->ls_cr_mutex);
	if (pr_dlm->ls)
		goto out_unlock_ls_cr;

	pr_dlm->latest_lscr_attempt = jiffies;

	mutex_lock(&pr_dlm->ls_mutex);

	res = scst_dlm_update_nodeids(pr_dlm);
	if (res < 0) {
		PRINT_ERROR("scst_dlm_update_nodeids(%s) failed: %d",
			    dev->virt_name, res);
		goto out_unlock_ls;
	}
	if (pr_dlm->participants == 0)
		goto out_unlock_ls;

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

	memset(&pr_lksb, 0, sizeof(pr_lksb));
	res = scst_dlm_lock_temp(pr_dlm, ls, &pr_lksb, DLM_LOCK_EX, 0, PR_LOCK);
	if (res < 0)
		goto unlock_dlm_pr;

	res = scst_dlm_request_notify(pr_dlm, ls, DLM_LOCK_NL, &pr_dlm->post_join_lksb,
				      scst_dlm_post_bast);
	if (res < 0)
		goto release_lockspace;

	res = scst_dlm_request_notify(pr_dlm, ls, DLM_LOCK_EX, &pr_dlm->pre_join_lksb,
				      scst_dlm_pre_bast);
	if (res < 0)
		goto release_lockspace;

	res = scst_dlm_request_notify(pr_dlm, ls, DLM_LOCK_NL, &pr_dlm->post_upd_lksb,
				      scst_dlm_post_bast);
	if (res < 0)
		goto release_lockspace;

	res = scst_dlm_request_notify(pr_dlm, ls, DLM_LOCK_EX, &pr_dlm->pre_upd_lksb,
				      scst_dlm_pre_bast);
	if (res < 0)
		goto release_lockspace;

	res = scst_dlm_join_data(dev, ls);
	if (res < 0)
		goto release_lockspace;

	scst_dlm_unlock_temp(pr_dlm, ls, &pr_lksb, PR_LOCK);

	/*
	 * Only store the lockspace pointer in pr_dlm->ls after the lockspace
	 * has been fully initialized. Storing it earlier would create a risk
	 * that a concurrent get_lockspace() call returns a pointer to the
	 * lockspace that is under creation.
	 */
	pr_dlm->ls = ls;
	scst_dlm_schedule_rearm(pr_dlm);

out_unlock_ls:
	mutex_unlock(&pr_dlm->ls_mutex);

out_unlock_ls_cr:
	mutex_unlock(&pr_dlm->ls_cr_mutex);

out:
	return pr_dlm->ls;

release_lockspace:
	scst_dlm_remove_locks(pr_dlm, ls);
unlock_dlm_pr:
	scst_dlm_unlock_temp(pr_dlm, ls, &pr_lksb, PR_LOCK);
	mutex_unlock(&pr_dlm->ls_mutex);

	cancel_work_sync(&pr_dlm->copy_from_dlm_work);
	cancel_work_sync(&pr_dlm->copy_to_dlm_work);
	cancel_delayed_work_sync(&pr_dlm->retry_ua_work);
	cancel_work_sync(&pr_dlm->lvb_upd_work);
	cancel_delayed_work_sync(&pr_dlm->reread_lvb_work);

	release_lockspace(pr_dlm, ls);
	goto out_unlock_ls_cr;
}

static bool scst_dlm_pr_is_set(struct scst_device *dev)
{
	get_lockspace(dev);
	return dev->pr_is_set;
}

/*
 * DLM can reconstruct an invalid LVB from our own CR grant after the
 * master leaves. Even an exact match cannot rule out a missed PRE on
 * the last write. Never certify that copy by writing it back.
 */
static int scst_dlm_check_repair(struct scst_pr_dlm_data *pr_dlm)
{
	if (!scst_dlm_last_node(pr_dlm, pr_dlm->ls))
		return -EAGAIN;
	scst_dlm_downgrade(pr_dlm->ls, &pr_dlm->data_lksb, PR_DATA_LOCK, false);
	PRINT_ERROR_RATELIMITED("%s: invalid PR state, no peer available for recovery",
				pr_dlm->dev->virt_name);
	return -ENOTRECOVERABLE;
}

enum scst_dlm_command {
	SCST_DLM_PR_OUT,
	SCST_DLM_SPC2,
	SCST_DLM_RETRY_RELEASE,
};

/*
 * A missed PRE can hide a full PR update or an SPC-2 change that leaves
 * pr_revision intact. Even a successful import can race the initial
 * checks for registrations in RESERVE and for an owner in PR OUT.
 */
static int scst_dlm_check_command(struct scst_device *dev, enum scst_dlm_command command)
{
	struct scst_pr_dlm_data *pr_dlm = dev->pr_dlm;
	const struct pr_lvb *lvb = (const void *)pr_dlm->lvb;
	bool allowed;
	int res;

	lockdep_assert_held(&pr_dlm->ls_mutex);
	/* A deferred release validates the original owner and generation itself. */
	if (command == SCST_DLM_RETRY_RELEASE)
		return 0;
	/* The data and registration locks can lose different masters. */
	if (pr_dlm->invalid_reg_lvb)
		return -ENOTRECOVERABLE;
	if (pr_dlm->data_lksb.lksb.sb_flags & DLM_SBF_VALNOTVALID)
		return -ENODATA;
	if (pr_dlm->import_pending || lvb->version != SCST_PR_LVB_VERSION ||
	    pr_dlm->pr_revision != lvb->pr_revision)
		return -EAGAIN;

	/* Only the early CRH check may allow RESERVE with registered keys. */
	if (command == SCST_DLM_SPC2)
		return lvb->nr_registrants ? -EBUSY : 0;
	if (lvb->reserved_by_nodeid)
		return -EAGAIN;

	spin_lock_bh(&dev->dev_lock);
	allowed = !dev->reserved_by && !pr_dlm->reserved_by_nodeid &&
		  pr_dlm->res_generation == be32_to_cpu(lvb->res_generation);
	spin_unlock_bh(&dev->dev_lock);
	if (!allowed)
		return -EAGAIN;
	scst_pr_write_lock(dev);
	res = scst_dlm_lock_slots(dev, pr_dlm->ls, lvb);
	scst_pr_write_unlock(dev);
	return res;
}

/*
 * DLM assigns an ID before it grants PR_LOCK. In particular a LUN reset
 * can time out while the holder is waiting for the task management thread
 * to run an abort. Do not wait on the holder's ls_mutex after cancellation.
 * Record the owner only once both locks have been granted.
 */
static void scst_dlm_lock_command(struct scst_device *dev, struct scst_lksb *pr_lksb,
				  enum scst_dlm_command command)
{
	struct scst_pr_dlm_data *const pr_dlm = dev->pr_dlm;
	dlm_lockspace_t *ls = get_lockspace(dev);
	bool notify = command == SCST_DLM_PR_OUT;
	int res;

	memset(pr_lksb, 0, sizeof(*pr_lksb));

	if (!ls)
		return;
	res = scst_dlm_lock_temp(pr_dlm, ls, pr_lksb, DLM_LOCK_EX, 0, PR_LOCK);
	if (res < 0)
		return;

	mutex_lock(&pr_dlm->ls_mutex);
	if (notify) {
		scst_pr_toggle_update(pr_dlm, ls, PR_POST_UPDATE_LOCK);
		scst_pr_toggle_update(pr_dlm, ls, PR_PRE_UPDATE_LOCK);
	}
	res = scst_dlm_lock_wait(ls, DLM_LOCK_PW, &pr_dlm->data_lksb,
				 DLM_LKF_CONVERT | DLM_LKF_VALBLK, PR_DATA_LOCK, NULL);
	if (res >= 0) {
		res = scst_dlm_check_command(dev, command);
		if (res < 0)
			scst_dlm_downgrade(ls, &pr_dlm->data_lksb, PR_DATA_LOCK, false);
		if (res == -ENODATA)
			res = scst_dlm_check_repair(pr_dlm);
		if (res == -EAGAIN)
			scst_dlm_schedule_ua_retry(pr_dlm);
		/* The command owns the handle. DLM updates only the temporary lock. */
		pr_lksb->lksb.sb_status = res;
	}
	if (res < 0) {
		if (notify)
			scst_pr_toggle_update(pr_dlm, ls, PR_POST_UPDATE_LOCK);
		mutex_unlock(&pr_dlm->ls_mutex);
		scst_dlm_unlock_temp(pr_dlm, ls, pr_lksb, PR_LOCK);
		return;
	}
	pr_lksb->pr_dlm = pr_dlm;
}

static void scst_dlm_pr_write_lock(struct scst_device *dev,
				   struct scst_lksb *pr_lksb)
{
	scst_dlm_lock_command(dev, pr_lksb, SCST_DLM_PR_OUT);
	scst_pr_write_lock(dev);
}

static void scst_dlm_pr_write_unlock(struct scst_device *dev,
				     struct scst_lksb *pr_lksb)
{
	struct scst_pr_dlm_data *const pr_dlm = dev->pr_dlm;
	dlm_lockspace_t *ls = pr_dlm->ls;

	if (pr_lksb->pr_dlm)
		scst_dlm_write_table(dev, ls);
	scst_pr_write_unlock(dev);

	if (!pr_lksb->pr_dlm)
		return;

	scst_dlm_downgrade(ls, &pr_dlm->data_lksb, PR_DATA_LOCK, true);
	scst_pr_toggle_update(pr_dlm, ls, PR_POST_UPDATE_LOCK);
	mutex_unlock(&pr_dlm->ls_mutex);
	scst_dlm_unlock_temp(pr_dlm, ls, pr_lksb, PR_LOCK);
}

static bool scst_dlm_reserved(struct scst_device *dev)
{
	WARN_ON_ONCE(in_hardirq() || irqs_disabled());

	get_lockspace(dev);
	return dev->reserved_by || dev->pr_dlm->reserved_by_nodeid;
}

static void scst_dlm_res_lock(struct scst_device *dev,
			      struct scst_lksb *pr_lksb)
	__acquires(&dev->dev_lock)
{
	WARN_ON_ONCE(in_hardirq() || irqs_disabled());
	scst_dlm_lock_command(dev, pr_lksb, SCST_DLM_SPC2);
	spin_lock_bh(&dev->dev_lock);
	dev->pr_dlm->res_locked = !!pr_lksb->pr_dlm;
	if (pr_lksb->pr_dlm) {
		struct scst_pr_dlm_data *pr_dlm = dev->pr_dlm;
		const struct pr_lvb *lvb = (void *)pr_dlm->lvb;
		u32 holder = be32_to_cpu(lvb->reserved_by_nodeid);

		/*
		 * A missed reset can leave the old session cached. Drop it
		 * before RESERVE decides whether to start a new generation.
		 */
		if (holder != pr_dlm->local_nodeid)
			dev->reserved_by = NULL;
		else if (!dev->reserved_by)
			holder = 0;
		pr_dlm->reserved_by_nodeid = holder;
		pr_dlm->res_generation = be32_to_cpu(lvb->res_generation);
	}
}

SCST_KUNIT_VISIBLE
void scst_dlm_schedule_release(struct scst_pr_dlm_data *pr_dlm, unsigned long delay)
{
	SCST_KUNIT_REDIRECT(scst_dlm_schedule_release, pr_dlm, delay);
	queue_delayed_work(pr_dlm->upd_wq, &pr_dlm->release_work, delay);
}

static void scst_dlm_res_unlock(struct scst_device *dev,
				struct scst_lksb *pr_lksb)
	__releases(&dev->dev_lock)
{
	struct scst_pr_dlm_data *const pr_dlm = dev->pr_dlm;
	dlm_lockspace_t *ls = pr_dlm->ls;
	struct pr_lvb *lvb = (void *)pr_dlm->lvb;
	bool pending = pr_dlm->release_nodeid != 0;
	bool update_lvb = pr_lksb->pr_dlm &&
			  (be32_to_cpu(lvb->reserved_by_nodeid) != pr_dlm->reserved_by_nodeid ||
			   be32_to_cpu(lvb->res_generation) != pr_dlm->res_generation);

	spin_unlock_bh(&dev->dev_lock);
	if (!pr_lksb->pr_dlm) {
		/* Neither reset nor session teardown can return BUSY. */
		if (pending && ls)
			scst_dlm_schedule_release(pr_dlm, 0);
		return;
	}

	/* SPC-2 commands must not write back stale registrations either. */
	if (update_lvb)
		scst_copy_res_to_dlm(dev, lvb);
	scst_dlm_downgrade(ls, &pr_dlm->data_lksb, PR_DATA_LOCK, true);
	if (update_lvb) {
		scst_pr_toggle_update(pr_dlm, ls, PR_PRE_UPDATE_LOCK);
		scst_pr_toggle_update(pr_dlm, ls, PR_POST_UPDATE_LOCK);
	}
	mutex_unlock(&pr_dlm->ls_mutex);
	scst_dlm_unlock_temp(pr_dlm, ls, pr_lksb, PR_LOCK);
}

/*
 * PR_LOCK and PW exclude the next reservation. A cancelled reset may
 * have observed a remote holder that has since released and reacquired
 * the device. Match the reservation lifetime, not just its node.
 */
static bool scst_dlm_finish_release(struct scst_pr_dlm_data *pr_dlm)
{
	struct scst_device *dev = pr_dlm->dev;
	struct pr_lvb *lvb = (void *)pr_dlm->lvb;
	dlm_lockspace_t *ls = pr_dlm->ls;
	bool invalid, release, pending;

	lockdep_assert_held(&pr_dlm->ls_mutex);
	invalid = (pr_dlm->data_lksb.lksb.sb_flags & DLM_SBF_VALNOTVALID) ||
		  lvb->version != SCST_PR_LVB_VERSION;
	spin_lock_bh(&dev->dev_lock);
	pending = pr_dlm->release_nodeid != 0;
	release = !invalid && !dev->reserved_by && pending &&
		  pr_dlm->release_nodeid == be32_to_cpu(lvb->reserved_by_nodeid) &&
		  pr_dlm->release_generation == be32_to_cpu(lvb->res_generation);
	if (release)
		lvb->reserved_by_nodeid = 0;
	if (!invalid)
		pr_dlm->release_nodeid = 0;
	spin_unlock_bh(&dev->dev_lock);

	scst_dlm_downgrade(ls, &pr_dlm->data_lksb, PR_DATA_LOCK, release);
	if (invalid) {
		scst_trigger_lvb_update(pr_dlm, ls);
		return false;
	}

	/* Keep enforcing a remote reservation until the downgrade completes. */
	spin_lock_bh(&dev->dev_lock);
	if (pending && !dev->reserved_by && !pr_dlm->release_nodeid) {
		pr_dlm->reserved_by_nodeid = be32_to_cpu(lvb->reserved_by_nodeid);
		pr_dlm->res_generation = be32_to_cpu(lvb->res_generation);
	}
	spin_unlock_bh(&dev->dev_lock);
	if (release)
		pr_dlm->reread_pending = true;
	return true;
}

SCST_KUNIT_VISIBLE
void scst_dlm_release_work(struct work_struct *work)
{
	struct scst_pr_dlm_data *pr_dlm = container_of(work, struct scst_pr_dlm_data,
						      release_work.work);
	struct scst_lksb pr_lksb;

	scst_dlm_lock_command(pr_dlm->dev, &pr_lksb, SCST_DLM_RETRY_RELEASE);
	if (pr_lksb.pr_dlm) {
		bool done = scst_dlm_finish_release(pr_dlm);

		if (pr_dlm->reread_pending)
			scst_trigger_reread_lvb(pr_dlm, pr_dlm->ls);
		mutex_unlock(&pr_dlm->ls_mutex);
		scst_dlm_unlock_temp(pr_dlm, pr_dlm->ls, &pr_lksb, PR_LOCK);
		if (done)
			return;
	}
	scst_dlm_schedule_release(pr_dlm, HZ);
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
	struct scst_pr_dlm_data *pr_dlm = dev->pr_dlm;

	if (!sess && !pr_dlm->res_locked && pr_dlm->ls && pr_dlm->reserved_by_nodeid) {
		pr_dlm->release_nodeid = pr_dlm->reserved_by_nodeid;
		pr_dlm->release_generation = pr_dlm->res_generation;
		/* A local disconnect must drop its session reference now. */
		if (!dev->reserved_by)
			return;
	}
	if (sess && !dev->reserved_by)
		pr_dlm->res_generation++;
	dev->reserved_by = sess;
	pr_dlm->reserved_by_nodeid = sess ? pr_dlm->local_nodeid : 0;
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

/*
 * A peer's PR request only triggers a blocking callback on an EX lock.
 * Keep one of PRE and POST in EX throughout the handoff. Retry failed
 * conversions with the blocking callback installed, including the final
 * downgrade that lets the peer proceed.
 */
static void scst_dlm_convert_notify(dlm_lockspace_t *ls, int mode, struct scst_lksb *lksb,
				    void (*bast)(void *, int))
{
	for (;;) {
		int res;

		if (lksb->lksb.sb_lkid)
			res = scst_dlm_lock_wait(ls, mode, lksb, DLM_LKF_CONVERT, NULL, bast);
		else
			res = scst_dlm_request_notify(lksb->pr_dlm, ls, mode, lksb, bast);
		if (res >= 0)
			return;
		schedule_timeout_uninterruptible(HZ / 10);
	}
}

static void scst_dlm_prepare_post(struct scst_pr_dlm_data *pr_dlm, struct scst_lksb *pre,
				  struct scst_lksb *post)
{
	dlm_lockspace_t *ls;

	mutex_lock(&pr_dlm->ls_mutex);
	ls = pr_dlm->ls;
	if (ls) {
		scst_dlm_convert_notify(ls, DLM_LOCK_EX, post, scst_dlm_post_bast);
		scst_dlm_convert_notify(ls, DLM_LOCK_NL, pre, scst_dlm_pre_bast);
		if (post == &pr_dlm->post_upd_lksb) {
			/* POST may never arrive, even for an update without a new generation. */
			pr_dlm->import_pending = true;
			pr_dlm->post_armed = true;
		} else {
			pr_dlm->post_join_armed = true;
		}
	}
	mutex_unlock(&pr_dlm->ls_mutex);
}

static void scst_pre_join_work(struct work_struct *work)
{
	struct scst_pr_dlm_data *pr_dlm = container_of(work,
				struct scst_pr_dlm_data, pre_join_work);

	scst_dlm_prepare_post(pr_dlm, &pr_dlm->pre_join_lksb, &pr_dlm->post_join_lksb);
}

SCST_KUNIT_VISIBLE
void scst_pre_upd_work(struct work_struct *work)
{
	struct scst_pr_dlm_data *pr_dlm = container_of(work,
				struct scst_pr_dlm_data, pre_upd_work);

	scst_dlm_prepare_post(pr_dlm, &pr_dlm->pre_upd_lksb, &pr_dlm->post_upd_lksb);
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
	scst_dlm_convert_notify(ls, DLM_LOCK_EX, &pr_dlm->pre_join_lksb, scst_dlm_pre_bast);
	res = scst_dlm_lock_wait(ls, DLM_LOCK_PW, &pr_dlm->data_lksb,
				 DLM_LKF_CONVERT | DLM_LKF_VALBLK, PR_DATA_LOCK,
				 NULL);
	if (res < 0) {
		PRINT_WARNING("dlm_lock(%s.%s) returned %d", dev->virt_name,
			      PR_DATA_LOCK, res);
		goto unlock_pr;
	}

	/* A delayed repair request must never overwrite a valid data LVB. */
	if ((pr_dlm->data_lksb.lksb.sb_flags & DLM_SBF_VALNOTVALID) &&
	    !pr_dlm->import_pending && !pr_dlm->invalid_reg_lvb)
		res = scst_copy_to_dlm(dev, ls);
	else
		res = -EAGAIN;
	scst_dlm_downgrade(ls, &pr_dlm->data_lksb, PR_DATA_LOCK, !res);

unlock_pr:
	scst_dlm_convert_notify(ls, DLM_LOCK_NL, &pr_dlm->post_join_lksb, scst_dlm_post_bast);
	pr_dlm->post_join_armed = false;

	if (!res) {
		scst_dlm_update_nodeids(pr_dlm);
		scst_trigger_reread_lvb(pr_dlm, ls);
	}

unlock_ls:
	mutex_unlock(&pr_dlm->ls_mutex);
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
	struct scst_device *dev = pr_dlm->dev;
	dlm_lockspace_t *ls;
	int res;
	bool modified_lvb = false;

	mutex_lock(&pr_dlm->ls_mutex);
	ls = pr_dlm->ls;
	if (!ls)
		goto unlock_ls;
	scst_dlm_convert_notify(ls, DLM_LOCK_EX, &pr_dlm->pre_upd_lksb, scst_dlm_pre_bast);
	/* Only a complete import can make the local table writable again. */
	pr_dlm->import_pending = true;
	res = scst_dlm_lock_wait(ls, DLM_LOCK_PW, &pr_dlm->data_lksb,
				 DLM_LKF_CONVERT | DLM_LKF_VALBLK, PR_DATA_LOCK,
				 NULL);
	if (res < 0) {
		PRINT_WARNING("dlm_lock(%s.%s) returned %d", dev->virt_name,
			      PR_DATA_LOCK, res);
		/* Only an invalid LVB warrants asking peers to rewrite it. */
		res = -EAGAIN;
		goto unlock_pr;
	}
	if (pr_dlm->data_lksb.lksb.sb_flags & DLM_SBF_VALNOTVALID) {
		PRINT_WARNING("%s.%s has an invalid lock value block",
			      dev->virt_name, PR_DATA_LOCK);
		res = -EINVAL;
	} else {
		res = scst_copy_from_dlm(dev, ls, &modified_lvb);
	}
	scst_dlm_downgrade(ls, &pr_dlm->data_lksb, PR_DATA_LOCK, modified_lvb);

unlock_pr:
	scst_dlm_convert_notify(ls, DLM_LOCK_NL, &pr_dlm->post_upd_lksb, scst_dlm_post_bast);
	pr_dlm->post_armed = false;

	scst_dlm_update_nodeids(pr_dlm);

	/* POST completed even if a transient local failure prevented import. */
	if (res == -EINVAL) {
		queue_work(pr_dlm->upd_wq, &pr_dlm->lvb_upd_work);
	} else if (res < 0 && res != -EPROTONOSUPPORT && res != -ENOTRECOVERABLE) {
		scst_dlm_schedule_ua_retry(pr_dlm);
	} else if (modified_lvb) {
		pr_dlm->reread_pending = true;
		scst_dlm_schedule_reread(pr_dlm, 0);
	}

unlock_ls:
	mutex_unlock(&pr_dlm->ls_mutex);
}

/* Reread the current registrations. A nexus may have moved or logged out. */
static int scst_dlm_retry_batch(struct scst_pr_dlm_data *pr_dlm, dlm_lockspace_t *ls)
{
	const struct pr_lvb *lvb = (void *)pr_dlm->lvb;
	bool modified = false;
	int res;

	res = scst_dlm_lock_wait(ls, DLM_LOCK_PW, &pr_dlm->data_lksb,
				 DLM_LKF_CONVERT | DLM_LKF_VALBLK, PR_DATA_LOCK, NULL);
	if (res < 0)
		return res;
	if (pr_dlm->data_lksb.lksb.sb_flags & DLM_SBF_VALNOTVALID)
		res = -EINVAL;
	else if (lvb->version != SCST_PR_LVB_VERSION)
		res = -EPROTONOSUPPORT;
	else
		res = scst_copy_from_dlm(pr_dlm->dev, ls, &modified);

	scst_dlm_downgrade(ls, &pr_dlm->data_lksb, PR_DATA_LOCK, modified);
	if (res == -EINVAL) {
		res = scst_dlm_check_repair(pr_dlm);
		if (res == -ENOTRECOVERABLE)
			return res;
		scst_trigger_lvb_update(pr_dlm, ls);
	} else if (modified) {
		scst_trigger_reread_lvb(pr_dlm, ls);
	}
	return res;
}

enum scst_dlm_update {
	SCST_DLM_REREAD,
	SCST_DLM_REPAIR,
	SCST_DLM_RETRY_UA,
	SCST_DLM_REARM,
};

/*
 * DLM can remember a blocking notification even when it could not
 * allocate the callback. Another PR request then produces no BAST.
 * Renew the current EX grant to reset that state without advancing the
 * handshake. PR_LOCK excludes senders even if a lost completion forces
 * us to replace the grant.
 */
static void scst_dlm_rearm_pair(dlm_lockspace_t *ls, struct scst_lksb *pre,
				struct scst_lksb *post, bool post_armed)
{
	struct scst_lksb *lock = post_armed ? post : pre;
	void (*bast)(void *arg, int mode) = post_armed ? scst_dlm_post_bast : scst_dlm_pre_bast;

	/* A rejected conversion leaves EX intact until the next refresh. */
	if (scst_dlm_lock_wait(ls, DLM_LOCK_EX, lock, DLM_LKF_CONVERT, NULL, bast) < 0 &&
	    !lock->lksb.sb_lkid)
		scst_dlm_convert_notify(ls, DLM_LOCK_EX, lock, bast);
}

static void scst_dlm_rearm_notify(struct scst_pr_dlm_data *pr_dlm, dlm_lockspace_t *ls)
{
	lockdep_assert_held(&pr_dlm->ls_mutex);
	scst_dlm_rearm_pair(ls, &pr_dlm->pre_upd_lksb, &pr_dlm->post_upd_lksb,
			    pr_dlm->post_armed);
	scst_dlm_rearm_pair(ls, &pr_dlm->pre_join_lksb, &pr_dlm->post_join_lksb,
			    pr_dlm->post_join_armed);
}

/*
 * A peer holding PR_LOCK may be waiting for our pre-update worker to
 * downgrade its lock. Keep ls_mutex available to that worker while we
 * wait. Cleanup cancels all update work synchronously before releasing
 * the lockspace, but may have detached it by the time we get PR_LOCK.
 */
static void scst_dlm_run_update(struct scst_pr_dlm_data *pr_dlm, enum scst_dlm_update action)
{
	struct scst_lksb lksb = {};
	dlm_lockspace_t *ls;
	int res, flags = 0;

	mutex_lock(&pr_dlm->ls_mutex);
	ls = pr_dlm->ls;
	if (ls && action == SCST_DLM_REARM)
		scst_dlm_schedule_rearm(pr_dlm);
	mutex_unlock(&pr_dlm->ls_mutex);
	if (!ls)
		return;

	if (action == SCST_DLM_RETRY_UA)
		flags = DLM_LKF_NOQUEUE;
	res = scst_dlm_lock_temp(pr_dlm, ls, &lksb, DLM_LOCK_EX, flags, PR_LOCK);
	if (res >= 0) {
		mutex_lock(&pr_dlm->ls_mutex);
		if (pr_dlm->ls == ls) {
			if (action == SCST_DLM_RETRY_UA)
				res = scst_dlm_retry_batch(pr_dlm, ls);
			else if (action == SCST_DLM_REREAD)
				scst_trigger_reread_lvb(pr_dlm, ls);
			else if (action == SCST_DLM_REARM)
				scst_dlm_rearm_notify(pr_dlm, ls);
			else
				scst_trigger_lvb_update(pr_dlm, ls);
		}
		mutex_unlock(&pr_dlm->ls_mutex);
	}
	scst_dlm_unlock_temp(pr_dlm, ls, &lksb, PR_LOCK);
	if (action == SCST_DLM_REREAD && res < 0)
		scst_dlm_schedule_reread(pr_dlm, HZ);
	else if (action == SCST_DLM_RETRY_UA && res < 0 && res != -EPROTONOSUPPORT &&
		 res != -ENOTRECOVERABLE)
		scst_dlm_schedule_ua_retry(pr_dlm);
}

SCST_KUNIT_VISIBLE
void scst_retry_remote_uas(struct work_struct *work)
{
	struct scst_pr_dlm_data *pr_dlm = container_of(work, struct scst_pr_dlm_data,
						      retry_ua_work.work);

	scst_dlm_run_update(pr_dlm, SCST_DLM_RETRY_UA);
}

/* Tell other nodes to refresh their local state from the lock value blocks. */
SCST_KUNIT_VISIBLE
void scst_reread_lvb_work(struct work_struct *work)
{
	struct scst_pr_dlm_data *pr_dlm = container_of(work,
				struct scst_pr_dlm_data, reread_lvb_work.work);

	scst_dlm_run_update(pr_dlm, SCST_DLM_REREAD);
}

SCST_KUNIT_VISIBLE
void scst_dlm_rearm_work(struct work_struct *work)
{
	struct scst_pr_dlm_data *pr_dlm = container_of(work, struct scst_pr_dlm_data,
						      rearm_work.work);

	scst_dlm_run_update(pr_dlm, SCST_DLM_REARM);
}

/* Tell other nodes to update the DLM lock value blocks. */
static void scst_lvb_upd_work(struct work_struct *work)
{
	struct scst_pr_dlm_data *pr_dlm = container_of(work,
				struct scst_pr_dlm_data, lvb_upd_work);

	scst_dlm_run_update(pr_dlm, SCST_DLM_REPAIR);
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
	init_llist_head(&pr_dlm->retired);
	mutex_init(&pr_dlm->ls_cr_mutex);
	mutex_init(&pr_dlm->ls_mutex);
	pr_dlm->data_lksb.lksb.sb_lvbptr = pr_dlm->lvb;
	INIT_WORK(&pr_dlm->pre_join_work, scst_pre_join_work);
	INIT_DELAYED_WORK(&pr_dlm->retry_ua_work, scst_retry_remote_uas);
	INIT_WORK(&pr_dlm->pre_upd_work, scst_pre_upd_work);
	INIT_WORK(&pr_dlm->copy_from_dlm_work, scst_copy_from_dlm_work);
	INIT_WORK(&pr_dlm->copy_to_dlm_work, scst_copy_to_dlm_work);
	INIT_WORK(&pr_dlm->lvb_upd_work, scst_lvb_upd_work);
	INIT_DELAYED_WORK(&pr_dlm->reread_lvb_work, scst_reread_lvb_work);
	INIT_DELAYED_WORK(&pr_dlm->rearm_work, scst_dlm_rearm_work);
	pr_dlm->latest_lscr_attempt = jiffies - 100 * HZ;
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
	get_lockspace(dev);

	res = 0;

out:
	return res;

err_free:
	scst_pr_dlm_cleanup(dev);
	goto out;
}

/*
 * A flushed worker can have queued another attempt. After cancelling
 * the timer, take over any pending release before dropping the data lock.
 */
static bool scst_dlm_prepare_detach(struct scst_pr_dlm_data *pr_dlm)
{
	dlm_lockspace_t *ls = pr_dlm->ls;

	lockdep_assert_held(&pr_dlm->ls_mutex);
	if (pr_dlm->release_nodeid) {
		if (scst_dlm_lock_wait(ls, DLM_LOCK_PW, &pr_dlm->data_lksb,
				       DLM_LKF_CONVERT | DLM_LKF_VALBLK, PR_DATA_LOCK, NULL) < 0)
			return false;
		/* A peer may have just restored the old reservation. Recheck it. */
		if (!scst_dlm_finish_release(pr_dlm))
			return scst_dlm_last_node(pr_dlm, ls);
	}

	if (pr_dlm->reread_pending)
		scst_dlm_notify_peers(pr_dlm, ls);
	return !pr_dlm->reread_pending;
}

/* Only a successful attempt leaves PR_LOCK and ls_mutex held for detachment. */
SCST_KUNIT_VISIBLE
bool scst_dlm_try_cleanup(struct scst_pr_dlm_data *pr_dlm, struct scst_lksb *pr_lksb)
{
	dlm_lockspace_t *ls = pr_dlm->ls;
	bool ready;

	memset(pr_lksb, 0, sizeof(*pr_lksb));
	if (scst_dlm_lock_temp(pr_dlm, ls, pr_lksb, DLM_LOCK_EX, 0, PR_LOCK))
		return false;
	mutex_lock(&pr_dlm->ls_mutex);
	ready = scst_dlm_prepare_detach(pr_dlm);
	if (!ready) {
		/* Let peers finish repair, renew a grant or detach between attempts. */
		mutex_unlock(&pr_dlm->ls_mutex);
		scst_dlm_unlock_temp(pr_dlm, ls, pr_lksb, PR_LOCK);
	}
	return ready;
}

/*
 * Note: The caller must ensure that get_lockspace() is not invoked
 * concurrently with scst_pr_dlm_cleanup(). This can be realized by suspending
 * command execution and by holding scst_mutex. The get_lockspace() callers are:
 * - scst_dlm_pr_is_set();
 * - scst_dlm_pr_write_lock();
 * - scst_dlm_reserved();
 * - scst_dlm_res_lock().
 * The first three functions are invoked from command context only. The last
 * function is either invoked from command context or is invoked with
 * scst_mutex held (from scst_clear_reservation(),
 * scst_reassign_persistent_sess_states() and scst_obtain_device_parameters()).
 */
static void scst_pr_dlm_cleanup(struct scst_device *dev)
{
	struct scst_pr_dlm_data *const pr_dlm = dev->pr_dlm;
	dlm_lockspace_t *ls;
	struct scst_lksb pr_lksb;

	if (!pr_dlm)
		return;
	ls = pr_dlm->ls;
	if (ls) {
		/* No more producers. Finish a pending release before detaching. */
		flush_delayed_work(&pr_dlm->release_work);
		cancel_delayed_work_sync(&pr_dlm->release_work);
		while (!scst_dlm_try_cleanup(pr_dlm, &pr_lksb))
			schedule_timeout_uninterruptible(HZ);
		scst_dlm_remove_locks(pr_dlm, ls);
		pr_dlm->ls = NULL;
		mutex_unlock(&pr_dlm->ls_mutex);
		scst_dlm_unlock_temp(pr_dlm, ls, &pr_lksb, PR_LOCK);

		if (pr_dlm->from_wq)
			cancel_work_sync(&pr_dlm->copy_from_dlm_work);
		if (pr_dlm->to_wq)
			cancel_work_sync(&pr_dlm->copy_to_dlm_work);
		if (pr_dlm->upd_wq) {
			cancel_delayed_work_sync(&pr_dlm->rearm_work);
			cancel_delayed_work_sync(&pr_dlm->retry_ua_work);
			cancel_work_sync(&pr_dlm->lvb_upd_work);
			cancel_delayed_work_sync(&pr_dlm->reread_lvb_work);
		}
		release_lockspace(pr_dlm, ls);
	} else {
		struct scst_dev_registrant *reg;

		/* PR commands can queue remote UAs even if the join failed. */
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

	list_for_each_entry(ua, &reg->pending_rem_ua_list, rem_ua_list_entry)
		if (ua->key == key && ua->asc == asc && ua->ascq == ascq)
			return;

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
 * Match the local UA queue's duplicate suppression. PR_DATA_LOCK serializes
 * publishers, including those on other nodes. Inspect the shared entries
 * since our sent list only describes locks we own. Leave failed sends on
 * the pending list for the next update.
 */
static int scst_dlm_pr_reg_send_rem_ua(struct scst_device *dev, dlm_lockspace_t *ls,
				       struct scst_dev_registrant *reg, struct scst_dlm_rem_ua *ua)
{
	struct dlm_ua_lvb *value = (void *)ua->lvb;
	struct scst_dlm_rem_ua *sent, *tmp;
	u16 index = reg->next_rem_ua_idx;
	char reg_ua_name[32];
	int i, ret;

	for (i = 0; i < reg->next_rem_ua_idx; i++) {
		ret = scst_dlm_read_rem_ua(dev, ls, reg, i, ua);
		if (ret < 0)
			goto failed;
		if (ret && value->key == ua->key && value->asc == ua->asc &&
		    value->ascq == ua->ascq) {
			/* Keep a local grant even if the first sender leaves. */
			list_for_each_entry(sent, &reg->sent_rem_ua_list, rem_ua_list_entry) {
				if (sent->index != i)
					continue;
				scst_dlm_rm_rem_ua_ls(ls, ua);
				scst_dlm_pr_reg_release_rem_ua(ua);
				return 0;
			}
			snprintf(reg_ua_name, sizeof(reg_ua_name), PR_REG_UA_LOCK,
				 scst_dlm_reg_id(reg), i);
			scst_dlm_downgrade(ls, &ua->lksb, reg_ua_name, false);
			index = i;
			goto retain;
		}
		scst_dlm_rm_rem_ua_ls(ls, ua);
		/* Check for duplicates beyond the first gap. */
		if (!ret && index == reg->next_rem_ua_idx)
			index = i;
	}
	if (index == U16_MAX)
		return -ENOSPC;

	snprintf(reg_ua_name, sizeof(reg_ua_name), PR_REG_UA_LOCK, scst_dlm_reg_id(reg), index);
	ret = scst_dlm_lock_wait(ls, DLM_LOCK_PW, &ua->lksb, DLM_LKF_VALBLK, reg_ua_name, NULL);
	if (ret < 0)
		goto failed;

	memset(ua->lvb, 0, sizeof(ua->lvb));
	value->version = 1;
	value->key = ua->key;
	value->asc = ua->asc;
	value->ascq = ua->ascq;
	ret = scst_dlm_lock_wait(ls, DLM_LOCK_CR, &ua->lksb,
				 DLM_LKF_CONVERT | DLM_LKF_VALBLK, reg_ua_name, NULL);
	if (ret < 0)
		goto failed;

retain:
	/* A re-used index can still have a local lock from a previous batch. */
	list_for_each_entry_safe(sent, tmp, &reg->sent_rem_ua_list, rem_ua_list_entry) {
		if (sent->index != index)
			continue;
		scst_dlm_rm_rem_ua_ls(ls, sent);
		scst_dlm_pr_reg_release_rem_ua(sent);
	}
	ua->index = index;
	if (index == reg->next_rem_ua_idx)
		reg->next_rem_ua_idx++;
	list_move_tail(&ua->rem_ua_list_entry, &reg->sent_rem_ua_list);
	return 0;

failed:
	scst_dlm_rm_rem_ua_ls(ls, ua);
	return ret;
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

/*
 * Return 1 for a published UA, 0 if the last sender left and a negative
 * error on failure. The caller must release the lock or retain it in CR.
 */
static int scst_dlm_read_rem_ua(struct scst_device *dev, dlm_lockspace_t *ls,
				const struct scst_dev_registrant *reg, int index,
				struct scst_dlm_rem_ua *ua)
{
	const struct dlm_ua_lvb *ua_lvb = (const void *)ua->lvb;
	char reg_ua_name[32];
	int res;

	memset(ua->lvb, 0, sizeof(ua->lvb));
	snprintf(reg_ua_name, sizeof(reg_ua_name), PR_REG_UA_LOCK, scst_dlm_reg_id(reg), index);
	res = scst_dlm_lock_wait(ls, DLM_LOCK_PW, &ua->lksb,
				 DLM_LKF_VALBLK, reg_ua_name, NULL);
	if (res < 0) {
		PRINT_ERROR("locking %s.%s failed", dev->virt_name, reg_ua_name);
	} else if ((ua->lksb.lksb.sb_flags & DLM_SBF_VALNOTVALID) || !ua_lvb->version) {
		/* A fresh resource leaves our zeroed buffer untouched. */
		res = 0;
	} else if (ua_lvb->version != 1) {
		PRINT_ERROR("%s.%s.version = %d instead of 1",
			    dev->virt_name, reg_ua_name, ua_lvb->version);
		res = -EPROTONOSUPPORT;
	} else {
		res = 1;
	}
	return res;
}

const struct scst_cl_ops scst_dlm_cl_ops = {
	.pr_init		= scst_pr_dlm_init,
	.pr_cleanup		= scst_pr_dlm_cleanup,
	.pr_is_set		= scst_dlm_pr_is_set,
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
