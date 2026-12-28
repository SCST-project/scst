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

static void scst_pr_dlm_cleanup(struct scst_device *dev);
static void scst_dlm_pre_bast(void *bastarg, int mode);
static void scst_dlm_post_bast(void *bastarg, int mode);
static struct scst_dlm_rem_ua *scst_dlm_alloc_rem_ua(void);
static void scst_dlm_free_rem_ua(struct scst_dlm_rem_ua *ua);
static void scst_dlm_pr_reg_release_rem_ua(struct scst_dlm_rem_ua *ua);
static bool scst_dlm_pr_reg_send_rem_ua(struct scst_device *dev,
					dlm_lockspace_t *ls,
					struct scst_dev_registrant *reg,
					struct scst_dlm_rem_ua *ua);
static void scst_dlm_rm_rem_ua_ls(dlm_lockspace_t *ls, struct scst_dlm_rem_ua *ua);
static struct scst_dlm_rem_ua *scst_dlm_pr_reg_recv_rem_ua(struct scst_device *dev,
							   dlm_lockspace_t *ls,
							   int reg_idx, int index, bool keep);
#ifndef SCST_KUNIT_ENABLED
static void scst_dlm_schedule_refresh(struct scst_pr_dlm_data *pr_dlm);
static void scst_dlm_schedule_release(struct scst_pr_dlm_data *pr_dlm, unsigned long delay);
static void scst_dlm_remove_lock(dlm_lockspace_t *ls, struct scst_lksb *lksb,
				 const char *name);
#endif

static inline void compile_time_size_checks(void)
{
	BUILD_BUG_ON(sizeof(struct pr_lvb) > PR_DLM_LVB_LEN);
	BUILD_BUG_ON(sizeof(struct pr_lvb) != 24);
	BUILD_BUG_ON(sizeof(struct pr_reg_lvb) > PR_DLM_LVB_LEN);
	BUILD_BUG_ON(sizeof(struct pr_reg_lvb) != 248);
}

SCST_KUNIT_VISIBLE
void scst_dlm_ast(void *astarg)
{
	struct scst_dlm_request *req = astarg;

	/* A delayed grant must never satisfy the wait for destruction. */
	if (req->lksb.sb_status == -DLM_EUNLOCK)
		complete(&req->drained);
	else
		complete(&req->completion);
}

SCST_KUNIT_VISIBLE
int scst_dlm_unlock(dlm_lockspace_t *ls, struct scst_dlm_request *req, int flags)
{
	SCST_KUNIT_REDIRECT(scst_dlm_unlock, ls, req, flags);
	return dlm_unlock(ls, req->lksb.sb_lkid, flags, &req->lksb, req);
}

/*
 * Wait for the destroying CAST before freeing the lock status block.
 * DLM delivers callbacks in order for a lock. A grant or downgrade may
 * still be queued and update sb_status just before the unlock AST runs.
 */
static void scst_dlm_force_unlock_and_drain(dlm_lockspace_t *ls,
					    struct scst_dlm_request *req,
					    const char *name)
{
	unsigned long start = jiffies;
	u32 lkid = req->lksb.sb_lkid;
	int flags = DLM_LKF_FORCEUNLOCK;

	init_completion(&req->drained);
	for (;;) {
		int res = scst_dlm_unlock(ls, req, flags);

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

	while (!wait_for_completion_timeout(&req->drained, 60 * HZ))
		PRINT_WARNING("draining unlock (lkid=%08x name=%s, %ums)",
			      lkid, name ? : "?",
			      jiffies_to_msecs(jiffies - start));
}

/*
 * DLM accepts a conversion only on an idle grant. Complete a pending
 * publication on the way to NL, but never write an unread PW grant.
 * Keep the original callback until the destroying AST has run.
 */
SCST_KUNIT_VISIBLE
int scst_dlm_drop_grant(dlm_lockspace_t *ls, struct scst_dlm_request *req,
			int flags, void (*bast)(void *, int))
{
	SCST_KUNIT_REDIRECT(scst_dlm_drop_grant, ls, req, flags, bast);
	return dlm_lock(ls, DLM_LOCK_NL, &req->lksb, DLM_LKF_CONVERT | flags, NULL, 0, 0,
			scst_dlm_ast, req, bast);
}

/*
 * A grant can win the race with cancellation. Return -EINPROGRESS when
 * the caller must retire a new request or replace a conversion that
 * has been dropped to NL.
 */
SCST_KUNIT_VISIBLE
int scst_dlm_wait_for_grant(dlm_lockspace_t *ls, int mode, struct scst_dlm_request *req,
			    int flags, void (*bast)(void *, int), unsigned long timeout)
{
	int cancel = DLM_LKF_CANCEL | (flags & DLM_LKF_VALBLK);
	bool convert = flags & DLM_LKF_CONVERT;
	int publish = mode == DLM_LOCK_CR ? flags & DLM_LKF_VALBLK : 0;
	int res;

	if (!wait_for_completion_timeout(&req->completion, timeout)) {
		res = scst_dlm_unlock(ls, req, cancel);
		timeout = min_t(unsigned long, timeout, 10 * HZ);
		while (!wait_for_completion_timeout(&req->completion, timeout)) {
			int probe;

			PRINT_WARNING("Waiting for DLM lock %08x after cancellation (res=%d)",
				      req->lksb.sb_lkid, res);
			/* Removal will drain this lock even if the downgrade failed. */
			if (convert && mode == DLM_LOCK_NL && !bast)
				return -ETIMEDOUT;
			/*
			 * A failed send leaves CANCEL set, so a second CANCEL
			 * cannot remove a new request from the master's queue.
			 * FORCEUNLOCK works on a waiting request as well.
			 */
			if (!convert && res == -ENOBUFS)
				goto abandon;
			probe = scst_dlm_drop_grant(ls, req, publish, bast);
			if (!convert && probe == -ENOENT) {
				req->lksb.sb_lkid = 0;
				return -EINPROGRESS;
			}
			/*
			 * DLM may accept CANCEL before the request reply and
			 * then fail to send it. The PR_LOCK holder can need
			 * this same task management thread to run an abort.
			 * Only PR_LOCK is a new EX without an LVB or BAST.
			 */
			if (probe == -EBUSY && mode == DLM_LOCK_EX && !flags && !bast) {
				if (try_wait_for_completion(&req->completion))
					break;
				return -EINPROGRESS;
			}
			if (!probe) {
				if (convert)
					return -EINPROGRESS;
				goto abandon;
			}
		}
	}

	res = req->lksb.sb_status;
	/* A failed new request leaves no lock. A conversion keeps the old mode. */
	if (res < 0 && !(flags & DLM_LKF_CONVERT))
		req->lksb.sb_lkid = 0;
	return res;

abandon:
	scst_dlm_force_unlock_and_drain(ls, req, NULL);
	req->lksb.sb_lkid = 0;
	return -ETIMEDOUT;
}

SCST_KUNIT_VISIBLE
int scst_dlm_lock_once(dlm_lockspace_t *ls, int mode, struct scst_dlm_request *req,
		       int flags, const char *name, void (*bast)(void *, int))
{
	int res;

	SCST_KUNIT_REDIRECT(scst_dlm_lock_once, ls, mode, req, flags, name, bast);
	init_completion(&req->completion);
	res = dlm_lock(ls, mode, &req->lksb, flags, (void *)name, name ? strlen(name) : 0, 0,
		       scst_dlm_ast, req, bast);
	if (res < 0)
		return res;
	return scst_dlm_wait_for_grant(ls, mode, req, flags, bast, 60 * HZ);
}

/*
 * A cancellation callback can still be queued after the lock ID is
 * gone. Keep these requests until lockspace shutdown drains the ASTs.
 * Neither the waiter nor the AST needs to take ls_mutex.
 */
static LIST_HEAD(scst_dlm_retired);
static DEFINE_MUTEX(scst_dlm_retired_mutex);

/*
 * A busy probe cannot distinguish a queued waiter from an in-flight
 * cancellation. Never force an unlock that could race the latter.
 * Drop a late PR_LOCK grant even if its callback was lost. The request
 * owns all callback storage and remains on the retired list until teardown.
 */
SCST_KUNIT_VISIBLE
void scst_dlm_reap_waiter(struct scst_dlm_request *req, unsigned long timeout)
{
	for (;;) {
		int res;

		if (wait_for_completion_timeout(&req->completion, timeout)) {
			if (req->lksb.sb_status < 0)
				return;
			break;
		}
		res = scst_dlm_drop_grant(req->ls, req, 0, NULL);
		if (res == -ENOENT)
			return;
		if (!res)
			break;
	}
	scst_dlm_force_unlock_and_drain(req->ls, req, PR_LOCK);
}

static void scst_dlm_reap_work(struct work_struct *work)
{
	struct scst_dlm_request *req = container_of(work, struct scst_dlm_request, reap_work);

	scst_dlm_reap_waiter(req, HZ);
}

SCST_KUNIT_VISIBLE
void scst_dlm_queue_reap(struct scst_dlm_request *req)
{
	SCST_KUNIT_REDIRECT(scst_dlm_queue_reap, req);
	queue_work(system_unbound_wq, &req->reap_work);
}

SCST_KUNIT_VISIBLE
void scst_dlm_collect_retired(const dlm_lockspace_t *ls, struct list_head *retired)
{
	struct scst_dlm_request *req, *tmp;

	mutex_lock(&scst_dlm_retired_mutex);
	list_for_each_entry_safe(req, tmp, &scst_dlm_retired, entry)
		if (req->ls == ls)
			list_move(&req->entry, retired);
	mutex_unlock(&scst_dlm_retired_mutex);

	/* All producers have stopped. Finish using ls before releasing it. */
	list_for_each_entry(req, retired, entry)
		flush_work(&req->reap_work);
}

static int scst_dlm_acquire(dlm_lockspace_t *ls, int mode, struct scst_lksb *lock,
			    int flags, const char *name, void (*bast)(void *, int))
{
	struct scst_dlm_request *req;
	int res;

	if (flags & DLM_LKF_CONVERT) {
		req = lock->request;
	} else {
		lock->lksb.sb_lkid = 0;
		req = kzalloc_obj(*req);
		if (!req)
			return -ENOMEM;
		if (bast)
			req->notify = lock;
	}
	req->lksb.sb_lvbptr = lock->lksb.sb_lvbptr;
	res = scst_dlm_lock_once(ls, mode, req, flags, name, bast);
	if (res < 0) {
		if (flags & DLM_LKF_CONVERT)
			return res;
		if (res == -EINPROGRESS) {
			req->ls = ls;
			req->lksb.sb_lvbptr = NULL;
			INIT_WORK(&req->reap_work, scst_dlm_reap_work);
			mutex_lock(&scst_dlm_retired_mutex);
			list_add(&req->entry, &scst_dlm_retired);
			if (req->lksb.sb_lkid)
				scst_dlm_queue_reap(req);
			mutex_unlock(&scst_dlm_retired_mutex);
			return -ETIMEDOUT;
		}
		kfree(req);
		return res;
	}
	lock->request = req;
	lock->lksb = req->lksb;
	return res;
}

static void scst_dlm_destroy_lock(dlm_lockspace_t *ls, struct scst_lksb *lock, const char *name)
{
	scst_dlm_force_unlock_and_drain(ls, lock->request, name);
	kfree(lock->request);
	lock->request = NULL;
	lock->lksb.sb_lkid = 0;
}

static void scst_dlm_reacquire(dlm_lockspace_t *ls, int mode, struct scst_lksb *lksb,
			       const char *name, void (*bast)(void *, int))
{
	while (scst_dlm_acquire(ls, mode, lksb, 0, name, bast) < 0)
		schedule_timeout_uninterruptible(HZ / 10);
}

/*
 * Kernels before 986ae3c2a8df ("dlm: fix race between final callback and
 * remove") look up the AST at delivery. Even a different AST cannot tell
 * a delayed grant from a recovery conversion. After the NL probe, wait
 * for -DLM_EUNLOCK before requesting a fresh grant.
 *
 * Keep a CR lock on the resource across replacement so the last copy
 * of the LVB cannot disappear. Notification locks carry no LVB and the
 * peer waits for the matching pre/post lock before it can proceed.
 */
SCST_KUNIT_VISIBLE
int scst_dlm_lock_wait(dlm_lockspace_t *ls, int mode, struct scst_lksb *lksb, int flags,
		       const char *name, void (*bast)(void *, int))
{
	struct scst_lksb pin = {};
	int res;

	SCST_KUNIT_REDIRECT(scst_dlm_lock_wait, ls, mode, lksb, flags, name, bast);
	res = scst_dlm_acquire(ls, mode, lksb, flags, name, bast);
	if (res != -EINPROGRESS)
		return res;

	/* A missed data upgrade, including a NOQUEUE probe, must roll back. */
	if (!bast)
		scst_dlm_reacquire(ls, DLM_LOCK_CR, &pin, name, NULL);
	scst_dlm_destroy_lock(ls, lksb, name);
	scst_dlm_reacquire(ls, bast ? mode : DLM_LOCK_CR, lksb, name, bast);
	if (pin.lksb.sb_lkid)
		scst_dlm_destroy_lock(ls, &pin, name);
	return !bast && mode != DLM_LOCK_CR ? -ETIMEDOUT : 0;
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

	for (;;) {
		int res = scst_dlm_lock_wait(ls, DLM_LOCK_CR, lksb, flags, name, NULL);

		if (res >= 0)
			return;
		PRINT_WARNING("Retrying CR conversion for %08x (res=%d)",
			      lksb->lksb.sb_lkid, res);
		schedule_timeout_uninterruptible(HZ / 10);
	}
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
	reg->registered_by_nodeid = 0;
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

static void scst_dlm_clear_ua_list(dlm_lockspace_t *ls, struct list_head *uas)
{
	struct scst_dlm_rem_ua *ua, *tmp;

	list_for_each_entry_safe(ua, tmp, uas, rem_ua_list_entry) {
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
		scst_dlm_clear_ua_list(ls, &reg->sent_rem_ua_list);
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

struct scst_dlm_reg_import {
	struct scst_dev_registrant *reg;
	struct scst_dev_registrant *new_reg;
	struct scst_lksb lock;
	struct list_head uas;
	u8 lvb[PR_DLM_LVB_LEN];
};

/*
 * Keep the old table, including the holder and its DLM locks, until every
 * missing or rekeyed registration has storage. The PR mutex keeps the
 * matching records stable through installation.
 */
static int scst_dlm_import_regs(struct scst_device *dev, struct scst_dlm_reg_import *regs,
				u32 count)
{
	u32 i, j;

	lockdep_assert_pr_write_lock_held(dev);
	for (i = 0; i < count; i++) {
		const struct pr_reg_lvb *lvb = (void *)regs[i].lvb;
		u16 id = be16_to_cpu(lvb->rel_tgt_id);
		struct scst_dev_registrant *reg;

		if (scst_tid_size(lvb->tid) > sizeof(lvb->tid))
			return -EPROTO;
		reg = scst_pr_find_reg(dev, lvb->tid, id);
		/* Two slots must never replace the same registration. */
		for (j = 0; j < i; j++) {
			const struct pr_reg_lvb *prev = (void *)regs[j].lvb;

			if ((reg && reg == regs[j].reg) ||
			    (prev->rel_tgt_id == lvb->rel_tgt_id && tid_equal(prev->tid, lvb->tid)))
				return -EPROTO;
		}
		regs[i].reg = reg;
		if (reg && reg->key == lvb->key)
			continue;

		regs[i].new_reg = scst_pr_create_registrant(lvb->tid, id, lvb->key, GFP_KERNEL);
		if (!regs[i].new_reg)
			return -ENOMEM;
	}

	/* Removing the previous key can clear the old reservation. */
	for (i = 0; i < count; i++) {
		const struct pr_reg_lvb *lvb = (void *)regs[i].lvb;
		struct scst_dev_registrant *old = regs[i].reg;
		LIST_HEAD(pending);
		LIST_HEAD(sent);

		if (!regs[i].new_reg)
			continue;
		if (old) {
			/* A rekey on the same node keeps the nexus and its UA retries. */
			if (old->registered_by_nodeid == be32_to_cpu(lvb->registered_by_nodeid)) {
				list_splice_init(&old->pending_rem_ua_list, &pending);
				list_splice_init(&old->sent_rem_ua_list, &sent);
			}
			scst_pr_remove_registrant(dev, old);
		}
		regs[i].reg = regs[i].new_reg;
		scst_pr_link_registrant(dev, regs[i].reg, false);
		list_splice_init(&pending, &regs[i].reg->pending_rem_ua_list);
		list_splice_init(&sent, &regs[i].reg->sent_rem_ua_list);
	}
	return 0;
}

/*
 * Any node may have to move a registrant on its next PR OUT. Read the
 * entire batch under the old names before delivering or acknowledging
 * any UA, including those for which we only retain a CR lock.
 */
static int scst_dlm_stage_uas(struct scst_device *dev, dlm_lockspace_t *ls,
			      struct scst_dlm_reg_import *regs, u32 count)
{
	u32 i;

	for (i = 0; i < count; i++) {
		const struct pr_reg_lvb *lvb = (void *)regs[i].lvb;
		bool remote = be32_to_cpu(lvb->registered_by_nodeid) != dev->pr_dlm->local_nodeid;
		int j;

		for (j = 0; j < be16_to_cpu(lvb->next_rem_ua_idx); j++) {
			struct scst_dlm_rem_ua *ua;

			ua = scst_dlm_pr_reg_recv_rem_ua(dev, ls, i, j, remote);
			if (!ua)
				return -EAGAIN;
			list_add_tail(&ua->rem_ua_list_entry, &regs[i].uas);
		}
	}
	return 0;
}

/*
 * Update local PR and registrant information from the content of the DLM LVB's.
 * Caller must hold PR_DATA_LOCK in PW mode.
 *
 * Returns -EINVAL if and only if an invalid lock value block has been
 * encountered.
 */
static int scst_copy_from_dlm(struct scst_device *dev, dlm_lockspace_t *ls,
			      bool *modified_lvb)
{
	struct scst_pr_dlm_data *const pr_dlm = dev->pr_dlm;
	struct pr_lvb *lvb = (void *)pr_dlm->lvb;
	struct scst_dlm_reg_import *regs = NULL;
	struct scst_dev_registrant *reg, *tmp_reg;
	int i, res, ua_res;
	u32 nr_registrants;

	lockdep_assert_held(&pr_dlm->ls_mutex);

	nr_registrants = be32_to_cpu(lvb->nr_registrants);
	if (nr_registrants) {
		regs = vcalloc(nr_registrants, sizeof(*regs));
		if (!regs) {
			PRINT_ERROR("%s: failed to allocate %u * %zu bytes of memory",
				    __func__, nr_registrants,
				    sizeof(*regs));
			return -ENOMEM;
		}
		for (i = 0; i < nr_registrants; i++)
			INIT_LIST_HEAD(&regs[i].uas);
	}

	for (i = 0; i < nr_registrants; i++) {
		char reg_name[32];
		struct pr_reg_lvb *reg_lvb = (void *)regs[i].lvb;

		snprintf(reg_name, sizeof(reg_name), PR_REG_LOCK, i);
		regs[i].lock.lksb.sb_lvbptr = (void *)reg_lvb;
		res = scst_dlm_lock_wait(ls, DLM_LOCK_PW, &regs[i].lock,
					 DLM_LKF_VALBLK, reg_name, NULL);
		if (res < 0) {
			res = -EFAULT;
			PRINT_ERROR("locking %s.%s failed", dev->virt_name,
				    reg_name);
			goto cancel;
		} else if (regs[i].lock.lksb.sb_flags & DLM_SBF_VALNOTVALID) {
			res = -EINVAL;
			PRINT_WARNING("%s.%s has an invalid lock value block",
				      dev->virt_name, reg_name);
			goto cancel;
		} else if (reg_lvb->version != 1) {
			res = -EPROTONOSUPPORT;
			PRINT_ERROR("%s.%s.version = %d instead of 1",
				    dev->virt_name, reg_name,
				    reg_lvb->version);
			goto cancel;
		}
	}

	/*
	 * READ RESERVATION and ordinary I/O use the local snapshot even
	 * while refresh_pending blocks PR OUT. Install the complete table
	 * now and let the next refresh retry any unread UAs.
	 */
	ua_res = scst_dlm_stage_uas(dev, ls, regs, nr_registrants);
	scst_pr_write_lock(dev);
	res = scst_dlm_import_regs(dev, regs, nr_registrants);
	if (res) {
		scst_pr_write_unlock(dev);
		goto cancel;
	}

	*modified_lvb = scst_copy_res_from_dlm(dev, lvb);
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
		struct pr_reg_lvb *reg_lvb = (void *)regs[i].lvb;
		char reg_name[32];

		snprintf(reg_name, sizeof(reg_name), PR_REG_LOCK, i);
		reg = regs[i].reg;
		reg->lksb.lksb.sb_lkid = regs[i].lock.lksb.sb_lkid;
		reg->lksb.request = regs[i].lock.request;
		regs[i].lock.request = NULL;
		reg->dlm_idx = i;
		reg->registered_by_nodeid = be32_to_cpu(reg_lvb->registered_by_nodeid);
		reg->next_rem_ua_idx = be16_to_cpu(reg_lvb->next_rem_ua_idx);
		memcpy(reg->lvb, reg_lvb, sizeof(reg->lvb));
		if (reg_lvb->is_holder) {
			if (dev->pr_is_set)
				scst_pr_clear_holder(dev);
			scst_pr_set_holder(dev, reg, lvb->pr_scope, lvb->pr_type);
		}

		/* Keep the old UA pins and leave all counts intact on failure. */
		if (ua_res) {
			scst_dlm_downgrade(ls, &reg->lksb, reg_name, false);
			continue;
		}

		/* Replace our old pins only after every new slot is held. */
		scst_dlm_clear_ua_list(ls, &reg->sent_rem_ua_list);
		if (reg->registered_by_nodeid != pr_dlm->local_nodeid) {
			list_splice_init(&regs[i].uas, &reg->sent_rem_ua_list);
		} else if (!list_empty(&regs[i].uas)) {
			struct scst_dlm_rem_ua *ua;

			list_for_each_entry(ua, &regs[i].uas, rem_ua_list_entry)
				if (reg->tgt_dev)
					scst_pr_send_ua_reg(dev, reg, ua->key, ua->asc, ua->ascq);

			reg->next_rem_ua_idx = 0;
			reg_lvb->next_rem_ua_idx = 0;
			memcpy(reg->lvb, reg_lvb, sizeof(reg->lvb));
			*modified_lvb = true;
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
	res = ua_res;
	goto out;

cancel:
	for (i = 0; i < nr_registrants; i++) {
		if (regs[i].new_reg)
			scst_pr_free_registrant(regs[i].new_reg);
		scst_dlm_remove_lock(ls, &regs[i].lock, NULL);
	}
out:
	for (i = 0; i < nr_registrants; i++)
		scst_dlm_clear_ua_list(ls, &regs[i].uas);
	vfree(regs);
	return res;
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
 * The peer can clear the UA count before it manages to notify us. Check
 * the PW snapshot before overwriting it. A reused slot may still describe
 * a different registration.
 */
static bool scst_dlm_reg_matches(const struct scst_dev_registrant *reg,
				 const struct pr_reg_lvb *lvb, __be64 key)
{
	return !(reg->lksb.lksb.sb_flags & DLM_SBF_VALNOTVALID) &&
	       lvb->version == 1 &&
	       lvb->registered_by_nodeid == cpu_to_be32(reg->registered_by_nodeid) &&
	       lvb->key == key && lvb->rel_tgt_id == cpu_to_be16(reg->rel_tgt_id) &&
	       scst_tid_size(lvb->tid) <= sizeof(lvb->tid) &&
	       tid_equal(lvb->tid, reg->transport_id);
}

static bool scst_dlm_uas_acknowledged(const struct scst_dev_registrant *reg, __be64 key)
{
	const struct pr_reg_lvb *lvb = (const void *)reg->lvb;

	return !lvb->next_rem_ua_idx && scst_dlm_reg_matches(reg, lvb, key);
}

/*
 * PR OUT has already changed the local table. Keep PR_DATA_LOCK in PW
 * until every slot is written, or a peer can import an old registrant
 * under the new count after a transient lock failure.
 */
static void scst_dlm_lock_reg(dlm_lockspace_t *ls, struct scst_dev_registrant *reg,
			      int mode, const char *name)
{
	int flags = mode == DLM_LOCK_NL ? 0 : DLM_LKF_CONVERT | DLM_LKF_VALBLK;

	while (scst_dlm_lock_wait(ls, mode, &reg->lksb, flags, name, NULL) < 0)
		schedule_timeout_uninterruptible(HZ / 10);
}

/*
 * A peer may have consumed the batch without notifying us. Resolve that
 * ambiguity while the old slot still identifies this registration. The
 * command has already removed another registrant, so we cannot abandon
 * compaction on a transient conversion failure.
 */
static void scst_dlm_take_unread_uas(dlm_lockspace_t *ls, struct scst_dev_registrant *reg,
				     __be64 published_key, struct list_head *unread)
{
	char name[32];

	if (!reg->next_rem_ua_idx || list_empty(&reg->sent_rem_ua_list))
		return;

	snprintf(name, sizeof(name), PR_REG_LOCK, reg->dlm_idx);
	scst_dlm_lock_reg(ls, reg, DLM_LOCK_PW, name);

	if (scst_dlm_uas_acknowledged(reg, published_key))
		scst_dlm_clear_ua_list(ls, &reg->sent_rem_ua_list);
	else
		list_splice_init(&reg->sent_rem_ua_list, unread);
	reg->next_rem_ua_idx = 0;
}

/* Keep a failed UA and its successors queued in publication order. */
static void scst_dlm_send_pending_uas(struct scst_device *dev, dlm_lockspace_t *ls,
				      struct scst_dev_registrant *reg)
{
	struct pr_reg_lvb *lvb = (void *)reg->lvb;
	struct scst_dlm_rem_ua *ua, *tmp;

	list_for_each_entry_safe(ua, tmp, &reg->pending_rem_ua_list, rem_ua_list_entry) {
		if (!scst_dlm_pr_reg_send_rem_ua(dev, ls, reg, ua)) {
			dev->pr_dlm->ua_pending = true;
			break;
		}
	}
	lvb->next_rem_ua_idx = cpu_to_be16(reg->next_rem_ua_idx);
}

/*
 * Update PR and registrant information in the DLM LVB's. Caller must hold
 * PR_DATA_LOCK in PW mode.
 */
static void scst_copy_to_dlm(struct scst_device *dev, dlm_lockspace_t *ls)
{
	struct scst_pr_dlm_data *const pr_dlm = dev->pr_dlm;
	struct pr_lvb *lvb = (void *)pr_dlm->lvb;
	struct scst_dev_registrant *reg;
	struct scst_dlm_rem_ua *ua, *tmp;
	char reg_name[32];
	u32 nr_registrants, tid_size;

	lockdep_assert_held(&pr_dlm->ls_mutex);

	scst_copy_res_to_dlm(dev, lvb);

	scst_pr_write_lock(dev);

	nr_registrants = scst_pr_num_regs(dev);
	lvb->version = SCST_PR_LVB_VERSION;
	lvb->pr_is_set = dev->pr_is_set;
	lvb->pr_type = dev->pr_type;
	lvb->pr_scope = dev->pr_scope;
	lvb->pr_aptpl = dev->pr_aptpl;
	lvb->nr_registrants = cpu_to_be32(nr_registrants);
	lvb->pr_generation = cpu_to_be32(dev->pr_generation);
	pr_dlm->ua_pending = false;

	list_for_each_entry(reg, &dev->dev_registrants_list,
			    dev_registrants_list_entry) {
		/*
		 * REGISTER AND MOVE may already have changed reg->key. Save
		 * the key that identified this batch before PW reloads the slot.
		 */
		struct pr_reg_lvb *reg_lvb = (void *)reg->lvb;
		__be64 published_key = reg_lvb->key;
		LIST_HEAD(unread);

		if (reg->dlm_idx >= nr_registrants) {
			scst_dlm_take_unread_uas(ls, reg, published_key, &unread);
			scst_dlm_pr_rm_reg_ls(ls, reg, false);
		}
		if (reg->dlm_idx < 0) {
			int i = scst_get_available_dlm_idx(dev);

			snprintf(reg_name, sizeof(reg_name), PR_REG_LOCK, i);
			scst_dlm_lock_reg(ls, reg, DLM_LOCK_NL, reg_name);
			reg->dlm_idx = i;
			/* Compaction changes the slot, not the UA destination. */
			if (!reg->registered_by_nodeid)
				reg->registered_by_nodeid = pr_dlm->local_nodeid;
			reg->next_rem_ua_idx = 0;
		}

		snprintf(reg_name, sizeof(reg_name), PR_REG_LOCK, reg->dlm_idx);
		scst_dlm_lock_reg(ls, reg, DLM_LOCK_PW, reg_name);
		if (reg->next_rem_ua_idx && scst_dlm_uas_acknowledged(reg, published_key))
			reg->next_rem_ua_idx = 0;
		memset(reg->lvb, 0, sizeof(reg->lvb));
		reg_lvb->key = reg->key;
		reg_lvb->rel_tgt_id = cpu_to_be16(reg->rel_tgt_id);
		reg_lvb->version = 1;
		reg_lvb->is_holder = dev->pr_holder == reg;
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
		memcpy(reg_lvb->tid, reg->transport_id, tid_size);

		/*
		 * If the destination has consumed all the UAs, then
		 * release our references to the published batch.
		 */
		if (reg->next_rem_ua_idx == 0)
			scst_dlm_clear_ua_list(ls, &reg->sent_rem_ua_list);

		/*
		 * The old slot already advertised these UAs. Finish moving them
		 * under PR_DATA_LOCK before publishing the replacement slot.
		 * There may be no further PR OUT before this node detaches.
		 */
		list_for_each_entry_safe(ua, tmp, &unread, rem_ua_list_entry) {
			scst_dlm_rm_rem_ua_ls(ls, ua);
			while (!scst_dlm_pr_reg_send_rem_ua(dev, ls, reg, ua))
				schedule_timeout_uninterruptible(HZ / 10);
		}

		scst_dlm_send_pending_uas(dev, ls, reg);
		scst_dlm_downgrade(ls, &reg->lksb, reg_name, true);
	}

	scst_pr_write_unlock(dev);
	if (pr_dlm->ua_pending)
		scst_dlm_schedule_release(pr_dlm, HZ);
}

/*
 * There may be no further PR OUT before detach. Retry under PR_LOCK,
 * changing only the UA count in the current registrant LVB. A peer can
 * acknowledge the previous batch or move the registration between attempts.
 */
static void scst_dlm_retry_uas(struct scst_pr_dlm_data *pr_dlm)
{
	struct scst_device *dev = pr_dlm->dev;
	const struct pr_lvb *data = (void *)pr_dlm->lvb;
	dlm_lockspace_t *ls = pr_dlm->ls;
	struct scst_dev_registrant *reg;

	lockdep_assert_held(&pr_dlm->ls_mutex);
	if (scst_dlm_lock_wait(ls, DLM_LOCK_PW, &pr_dlm->data_lksb,
			       DLM_LKF_CONVERT | DLM_LKF_VALBLK, PR_DATA_LOCK, NULL) < 0)
		return;

	scst_pr_write_lock(dev);
	pr_dlm->ua_pending = false;
	list_for_each_entry(reg, &dev->dev_registrants_list, dev_registrants_list_entry) {
		struct pr_reg_lvb *lvb = (void *)reg->lvb;
		char name[32];
		u16 count;

		if (list_empty(&reg->pending_rem_ua_list))
			continue;
		if (!scst_dlm_valid_reservation_lvb(pr_dlm) ||
		    reg->dlm_idx >= be32_to_cpu(data->nr_registrants) || !reg->lksb.lksb.sb_lkid)
			goto refresh;
		snprintf(name, sizeof(name), PR_REG_LOCK, reg->dlm_idx);
		if (scst_dlm_lock_wait(ls, DLM_LOCK_PW, &reg->lksb,
				       DLM_LKF_CONVERT | DLM_LKF_VALBLK, name, NULL) < 0) {
			pr_dlm->ua_pending = true;
			continue;
		}
		count = be16_to_cpu(lvb->next_rem_ua_idx);
		if (!scst_dlm_reg_matches(reg, lvb, reg->key) ||
		    (count && count != reg->next_rem_ua_idx)) {
			scst_dlm_downgrade(ls, &reg->lksb, name, false);
			goto refresh;
		}
		if (!count) {
			reg->next_rem_ua_idx = 0;
			scst_dlm_clear_ua_list(ls, &reg->sent_rem_ua_list);
		}
		scst_dlm_send_pending_uas(dev, ls, reg);
		scst_dlm_downgrade(ls, &reg->lksb, name, count != reg->next_rem_ua_idx);
	}
out:
	scst_pr_write_unlock(dev);
	scst_dlm_downgrade(ls, &pr_dlm->data_lksb, PR_DATA_LOCK, false);
	return;

refresh:
	pr_dlm->ua_pending = true;
	pr_dlm->refresh_pending = true;
	scst_dlm_schedule_refresh(pr_dlm);
	goto out;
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

	SCST_KUNIT_REDIRECT(scst_dlm_update_nodeids, pr_dlm);
	ret = scst_dlm_read_nodeids(&entries);
	if (ret < 0)
		goto out;
	ret = -ENOMEM;
	if (!entries)
		goto out;
	/* An empty scan cannot even account for the local node. */
	if (!*entries) {
		ret = -EINVAL;
		goto out;
	}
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
		res = scst_dlm_lock_wait(ls, DLM_LOCK_PR, &lksb, 0,
					 lock_name, NULL);
		if (res < 0) {
			success = false;
			PRINT_WARNING("Locking %s.%s failed (%d)",
				      pr_dlm->dev->virt_name, lock_name, res);
		}
		if (!lksb.lksb.sb_lkid)
			continue;
		scst_dlm_remove_lock(ls, &lksb, lock_name);
	}
	return success;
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

	scst_dlm_destroy_lock(ls, lksb, name);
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
static bool scst_trigger_reread_lvb(struct scst_pr_dlm_data *const pr_dlm,
				    dlm_lockspace_t *ls)
{
	bool success;

	/* Always finish the handshake for peers that did receive the pre-update. */
	success = scst_pr_toggle_lock(pr_dlm, ls, PR_POST_UPDATE_LOCK);
	success &= scst_pr_toggle_lock(pr_dlm, ls, PR_PRE_UPDATE_LOCK);
	success &= scst_pr_toggle_lock(pr_dlm, ls, PR_POST_UPDATE_LOCK);
	return success;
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

static void release_lockspace(dlm_lockspace_t *ls, const char *cl_dev_id)
{
	struct scst_dlm_request *req, *tmp;
	LIST_HEAD(retired);
	int res;

	/* Detach before DLM can recycle the lockspace address. */
	scst_dlm_collect_retired(ls, &retired);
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
	if (res) {
		mutex_lock(&scst_dlm_retired_mutex);
		list_splice(&retired, &scst_dlm_retired);
		mutex_unlock(&scst_dlm_retired_mutex);
		return;
	}
	list_for_each_entry_safe(req, tmp, &retired, entry) {
		list_del(&req->entry);
		kfree(req);
	}
	PRINT_INFO("released lockspace for %s", cl_dev_id);
}

/* Initialize DLM lockspace. */
static dlm_lockspace_t *get_lockspace(struct scst_device *dev)
{
	struct scst_pr_dlm_data *const pr_dlm = dev->pr_dlm;
	dlm_lockspace_t *ls;
	struct scst_lksb pr_lksb;
	struct pr_lvb *lvb = (void *)pr_dlm->lvb;
	char lsp_name[32], lock_name[32];
	int res;
	bool modified_lvb = false;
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
	res = scst_dlm_lock_wait(ls, DLM_LOCK_EX, &pr_lksb, 0, PR_LOCK,
				 NULL);
	if (res < 0)
		goto unlock_dlm_pr;

	snprintf(lock_name, sizeof(lock_name), PR_POST_JOIN_LOCK,
		 (int)pr_dlm->local_nodeid);
	pr_dlm->post_join_lksb.pr_dlm = pr_dlm;
	res = scst_dlm_lock_wait(ls, DLM_LOCK_NL,
				 &pr_dlm->post_join_lksb, 0, lock_name,
				 scst_dlm_post_bast);
	if (res < 0)
		goto release_lockspace;

	snprintf(lock_name, sizeof(lock_name), PR_PRE_JOIN_LOCK,
		 (int)pr_dlm->local_nodeid);
	pr_dlm->pre_join_lksb.pr_dlm = pr_dlm;
	res = scst_dlm_lock_wait(ls, DLM_LOCK_EX,
				 &pr_dlm->pre_join_lksb, 0, lock_name,
				 scst_dlm_pre_bast);
	if (res < 0)
		goto release_lockspace;

	res = scst_dlm_lock_wait(ls, DLM_LOCK_PW, &pr_dlm->data_lksb,
				 DLM_LKF_VALBLK, PR_DATA_LOCK, NULL);
	if (res < 0)
		goto release_lockspace;

	if (pr_dlm->data_lksb.lksb.sb_status & DLM_SBF_VALNOTVALID) {
		PRINT_ERROR("%s.%s lock value block not valid", dev->virt_name,
			    PR_DATA_LOCK);
		memset(pr_dlm->lvb, 0, sizeof(pr_dlm->lvb));
	}

	snprintf(lock_name, sizeof(lock_name), PR_POST_UPDATE_LOCK,
		 (int)pr_dlm->local_nodeid);
	pr_dlm->post_upd_lksb.pr_dlm = pr_dlm;
	res = scst_dlm_lock_wait(ls, DLM_LOCK_NL,
				 &pr_dlm->post_upd_lksb, 0, lock_name,
				 scst_dlm_post_bast);
	if (res < 0)
		goto release_lockspace;

	snprintf(lock_name, sizeof(lock_name), PR_PRE_UPDATE_LOCK,
		 (int)pr_dlm->local_nodeid);
	pr_dlm->pre_upd_lksb.pr_dlm = pr_dlm;
	res = scst_dlm_lock_wait(ls, DLM_LOCK_EX, &pr_dlm->pre_upd_lksb,
				 0, lock_name, scst_dlm_pre_bast);
	if (res < 0)
		goto release_lockspace;

	switch (lvb->version) {
	case 0:
		scst_copy_to_dlm(dev, ls);
		break;
	case SCST_PR_LVB_VERSION:
		res = scst_copy_from_dlm(dev, ls, &modified_lvb);
		break;
	default:
		PRINT_ERROR("%s: Wrong PR LVB version %d", dev->virt_name,
			    lvb->version);
		goto release_lockspace;
	}

	scst_dlm_downgrade(ls, &pr_dlm->data_lksb, PR_DATA_LOCK, !res);

	if (res == -EINVAL)
		scst_trigger_lvb_update(pr_dlm, ls);
	else if (!res && modified_lvb)
		pr_dlm->reread_pending = !scst_trigger_reread_lvb(pr_dlm, ls);

	scst_dlm_remove_lock(ls, &pr_lksb, PR_LOCK);

	/*
	 * Only store the lockspace pointer in pr_dlm->ls after the lockspace
	 * has been fully initialized. Storing it earlier would create a risk
	 * that a concurrent get_lockspace() call returns a pointer to the
	 * lockspace that is under creation.
	 */
	pr_dlm->ls = ls;
	if (pr_dlm->reread_pending)
		scst_dlm_schedule_release(pr_dlm, HZ);
	if (res) {
		pr_dlm->refresh_pending = true;
		scst_dlm_schedule_refresh(pr_dlm);
	}

out_unlock_ls:
	mutex_unlock(&pr_dlm->ls_mutex);

out_unlock_ls_cr:
	mutex_unlock(&pr_dlm->ls_cr_mutex);

out:
	return pr_dlm->ls;

release_lockspace:
	scst_dlm_remove_locks(pr_dlm, ls);
unlock_dlm_pr:
	scst_dlm_remove_lock(ls, &pr_lksb, PR_LOCK);
	mutex_unlock(&pr_dlm->ls_mutex);

	cancel_work_sync(&pr_dlm->copy_from_dlm_work);
	cancel_delayed_work_sync(&pr_dlm->refresh_work);
	cancel_work_sync(&pr_dlm->copy_to_dlm_work);
	cancel_work_sync(&pr_dlm->lvb_upd_work);
	cancel_delayed_work_sync(&pr_dlm->release_work);

	release_lockspace(ls, pr_dlm->cl_dev_id);
	goto out_unlock_ls_cr;
}

static bool scst_dlm_pr_is_set(struct scst_device *dev)
{
	get_lockspace(dev);
	return dev->pr_is_set;
}

/*
 * DLM assigns an ID before it grants PR_LOCK. In particular a LUN reset
 * can time out while the holder is waiting for the task management thread
 * to run an abort. Do not wait on the holder's ls_mutex after cancellation.
 */
static bool scst_dlm_lock_pr(struct scst_pr_dlm_data *pr_dlm, struct scst_lksb *pr_lksb)
{
	dlm_lockspace_t *ls = pr_dlm->ls;

	memset(pr_lksb, 0, sizeof(*pr_lksb));
	if (!ls || scst_dlm_lock_wait(ls, DLM_LOCK_EX, pr_lksb, 0, PR_LOCK, NULL) < 0)
		return false;
	mutex_lock(&pr_dlm->ls_mutex);
	return true;
}

static bool scst_dlm_prepare_pr_update(struct scst_pr_dlm_data *pr_dlm)
{
	return scst_pr_toggle_lock(pr_dlm, pr_dlm->ls, PR_POST_UPDATE_LOCK) &&
	       scst_pr_toggle_lock(pr_dlm, pr_dlm->ls, PR_PRE_UPDATE_LOCK);
}

/* Release peers that armed their post-update lock even if preparation failed. */
static void scst_dlm_finish_pr_update(struct scst_pr_dlm_data *pr_dlm)
{
	if (!scst_pr_toggle_lock(pr_dlm, pr_dlm->ls, PR_POST_UPDATE_LOCK)) {
		pr_dlm->reread_pending = true;
		scst_dlm_schedule_release(pr_dlm, HZ);
	}
}

static void scst_dlm_lock_command(struct scst_device *dev, struct scst_lksb *pr_lksb,
				  bool notify)
{
	struct scst_pr_dlm_data *const pr_dlm = dev->pr_dlm;
	dlm_lockspace_t *ls;
	int res;

	get_lockspace(dev);
	if (!scst_dlm_lock_pr(pr_dlm, pr_lksb))
		return;

	ls = pr_dlm->ls;
	/* Both PR OUT and SPC-2 commands can write back the entire local state. */
	if (pr_dlm->refresh_pending)
		goto unlock;
	if (notify && !scst_dlm_prepare_pr_update(pr_dlm))
		goto finish;
	res = scst_dlm_lock_wait(ls, DLM_LOCK_PW, &pr_dlm->data_lksb,
				 DLM_LKF_CONVERT | DLM_LKF_VALBLK, PR_DATA_LOCK, NULL);
	if (res < 0)
		goto finish;
	pr_lksb->pr_dlm = pr_dlm;
	return;

finish:
	if (notify)
		scst_dlm_finish_pr_update(pr_dlm);
unlock:
	mutex_unlock(&pr_dlm->ls_mutex);
	scst_dlm_remove_lock(ls, pr_lksb, PR_LOCK);
}

/* A peer may have published a reservation change but failed to notify us. */
static void scst_dlm_read_reservation(struct scst_device *dev)
{
	struct scst_pr_dlm_data *pr_dlm = dev->pr_dlm;
	const struct pr_lvb *lvb = (void *)pr_dlm->lvb;
	u32 holder = be32_to_cpu(lvb->reserved_by_nodeid);

	lockdep_assert_held(&dev->dev_lock);
	if (!scst_dlm_valid_reservation_lvb(pr_dlm))
		return;
	if (holder != pr_dlm->local_nodeid)
		dev->reserved_by = NULL;
	else if (!dev->reserved_by)
		holder = 0;
	pr_dlm->res_generation = be32_to_cpu(lvb->res_generation);
	pr_dlm->reserved_by_nodeid = holder;
}

static void scst_dlm_pr_write_lock(struct scst_device *dev,
				   struct scst_lksb *pr_lksb)
{
	scst_dlm_lock_command(dev, pr_lksb, true);
	if (pr_lksb->pr_dlm) {
		spin_lock_bh(&dev->dev_lock);
		scst_dlm_read_reservation(dev);
		spin_unlock_bh(&dev->dev_lock);
	}
	scst_pr_write_lock(dev);
}

static void scst_dlm_pr_write_unlock(struct scst_device *dev,
				     struct scst_lksb *pr_lksb)
{
	struct scst_pr_dlm_data *const pr_dlm = dev->pr_dlm;
	dlm_lockspace_t *ls = pr_dlm->ls;
	bool publish;

	scst_pr_write_unlock(dev);

	if (!pr_lksb->pr_dlm)
		return;

	publish = !scst_dlm_pr_conflict(pr_dlm);
	if (publish)
		scst_copy_to_dlm(dev, ls);
	scst_dlm_downgrade(ls, &pr_dlm->data_lksb, PR_DATA_LOCK, publish);
	scst_dlm_finish_pr_update(pr_dlm);
	mutex_unlock(&pr_dlm->ls_mutex);
	scst_dlm_remove_lock(ls, pr_lksb, PR_LOCK);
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
	scst_dlm_lock_command(dev, pr_lksb, false);
	/* A cancelled reset must not wait behind PREEMPT AND ABORT. */
	if (pr_lksb->pr_dlm)
		scst_pr_read_lock(dev);
	spin_lock_bh(&dev->dev_lock);
	dev->pr_dlm->res_locked = !!pr_lksb->pr_dlm;
	if (pr_lksb->pr_dlm)
		scst_dlm_read_reservation(dev);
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

	scst_pr_read_unlock(dev);
	if (update_lvb)
		scst_copy_to_dlm(dev, ls);
	scst_dlm_downgrade(ls, &pr_dlm->data_lksb, PR_DATA_LOCK, true);
	if (update_lvb) {
		bool success = !scst_dlm_update_nodeids(pr_dlm);

		/* Notify known peers even if we have to retry the scan. */
		success &= scst_pr_toggle_lock(pr_dlm, ls, PR_PRE_UPDATE_LOCK);
		success &= scst_pr_toggle_lock(pr_dlm, ls, PR_POST_UPDATE_LOCK);
		if (!success) {
			pr_dlm->reread_pending = true;
			scst_dlm_schedule_release(pr_dlm, HZ);
		}
	}
	mutex_unlock(&pr_dlm->ls_mutex);
	scst_dlm_remove_lock(ls, pr_lksb, PR_LOCK);
}

/* Every attached peer retains at least CR. Only probe while detaching under PR_LOCK. */
static bool scst_dlm_last_node(struct scst_pr_dlm_data *pr_dlm)
{
	return !scst_dlm_lock_wait(pr_dlm->ls, DLM_LOCK_EX, &pr_dlm->data_lksb,
				   DLM_LKF_CONVERT | DLM_LKF_NOQUEUE, PR_DATA_LOCK, NULL);
}

/*
 * PR_LOCK and PW exclude the next reservation. A cancelled reset may
 * have observed a remote holder that has since released and reacquired
 * the device. Match the reservation lifetime, not just its node.
 * Once published, only retry the reread under PR_LOCK. A replacement
 * reservation may already be in the LVB by then.
 */
static bool scst_dlm_finish_release(struct scst_pr_dlm_data *pr_dlm, bool cleanup)
{
	struct scst_device *dev = pr_dlm->dev;
	struct pr_lvb *lvb = (void *)pr_dlm->lvb;
	dlm_lockspace_t *ls = pr_dlm->ls;
	bool release, pending;

	lockdep_assert_held(&pr_dlm->ls_mutex);
	spin_lock_bh(&dev->dev_lock);
	pending = pr_dlm->release_nodeid != 0;
	spin_unlock_bh(&dev->dev_lock);
	if (!pending)
		goto notify;

	if (scst_dlm_lock_wait(ls, DLM_LOCK_PW, &pr_dlm->data_lksb,
			       DLM_LKF_CONVERT | DLM_LKF_VALBLK, PR_DATA_LOCK, NULL) < 0)
		return false;
	if ((pr_dlm->data_lksb.lksb.sb_flags & DLM_SBF_VALNOTVALID) ||
	    lvb->version != SCST_PR_LVB_VERSION) {
		scst_dlm_downgrade(ls, &pr_dlm->data_lksb, PR_DATA_LOCK, false);
		if (cleanup && scst_dlm_last_node(pr_dlm))
			return true;
		/*
		 * A peer may have joined without changing the LVB. Try cached
		 * peers if the scan fails and rescan on the next release attempt.
		 */
		scst_dlm_update_nodeids(pr_dlm);
		scst_trigger_lvb_update(pr_dlm, ls);
		return false;
	}

	spin_lock_bh(&dev->dev_lock);
	release = !dev->reserved_by &&
		  pr_dlm->release_nodeid == be32_to_cpu(lvb->reserved_by_nodeid) &&
		  pr_dlm->release_generation == be32_to_cpu(lvb->res_generation);
	if (release)
		lvb->reserved_by_nodeid = 0;
	pr_dlm->release_nodeid = 0;
	spin_unlock_bh(&dev->dev_lock);

	scst_dlm_downgrade(ls, &pr_dlm->data_lksb, PR_DATA_LOCK, release);

	/* Keep enforcing a remote reservation until the downgrade completes. */
	spin_lock_bh(&dev->dev_lock);
	if (!dev->reserved_by && !pr_dlm->release_nodeid) {
		pr_dlm->reserved_by_nodeid = be32_to_cpu(lvb->reserved_by_nodeid);
		pr_dlm->res_generation = be32_to_cpu(lvb->res_generation);
	}
	spin_unlock_bh(&dev->dev_lock);
	if (release)
		pr_dlm->reread_pending = true;

notify:
	/*
	 * A peer can import the old holder without changing the LVB or
	 * notifying us. Neither a reread nor a combined UA update can
	 * acknowledge the release using only the cached node IDs.
	 */
	if (pr_dlm->reread_pending && scst_dlm_update_nodeids(pr_dlm) < 0) {
		if (cleanup && scst_dlm_last_node(pr_dlm))
			return true;
		scst_trigger_reread_lvb(pr_dlm, ls);
		return false;
	}
	if (pr_dlm->ua_pending && !pr_dlm->refresh_pending) {
		/*
		 * A peer that missed the pre-update could overwrite the new
		 * UA count with its cached count on the next PR OUT. Arm all
		 * peers before taking PW, just as a command would.
		 */
		if (scst_dlm_prepare_pr_update(pr_dlm)) {
			scst_dlm_retry_uas(pr_dlm);
			/* The post-update also covers any earlier publication. */
			pr_dlm->reread_pending = false;
		}
		scst_dlm_finish_pr_update(pr_dlm);
	} else if (pr_dlm->reread_pending) {
		pr_dlm->reread_pending = !scst_trigger_reread_lvb(pr_dlm, ls);
	}
	return !pr_dlm->reread_pending;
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
	struct scst_dlm_request *req = bastarg;
	struct scst_lksb *pre_lksb = req->notify;
	struct scst_pr_dlm_data *pr_dlm = pre_lksb->pr_dlm;
	const bool join = pre_lksb == &pr_dlm->pre_join_lksb;

	/* An AST must not block, so execute further work asynchronously. */
	if (join)
		queue_work(pr_dlm->to_wq, &pr_dlm->pre_join_work);
	else
		queue_work(pr_dlm->from_wq, &pr_dlm->pre_upd_work);
}

/* Do not release one side of the handshake until the other is armed. */
static void scst_dlm_convert_notify(struct scst_pr_dlm_data *pr_dlm, struct scst_lksb *lksb,
				    int mode, const char *fmt, void (*bast)(void *, int))
{
	char name[32];

	snprintf(name, sizeof(name), fmt, (int)pr_dlm->local_nodeid);
	while (scst_dlm_lock_wait(pr_dlm->ls, mode, lksb, DLM_LKF_CONVERT, name, bast) < 0)
		schedule_timeout_uninterruptible(HZ / 10);
}

static void scst_pre_join_work(struct work_struct *work)
{
	struct scst_pr_dlm_data *pr_dlm = container_of(work,
				struct scst_pr_dlm_data, pre_join_work);

	mutex_lock(&pr_dlm->ls_mutex);
	if (pr_dlm->ls) {
		scst_dlm_convert_notify(pr_dlm, &pr_dlm->post_join_lksb, DLM_LOCK_EX,
					PR_POST_JOIN_LOCK, scst_dlm_post_bast);
		scst_dlm_convert_notify(pr_dlm, &pr_dlm->pre_join_lksb, DLM_LOCK_NL,
					PR_PRE_JOIN_LOCK, scst_dlm_pre_bast);
	}
	mutex_unlock(&pr_dlm->ls_mutex);
}

SCST_KUNIT_VISIBLE
void scst_pre_upd_work(struct work_struct *work)
{
	struct scst_pr_dlm_data *pr_dlm = container_of(work,
				struct scst_pr_dlm_data, pre_upd_work);

	mutex_lock(&pr_dlm->ls_mutex);
	if (pr_dlm->ls) {
		scst_dlm_convert_notify(pr_dlm, &pr_dlm->post_upd_lksb, DLM_LOCK_EX,
					PR_POST_UPDATE_LOCK, scst_dlm_post_bast);
		/*
		 * Once we drop the pre-update lock the peer can publish and
		 * release PR_LOCK even if its final notification fails. Block
		 * local writers until the post-update or our own retry imports
		 * the new state under PR_LOCK.
		 */
		pr_dlm->refresh_pending = true;
		scst_dlm_schedule_refresh(pr_dlm);
		scst_dlm_convert_notify(pr_dlm, &pr_dlm->pre_upd_lksb, DLM_LOCK_NL,
					PR_PRE_UPDATE_LOCK, scst_dlm_pre_bast);
	}
	mutex_unlock(&pr_dlm->ls_mutex);
}

static void scst_dlm_post_bast(void *bastarg, int mode)
{
	struct scst_dlm_request *req = bastarg;
	struct scst_lksb *post_lksb = req->notify;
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
static void scst_copy_to_dlm_work(struct work_struct *work)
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
	scst_dlm_convert_notify(pr_dlm, &pr_dlm->pre_join_lksb, DLM_LOCK_EX,
				PR_PRE_JOIN_LOCK, scst_dlm_pre_bast);
	/* A failed import leaves us without an authoritative copy to offer. */
	if (pr_dlm->refresh_pending)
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

	scst_copy_to_dlm(dev, ls);
	scst_dlm_downgrade(ls, &pr_dlm->data_lksb, PR_DATA_LOCK, true);

unlock_pr:
	scst_dlm_convert_notify(pr_dlm, &pr_dlm->post_join_lksb, DLM_LOCK_NL,
				PR_POST_JOIN_LOCK, scst_dlm_post_bast);
	if (pr_dlm->refresh_pending)
		goto unlock_ls;

	PRINT_INFO("Finished copying PR state to the DLM");

	scst_dlm_update_nodeids(pr_dlm);

	scst_pr_toggle_lock(pr_dlm, ls, PR_POST_UPDATE_LOCK);
	scst_pr_toggle_lock(pr_dlm, ls, PR_PRE_UPDATE_LOCK);
	scst_pr_toggle_lock(pr_dlm, ls, PR_POST_UPDATE_LOCK);

unlock_ls:
	mutex_unlock(&pr_dlm->ls_mutex);

	PRINT_INFO("Finished notifying other nodes about the new PR state");
}

SCST_KUNIT_VISIBLE
void scst_dlm_schedule_refresh(struct scst_pr_dlm_data *pr_dlm)
{
	SCST_KUNIT_REDIRECT(scst_dlm_schedule_refresh, pr_dlm);
	queue_delayed_work(pr_dlm->upd_wq, &pr_dlm->refresh_work, HZ);
}

/*
 * The notifying peer holds PR_LOCK until we drop its post-update lock.
 * It cannot tell whether we read the LVB. Retry locally with our own
 * PR_LOCK so a peer can detach and a later reservation takes precedence.
 *
 * Cleanup waits for both workers before removing the device. Taking the
 * PR write lock in scst_copy_from_dlm() serializes the import with
 * scst_pr_init_tgt_dev() and scst_pr_clear_tgt_dev().
 * Return true if the import itself needs a peer reread.
 */
static bool scst_dlm_refresh(struct scst_pr_dlm_data *pr_dlm, bool cleanup)
{
	struct scst_device *dev = pr_dlm->dev;
	const struct pr_lvb *lvb = (void *)pr_dlm->lvb;
	dlm_lockspace_t *ls = pr_dlm->ls;
	bool modified_lvb = false;
	u32 count, generation;
	int res;

	lockdep_assert_held(&pr_dlm->ls_mutex);
	if (cleanup) {
		scst_pr_read_lock(dev);
		count = scst_pr_num_regs(dev);
		generation = dev->pr_generation;
		scst_pr_read_unlock(dev);
		if (!count)
			return false;
	}

	res = scst_dlm_lock_wait(ls, DLM_LOCK_PW, &pr_dlm->data_lksb,
				 DLM_LKF_CONVERT | DLM_LKF_VALBLK, PR_DATA_LOCK,
				 NULL);
	if (res < 0) {
		PRINT_WARNING("dlm_lock(%s.%s) returned %d", dev->virt_name,
			      PR_DATA_LOCK, res);
		goto retry;
	}
	/*
	 * A late joiner can miss an unregister. Under PR_LOCK, import a
	 * changed table before probing slots that may no longer exist.
	 * An invalid LVB cannot prove a removal. Keep the existing pins
	 * and handoff checks in that case.
	 */
	if (cleanup && (!scst_dlm_valid_reservation_lvb(pr_dlm) ||
			(count == be32_to_cpu(lvb->nr_registrants) &&
			 generation == be32_to_cpu(lvb->pr_generation)))) {
		scst_dlm_downgrade(ls, &pr_dlm->data_lksb, PR_DATA_LOCK, false);
		return false;
	}
	if (pr_dlm->data_lksb.lksb.sb_flags & DLM_SBF_VALNOTVALID) {
		PRINT_WARNING("%s.%s has an invalid lock value block",
			      dev->virt_name, PR_DATA_LOCK);
		res = -EINVAL;
	} else {
		res = scst_copy_from_dlm(dev, ls, &modified_lvb);
	}
	scst_dlm_downgrade(ls, &pr_dlm->data_lksb, PR_DATA_LOCK, !res);

	if (res == -EINVAL)
		queue_work(pr_dlm->upd_wq, &pr_dlm->lvb_upd_work);
	if (res)
		goto retry;

	pr_dlm->refresh_pending = false;
	if (modified_lvb) {
		pr_dlm->reread_pending = true;
		scst_dlm_schedule_release(pr_dlm, 0);
	}
	return modified_lvb;

retry:
	pr_dlm->refresh_pending = true;
	scst_dlm_schedule_refresh(pr_dlm);
	return false;
}

SCST_KUNIT_VISIBLE
void scst_copy_from_dlm_work(struct work_struct *work)
{
	struct scst_pr_dlm_data *pr_dlm = container_of(work,
				struct scst_pr_dlm_data, copy_from_dlm_work);

	mutex_lock(&pr_dlm->ls_mutex);
	if (!pr_dlm->ls)
		goto unlock_ls;
	scst_dlm_convert_notify(pr_dlm, &pr_dlm->pre_upd_lksb, DLM_LOCK_EX,
				PR_PRE_UPDATE_LOCK, scst_dlm_pre_bast);
	scst_dlm_refresh(pr_dlm, false);
	scst_dlm_convert_notify(pr_dlm, &pr_dlm->post_upd_lksb, DLM_LOCK_NL,
				PR_POST_UPDATE_LOCK, scst_dlm_post_bast);

	scst_dlm_update_nodeids(pr_dlm);

unlock_ls:
	mutex_unlock(&pr_dlm->ls_mutex);
}

enum scst_dlm_update {
	SCST_DLM_REFRESH_LOCAL,
	SCST_DLM_FINISH_RELEASE,
	SCST_DLM_UPDATE_LVB,
};

/*
 * A peer holding PR_LOCK may be waiting for our pre-update worker to
 * downgrade its lock. Keep ls_mutex available to that worker while we
 * wait. Cleanup cancels all work items synchronously before releasing
 * the lockspace, but may have detached it by the time we get PR_LOCK.
 */
static void scst_dlm_run_update(struct scst_pr_dlm_data *pr_dlm, enum scst_dlm_update update)
{
	struct scst_lksb lksb = {};
	dlm_lockspace_t *ls;
	int res;

	mutex_lock(&pr_dlm->ls_mutex);
	ls = pr_dlm->ls;
	/* The normal post-update usually beats the delayed refresh. */
	if (update == SCST_DLM_REFRESH_LOCAL && !pr_dlm->refresh_pending)
		ls = NULL;
	mutex_unlock(&pr_dlm->ls_mutex);
	if (!ls)
		return;

	res = scst_dlm_lock_wait(ls, DLM_LOCK_EX, &lksb, 0, PR_LOCK, NULL);
	mutex_lock(&pr_dlm->ls_mutex);
	if (pr_dlm->ls != ls)
		goto unlock;

	switch (update) {
	case SCST_DLM_REFRESH_LOCAL:
		/* A later notification may already have completed the read. */
		if (!pr_dlm->refresh_pending)
			break;
		if (res < 0)
			scst_dlm_schedule_refresh(pr_dlm);
		else
			scst_dlm_refresh(pr_dlm, false);
		break;
	case SCST_DLM_FINISH_RELEASE:
		if (res < 0 || !scst_dlm_finish_release(pr_dlm, false) || pr_dlm->ua_pending)
			scst_dlm_schedule_release(pr_dlm, HZ);
		break;
	case SCST_DLM_UPDATE_LVB:
		if (res >= 0)
			scst_trigger_lvb_update(pr_dlm, ls);
		break;
	}

unlock:
	mutex_unlock(&pr_dlm->ls_mutex);
	if (res >= 0)
		scst_dlm_remove_lock(ls, &lksb, PR_LOCK);
}

SCST_KUNIT_VISIBLE
void scst_dlm_refresh_work(struct work_struct *work)
{
	struct scst_pr_dlm_data *pr_dlm = container_of(work, struct scst_pr_dlm_data,
						      refresh_work.work);

	scst_dlm_run_update(pr_dlm, SCST_DLM_REFRESH_LOCAL);
}

/* Finish pending releases and notify peers of changes, including UA acknowledgments. */
SCST_KUNIT_VISIBLE
void scst_dlm_release_work(struct work_struct *work)
{
	struct scst_pr_dlm_data *pr_dlm = container_of(work, struct scst_pr_dlm_data,
						      release_work.work);

	scst_dlm_run_update(pr_dlm, SCST_DLM_FINISH_RELEASE);
}

/* Tell other nodes to update the DLM lock value blocks. */
static void scst_lvb_upd_work(struct work_struct *work)
{
	struct scst_pr_dlm_data *pr_dlm = container_of(work,
				struct scst_pr_dlm_data, lvb_upd_work);

	scst_dlm_run_update(pr_dlm, SCST_DLM_UPDATE_LVB);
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

	/* A local registration may predate cluster mode. Never truncate its ID. */
	list_for_each_entry(reg, &dev->dev_registrants_list, dev_registrants_list_entry)
		if (scst_tid_size(reg->transport_id) > sizeof_field(struct pr_reg_lvb, tid))
			return -E2BIG;

	list_for_each_entry(reg, &dev->dev_registrants_list,
			    dev_registrants_list_entry)
		scst_dlm_pr_init_reg(dev, reg);

	pr_dlm = kzalloc_obj(*dev->pr_dlm);
	if (!pr_dlm)
		goto out;
	dev->pr_dlm = pr_dlm;
	pr_dlm->dev = dev;
	mutex_init(&pr_dlm->ls_cr_mutex);
	mutex_init(&pr_dlm->ls_mutex);
	pr_dlm->data_lksb.lksb.sb_lvbptr = pr_dlm->lvb;
	INIT_WORK(&pr_dlm->pre_join_work, scst_pre_join_work);
	INIT_WORK(&pr_dlm->pre_upd_work, scst_pre_upd_work);
	INIT_WORK(&pr_dlm->copy_from_dlm_work, scst_copy_from_dlm_work);
	INIT_WORK(&pr_dlm->copy_to_dlm_work, scst_copy_to_dlm_work);
	INIT_WORK(&pr_dlm->lvb_upd_work, scst_lvb_upd_work);
	pr_dlm->latest_lscr_attempt = jiffies - 100 * HZ;
	INIT_DELAYED_WORK(&pr_dlm->release_work, scst_dlm_release_work);
	INIT_DELAYED_WORK(&pr_dlm->refresh_work, scst_dlm_refresh_work);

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

/* PR_LOCK excludes other writers and detachments during this probe. */
static bool scst_dlm_peer_holds_lock(dlm_lockspace_t *ls, struct scst_lksb *lock,
				     const char *name)
{
	int res;

	res = scst_dlm_lock_wait(ls, DLM_LOCK_EX, lock, DLM_LKF_CONVERT | DLM_LKF_NOQUEUE,
				 name, NULL);
	if (!res)
		scst_dlm_downgrade(ls, lock, name, false);
	return res == -EAGAIN;
}

/*
 * The data LVB advertises the registrant even when it has no UAs.
 * A peer that failed to read this slot can hold the data lock alone.
 */
static bool scst_dlm_reg_safe_to_drop(dlm_lockspace_t *ls, struct scst_dev_registrant *reg)
{
	struct scst_dlm_rem_ua *ua;
	char name[32];
	bool acked;
	int i = 0;

	snprintf(name, sizeof(name), PR_REG_LOCK, reg->dlm_idx);
	if (!scst_dlm_peer_holds_lock(ls, &reg->lksb, name))
		return false;
	if (list_empty(&reg->sent_rem_ua_list))
		return true;

	/* The destination may have cleared the count without notifying us. */
	if (scst_dlm_lock_wait(ls, DLM_LOCK_PW, &reg->lksb, DLM_LKF_CONVERT | DLM_LKF_VALBLK,
			       name, NULL) < 0)
		return false;
	acked = scst_dlm_uas_acknowledged(reg, reg->key);
	scst_dlm_downgrade(ls, &reg->lksb, name, false);
	if (acked)
		return true;

	list_for_each_entry(ua, &reg->sent_rem_ua_list, rem_ua_list_entry) {
		snprintf(name, sizeof(name), PR_REG_UA_LOCK, reg->dlm_idx, i++);
		if (!scst_dlm_peer_holds_lock(ls, &ua->lksb, name))
			return false;
	}
	return true;
}

static bool scst_dlm_handoff_regs(struct scst_pr_dlm_data *pr_dlm)
{
	struct scst_device *dev = pr_dlm->dev;
	struct scst_dev_registrant *reg;
	dlm_lockspace_t *ls = pr_dlm->ls;
	bool safe = true;

	lockdep_assert_held(&pr_dlm->ls_mutex);
	if (pr_dlm->ua_pending)
		goto check_last;

	/* Finish notifying peers if the import acknowledged any UAs. */
	if (scst_dlm_refresh(pr_dlm, true))
		return false;

	scst_pr_read_lock(dev);
	list_for_each_entry(reg, &dev->dev_registrants_list, dev_registrants_list_entry) {
		if (!reg->lksb.lksb.sb_lkid)
			continue;
		/* A failed import can leave pins under the previous slot names. */
		if (pr_dlm->refresh_pending || !scst_dlm_reg_safe_to_drop(ls, reg)) {
			safe = false;
			break;
		}
	}
	scst_pr_read_unlock(dev);
	if (safe)
		return true;

check_last:
	/* Only the last node may discard the table without a handoff. */
	if (scst_dlm_last_node(pr_dlm))
		return true;

	/*
	 * A peer can join without changing the table or notifying us. If
	 * the scan fails, try the cached peers. The lock probes will force
	 * another scan if nobody has imported the missing records yet.
	 */
	scst_dlm_update_nodeids(pr_dlm);
	if (!pr_dlm->ua_pending)
		pr_dlm->reread_pending = !scst_trigger_reread_lvb(pr_dlm, ls);
	return false;
}

/*
 * A flushed worker can have queued another attempt. Take over any
 * pending release or reread before dropping the data lock.
 * Return with PR_LOCK and ls_mutex held for detachment.
 */
SCST_KUNIT_VISIBLE
void scst_dlm_lock_for_cleanup(struct scst_pr_dlm_data *pr_dlm, struct scst_lksb *pr_lksb)
{
	dlm_lockspace_t *ls = pr_dlm->ls;

	for (;;) {
		if (!scst_dlm_lock_pr(pr_dlm, pr_lksb)) {
			schedule_timeout_uninterruptible(HZ);
			continue;
		}
		if (scst_dlm_finish_release(pr_dlm, true) && scst_dlm_handoff_regs(pr_dlm))
			return;

		/* A conflicting writer may need PR_LOCK to detach. */
		mutex_unlock(&pr_dlm->ls_mutex);
		scst_dlm_remove_lock(ls, pr_lksb, PR_LOCK);
		schedule_timeout_uninterruptible(HZ / 10);
	}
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
		/* Peer updates can still queue a reread until we detach under PR_LOCK. */
		flush_delayed_work(&pr_dlm->release_work);
		scst_dlm_lock_for_cleanup(pr_dlm, &pr_lksb);
		scst_dlm_remove_locks(pr_dlm, ls);
		pr_dlm->ls = NULL;
		mutex_unlock(&pr_dlm->ls_mutex);
		scst_dlm_remove_lock(ls, &pr_lksb, PR_LOCK);

		if (pr_dlm->from_wq)
			cancel_work_sync(&pr_dlm->copy_from_dlm_work);
		if (pr_dlm->to_wq)
			cancel_work_sync(&pr_dlm->copy_to_dlm_work);
		if (pr_dlm->upd_wq) {
			cancel_delayed_work_sync(&pr_dlm->refresh_work);
			cancel_work_sync(&pr_dlm->lvb_upd_work);
			cancel_delayed_work_sync(&pr_dlm->release_work);
		}
		release_lockspace(ls, pr_dlm->cl_dev_id);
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
 * Move the UA to the sent list only after publishing its LVB. A failed
 * attempt leaves it on the caller's list for retry.
 */
static bool scst_dlm_pr_reg_send_rem_ua(struct scst_device *dev, dlm_lockspace_t *ls,
					struct scst_dev_registrant *reg, struct scst_dlm_rem_ua *ua)
{
	char reg_ua_name[32];
	struct dlm_ua_lvb *ua_lvb;

	TRACE_ENTRY();

	snprintf(reg_ua_name, sizeof(reg_ua_name), PR_REG_UA_LOCK, reg->dlm_idx,
		 reg->next_rem_ua_idx);

	/* Always create a new lock. */
	if (scst_dlm_lock_wait(ls, DLM_LOCK_NL, &ua->lksb, 0, reg_ua_name, NULL) < 0) {
		PRINT_ERROR("Failed to lock (NL) %s.%s", dev->virt_name, reg_ua_name);
		goto failed;
	}

	if (scst_dlm_lock_wait(ls, DLM_LOCK_PW, &ua->lksb,
			       DLM_LKF_VALBLK | DLM_LKF_CONVERT,
			       reg_ua_name, NULL) < 0) {
		PRINT_ERROR("Failed to lock %s.%s", dev->virt_name, reg_ua_name);
		goto failed;
	}

	ua_lvb = (void *)ua->lksb.lksb.sb_lvbptr;

	memset(ua->lvb, 0, sizeof(ua->lvb));
	ua_lvb->version = 1;
	ua_lvb->key = ua->key;
	ua_lvb->asc = ua->asc;
	ua_lvb->ascq = ua->ascq;

	if (scst_dlm_lock_wait(ls, DLM_LOCK_CR, &ua->lksb, DLM_LKF_CONVERT | DLM_LKF_VALBLK,
			       reg_ua_name, NULL) < 0) {
		PRINT_ERROR("Failed to publish %s.%s", dev->virt_name, reg_ua_name);
		goto failed;
	}
	reg->next_rem_ua_idx++;
	list_move_tail(&ua->rem_ua_list_entry, &reg->sent_rem_ua_list);
	TRACE_EXIT();
	return true;

failed:
	scst_dlm_rm_rem_ua_ls(ls, ua);
	TRACE_EXIT();
	return false;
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
 * scst_dlm_pr_reg_recv_rem_ua - receive a remotely generated UNIT ATTENTION for this registrant
 *
 * Read one slot for the current import. The caller owns the returned UA.
 */
static struct scst_dlm_rem_ua *scst_dlm_pr_reg_recv_rem_ua(struct scst_device *dev,
							   dlm_lockspace_t *ls,
							   int reg_idx, int index, bool keep)
{
	char reg_ua_name[32];
	struct scst_dlm_rem_ua *ua;
	struct dlm_ua_lvb *ua_lvb;
	int res;

	ua = scst_dlm_alloc_rem_ua();
	if (!ua)
		return NULL;

	ua_lvb = (void *)ua->lksb.lksb.sb_lvbptr;
	snprintf(reg_ua_name, sizeof(reg_ua_name), PR_REG_UA_LOCK, reg_idx, index);

	res = scst_dlm_lock_wait(ls, DLM_LOCK_PW, &ua->lksb,
				 DLM_LKF_VALBLK, reg_ua_name, NULL);
	if (res < 0) {
		PRINT_ERROR("locking %s.%s failed", dev->virt_name,
			    reg_ua_name);
		goto cancel;
	} else if (ua->lksb.lksb.sb_flags & DLM_SBF_VALNOTVALID) {
		PRINT_WARNING("%s.%s has an invalid lock value block",
			      dev->virt_name, reg_ua_name);
		goto unlock_cancel;
	} else if (ua_lvb->version != 1) {
		PRINT_ERROR("%s.%s.version = %d instead of 1",
			    dev->virt_name, reg_ua_name,
			    ua_lvb->version);
		goto unlock_cancel;
	}

	ua->key = ua_lvb->key;
	ua->asc = ua_lvb->asc;
	ua->ascq = ua_lvb->ascq;

	/* Keep remote payloads alive across sender detach and later imports. */
	if (keep)
		scst_dlm_downgrade(ls, &ua->lksb, reg_ua_name, false);
	else
		scst_dlm_rm_rem_ua_ls(ls, ua);

	return ua;

unlock_cancel:
	scst_dlm_rm_rem_ua_ls(ls, ua);

cancel:
	scst_dlm_free_rem_ua(ua);
	return NULL;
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
