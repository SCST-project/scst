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
	/* A local nexus is owed this UA even if a peer acquires a reservation. */
	bool for_login;
	/* One-based position in the slot being moved, for local send retries. */
	u16 move_idx;
	/* Original position carried by a peer's republished login copy. */
	u16 login_idx;

	struct scst_lksb lksb;
	char lvb[PR_DLM_LVB_LEN];

	/* Destination while staging a slot move before unregister. */
	struct scst_dev_registrant *move_to;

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
static void scst_dlm_post_ast(void *astarg);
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
							   const struct scst_dev_registrant *reg,
							   int index);
#ifndef SCST_KUNIT_ENABLED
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

static void scst_dlm_ast(void *astarg)
{
	struct scst_lksb *scst_lksb = astarg;

	complete(&scst_lksb->completion);
}

/*
 * scst_dlm_cancel - Synchronously cancel a pending dlm_lock() operation
 */
static int scst_dlm_cancel(dlm_lockspace_t *ls, struct scst_lksb *lksb,
			   int flags, const char *name)
{
	int res;

	res = dlm_unlock(ls, lksb->lksb.sb_lkid,
			 DLM_LKF_CANCEL | (flags & DLM_LKF_VALBLK),
			      &lksb->lksb, lksb);
	if (res < 0)
		goto out;
	res = wait_for_completion_timeout(&lksb->completion, 10 * HZ);

out:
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
	int res;

	SCST_KUNIT_REDIRECT(scst_dlm_lock_wait, ls, mode, lksb, flags, name, bast);
	init_completion(&lksb->completion);
	res = dlm_lock(ls, mode, &lksb->lksb, flags,
		       (void *)name, name ? strlen(name) : 0, 0,
			    scst_dlm_ast, lksb, bast);
	if (res < 0)
		goto out;
	res = wait_for_completion_timeout(&lksb->completion, 60 * HZ);
	if (res > 0)
		res = lksb->lksb.sb_status;
	else if (res == 0)
		res = -ETIMEDOUT;
	if (res < 0) {
		int res2 = scst_dlm_cancel(ls, lksb, flags, name);

		WARN(res2 < 0, "canceling lock %s / %08x failed: %d\n",
		     name ? : "?", lksb->lksb.sb_lkid, res2);
	}

out:
	return res;
}

/*
 * scst_dlm_force_unlock_and_drain - Destroy the lkb backing @lksb and wait
 * until the destroying CAST has been observed.
 *
 * After this returns, DLM no longer holds a reference to @lksb: no further
 * AST can fire for it, so the containing storage may be freed.
 *
 * DLM_LKF_FORCEUNLOCK guarantees that a destroying CAST with sb_status
 * -DLM_EUNLOCK will arrive even if an earlier operation is still in flight
 * or a peer is departing (recovery synthesizes the reply in that case via
 * dlm_recover_waiters_pre()). Other (non-destroying) CASTs that may have
 * been pending — e.g. a stale reply for a canceled convert — are logged
 * and the wait continues.
 *
 * The 60s watchdog logs progress but never returns early. The only
 * "hang forever" case is a permanently broken lockspace; md-cluster and
 * gfs2 accept the same constraint.
 */
static void scst_dlm_force_unlock_and_drain(dlm_lockspace_t *ls,
					    struct scst_lksb *lksb,
					    const char *name)
{
	unsigned long start = jiffies;
	u32 lkid = lksb->lksb.sb_lkid;
	int res;

	init_completion(&lksb->completion);
	res = dlm_unlock(ls, lkid, DLM_LKF_FORCEUNLOCK, &lksb->lksb, lksb);
	if (res < 0) {
		PRINT_ERROR("dlm_unlock(FORCEUNLOCK, lkid=%08x, name=%s) submission failed: %d",
			    lkid, name ? : "?", res);
		return;
	}

	while (true) {
		long wait = wait_for_completion_timeout(&lksb->completion, 60 * HZ);

		if (wait > 0) {
			int status = lksb->lksb.sb_status;

			if (status == -DLM_EUNLOCK)
				return;

			PRINT_WARNING("stale CAST (lkid=%08x name=%s status=%d %ums)",
				      lkid, name ? : "?", status,
				      jiffies_to_msecs(jiffies - start));
			continue;
		}

		PRINT_WARNING("draining FORCEUNLOCK (lkid=%08x name=%s, %ums)",
			      lkid, name ? : "?",
			      jiffies_to_msecs(jiffies - start));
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

/* Deliver to the selected mapping, or discard a partial read on error. */
static void scst_dlm_complete_uas(struct list_head *head, struct scst_tgt_dev *tgt_dev)
{
	struct scst_dlm_rem_ua *ua, *tmp;

	list_for_each_entry_safe(ua, tmp, head, rem_ua_list_entry) {
		if (tgt_dev)
			scst_pr_set_ua(tgt_dev, ua->key, ua->asc, ua->ascq);
		scst_dlm_pr_reg_release_rem_ua(ua);
	}
}

SCST_KUNIT_VISIBLE
void scst_dlm_clear_pending_uas(struct scst_dev_registrant *reg)
{
	scst_dlm_complete_uas(&reg->pending_rem_ua_list, NULL);
}

static void scst_dlm_drop_retry(struct scst_dev_registrant *reg, int key, int asc, int ascq)
{
	struct scst_dlm_rem_ua *ua, *next;

	list_for_each_entry_safe(ua, next, &reg->pending_rem_ua_list, rem_ua_list_entry)
		if (!ua->for_login && ua->key == key && ua->asc == asc && ua->ascq == ascq)
			scst_dlm_pr_reg_release_rem_ua(ua);
}

/* Only retire retries covered by the login's copy of the old queue. */
static void scst_dlm_ack_move(struct scst_dev_registrant *reg, u16 ack)
{
	struct scst_dlm_rem_ua *ua, *next;

	if (!ack)
		return;
	list_for_each_entry_safe(ua, next, &reg->pending_rem_ua_list, rem_ua_list_entry)
		if (!ua->for_login && ua->move_idx && ua->move_idx <= ack)
			scst_dlm_pr_reg_release_rem_ua(ua);
}

/* Moving a saved login copy again must not renumber its acknowledgment. */
static u16 scst_dlm_login_idx(const struct scst_dlm_rem_ua *ua)
{
	if (ua->login_idx)
		return ua->login_idx;
	return ua->for_login ? ua->move_idx : 0;
}

static bool scst_dlm_has_move_retry(const struct scst_dev_registrant *reg)
{
	const struct scst_dlm_rem_ua *ua;

	list_for_each_entry(ua, &reg->pending_rem_ua_list, rem_ua_list_entry)
		if (!ua->for_login && ua->move_idx)
			return true;
	return false;
}

/* A failed slot move can leave a republished login copy on the retry list. */
static u16 scst_dlm_login_ack(const struct scst_dev_registrant *reg)
{
	const struct scst_dlm_rem_ua *ua;
	u16 ack = 0;

	list_for_each_entry(ua, &reg->pending_rem_ua_list, rem_ua_list_entry)
		ack = max(ack, scst_dlm_login_idx(ua));
	return ack;
}

bool scst_dlm_has_login_uas(const struct scst_dev_registrant *reg)
{
	return reg->next_rem_ua_idx || scst_dlm_login_ack(reg);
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

/*
 * scst_mutex serializes LUN setup. Keep a private copy of the shared
 * queue until attachment, a slot move, removal or setup failure.
 */
void scst_pr_set_login_tgt_dev(struct scst_device *dev, struct scst_tgt_dev *tgt_dev)
{
	struct scst_pr_dlm_data *dlm = dev->pr_dlm;

	lockdep_assert_held(&scst_mutex);

	scst_pr_write_lock(dev);
	if (tgt_dev) {
		INIT_LIST_HEAD(&dlm->login_uas);
		if (tgt_dev->sess->transport_id)
			set_bit(SCST_TGT_DEV_PR_PENDING, &tgt_dev->tgt_dev_flags);
	} else {
		scst_dlm_complete_uas(&dlm->login_uas, NULL);
	}
	dlm->login_tgt_dev = tgt_dev;
	scst_pr_write_unlock(dev);
}

static struct scst_tgt_dev *scst_dlm_local_ua_target(struct scst_device *dev,
						     struct scst_dev_registrant *reg)
{
	struct scst_tgt_dev *login = dev->pr_dlm->login_tgt_dev;

	lockdep_assert_pr_write_lock_held(dev);
	if (reg->tgt_dev)
		return scst_pr_ua_tgt_dev(dev, reg);
	if (login && login->sess->tgt->rel_tgt_id == reg->rel_tgt_id &&
	    tid_equal(login->sess->transport_id, reg->transport_id))
		return login;
	return NULL;
}

/* DLM-specific registrant cleanup. */
static void scst_dlm_pr_rm_reg(struct scst_device *dev,
			       struct scst_dev_registrant *reg)
{
	struct scst_tgt_dev *tgt_dev;

	lockdep_assert_pr_write_lock_held(dev);
	if (dev->pr_dlm->reserve_issuer == reg)
		dev->pr_dlm->reserve_issuer = NULL;
	/* CLEAR or PREEMPT can remove the queue before login finishes. */
	tgt_dev = scst_dlm_local_ua_target(dev, reg);
	if (tgt_dev && test_bit(SCST_TGT_DEV_PR_PENDING, &tgt_dev->tgt_dev_flags)) {
		if (!reg->tgt_dev)
			scst_dlm_complete_uas(&dev->pr_dlm->login_uas, tgt_dev);
		scst_dlm_complete_uas(&reg->pending_rem_ua_list, tgt_dev);
	}
	scst_dlm_pr_rm_reg_ls(dev->pr_dlm->ls, reg, true);
}

/* Copy SPC-2 reservation state from the DLM LVB into @dev. */
static bool scst_copy_res_from_dlm(struct scst_device *dev, struct pr_lvb *lvb)
{
	struct scst_pr_dlm_data *const pr_dlm = dev->pr_dlm;
	bool modified_lvb = false;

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

static bool scst_dlm_valid_slot(const struct scst_lksb *slot,
				const struct scst_dev_registrant *reg)
{
	const struct pr_reg_lvb *lvb = (void *)reg->lvb;

	return !(slot->lksb.sb_flags & DLM_SBF_VALNOTVALID) && lvb->version == 1 &&
		lvb->key == reg->key && be16_to_cpu(lvb->rel_tgt_id) == reg->rel_tgt_id &&
		tid_equal(lvb->tid, reg->transport_id);
}

/* Read the whole queue before delivering, moving or acknowledging any part. */
static int scst_dlm_read_uas(struct scst_device *dev, dlm_lockspace_t *ls,
			     struct scst_dev_registrant *reg, struct list_head *received,
			     bool stage)
{
	const struct pr_reg_lvb *lvb = (void *)reg->lvb;
	int i;

	for (i = 0; i < be16_to_cpu(lvb->next_rem_ua_idx); i++) {
		struct scst_dlm_rem_ua *ua = scst_dlm_pr_reg_recv_rem_ua(dev, ls, reg, i);

		if (!ua)
			return -EIO;
		if (stage) {
			ua->move_to = reg;
			ua->move_idx = i + 1;
		}
		list_add_tail(&ua->rem_ua_list_entry, received);
	}
	return 0;
}

/*
 * A peer can remove the slot before login can acknowledge it. Save the
 * last complete read for that case without consuming or republishing it.
 */
static void scst_dlm_stage_login_uas(struct scst_device *dev, dlm_lockspace_t *ls,
				     struct scst_dev_registrant *reg)
{
	struct list_head *saved = &dev->pr_dlm->login_uas;
	LIST_HEAD(received);

	if (scst_dlm_read_uas(dev, ls, reg, &received, true)) {
		scst_dlm_complete_uas(&received, NULL);
		return;
	}
	scst_dlm_complete_uas(saved, NULL);
	list_splice_init(&received, saved);
}

static int scst_dlm_receive_uas(struct scst_device *dev, dlm_lockspace_t *ls,
				struct scst_dev_registrant *reg, struct list_head *received,
				u16 saved)
{
	struct pr_reg_lvb *lvb = (void *)reg->lvb;
	struct scst_dlm_rem_ua *ua;
	int res;

	res = scst_dlm_read_uas(dev, ls, reg, received, false);
	if (res)
		return res;

	/* A detached nexus can have republished its saved copy between logins. */
	list_for_each_entry(ua, received, rem_ua_list_entry) {
		saved = max(saved, ua->login_idx);
		ua->login_idx = 0;
	}
	if (saved > be16_to_cpu(lvb->move_ack))
		lvb->move_ack = cpu_to_be16(saved);
	reg->next_rem_ua_idx = 0;
	lvb->next_rem_ua_idx = 0;
	return 0;
}

static struct scst_dlm_rem_ua *scst_dlm_find_ua(const struct list_head *head,
						int key, int asc, int ascq)
{
	struct scst_dlm_rem_ua *ua;

	list_for_each_entry(ua, head, rem_ua_list_entry)
		if (ua->key == key && ua->asc == asc && ua->ascq == ascq)
			return ua;
	return NULL;
}

/* Keep UAs owed to a local login until the nexus can take them. */
static void scst_dlm_keep_uas(struct scst_dev_registrant *reg, struct list_head *received,
			      bool prepend)
{
	struct scst_dlm_rem_ua *ua, *next;

	list_for_each_entry_safe(ua, next, received, rem_ua_list_entry) {
		struct scst_dlm_rem_ua *pending;

		ua->move_to = NULL;
		ua->for_login = true;
		pending = scst_dlm_find_ua(&reg->pending_rem_ua_list, ua->key, ua->asc, ua->ascq);
		if (!pending)
			continue;
		if (prepend) {
			scst_dlm_pr_reg_release_rem_ua(pending);
		} else {
			/* Keep the earlier position even when it was a send retry. */
			pending->for_login = true;
			scst_dlm_pr_reg_release_rem_ua(ua);
		}
	}
	/* The initial queue predates private retries. Later imports follow them. */
	if (prepend)
		list_splice_init(received, &reg->pending_rem_ua_list);
	else
		list_splice_tail_init(received, &reg->pending_rem_ua_list);
}

/*
 * Update local PR and registrant information from the content of the DLM LVB's.
 * Caller must hold PR_DATA_LOCK in PW mode.
 *
 * Returns -EINVAL if and only if an invalid lock value block has been
 * encountered.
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

	*modified_lvb = scst_copy_res_from_dlm(dev, lvb);

	scst_pr_write_lock(dev);

	dev->pr_aptpl = lvb->pr_aptpl;
	dev->pr_generation = be32_to_cpu(lvb->pr_generation);
	dev->pr_is_set = lvb->pr_is_set;
	dev->pr_type = lvb->pr_type;
	dev->pr_scope = lvb->pr_scope;
	dev->pr_holder = NULL;
	pr_dlm->reserve_issuer = NULL;

	/* Keep the old slot until we know whether its UA locks still apply. */
	list_for_each_entry(reg, &dev->dev_registrants_list,
			    dev_registrants_list_entry)
		scst_dlm_remove_lock(ls, &reg->lksb, NULL);

	for (i = 0; i < nr_registrants; i++) {
		struct pr_reg_lvb *reg_lvb;
		u16 rel_tgt_id;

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
		/* REGISTER AND MOVE can rekey the same nexus with its queue in flight. */
		if (reg)
			reg->key = reg_lvb->key;
		else
			reg = scst_pr_add_registrant(dev, reg_lvb->tid,
						     rel_tgt_id, reg_lvb->key,
						     false);
		if (reg) {
			u16 count = be16_to_cpu(reg_lvb->next_rem_ua_idx);

			if (reg->dlm_idx != i) {
				/*
				 * A failed send can leave only a prefix in the new slot.
				 * Keep the old login copy before staging its replacement.
				 * Draining the slot coalesces any repeated UAs.
				 */
				if (!reg->tgt_dev && reg->next_rem_ua_idx > count &&
				    scst_dlm_local_ua_target(dev, reg))
					scst_dlm_keep_uas(reg, &pr_dlm->login_uas, true);
				scst_dlm_clear_sent_uas(ls, reg);
			}
			scst_dlm_ack_move(reg, be16_to_cpu(reg_lvb->move_ack));
			scst_dlm_pr_rm_reg_ls(ls, reg, false);
			reg->lksb.lksb.sb_lkid = reg_lksb[i].lksb.sb_lkid;
			reg->dlm_idx = i;
			reg->registered_by_nodeid = be32_to_cpu(reg_lvb->registered_by_nodeid);
			reg->next_rem_ua_idx = count;
			memcpy(reg->lvb, reg_lvb, sizeof(reg->lvb));
		} else {
			char reg_name[32];

			snprintf(reg_name, sizeof(reg_name), PR_REG_LOCK, i);
			PRINT_ERROR("pr_add_registrant %s.%s failed\n",
				    dev->virt_name, reg_name);
			scst_dlm_remove_lock(ls, &reg_lksb[i], reg_name);
			continue;
		}

		/* REGISTER AND MOVE can make a nexus the holder without a RESERVE. */
		if (lvb->pr_is_set && !scst_pr_is_all_reg(lvb->pr_type) && reg_lvb->is_holder)
			dev->pr_holder = reg;
		if (lvb->pr_is_set && be32_to_cpu(lvb->reserve_issuer) == i + 1) {
			pr_dlm->reserve_issuer = reg;
			scst_dlm_drop_retry(reg, SCST_LOAD_SENSE(scst_sense_reservation_released));
		}

		/*
		 * ALL_TG_PT can name the creator even after the nexus connects
		 * on another node. Only the node with the nexus may acknowledge
		 * the queue, regardless of which peer reads the LVB first.
		 */
		if (unlikely(reg->next_rem_ua_idx && reg->tgt_dev)) {
			struct scst_tgt_dev *tgt_dev = scst_pr_ua_tgt_dev(dev, reg);
			LIST_HEAD(received);
			int rc = scst_dlm_receive_uas(dev, ls, reg, &received, 0);

			if (!rc && test_bit(SCST_TGT_DEV_PR_PENDING, &tgt_dev->tgt_dev_flags))
				scst_dlm_keep_uas(reg, &received, false);
			else
				scst_dlm_complete_uas(&received, rc ? NULL : tgt_dev);
			if (!rc)
				*modified_lvb = true;
		} else if (!reg->tgt_dev && scst_dlm_local_ua_target(dev, reg)) {
			scst_dlm_stage_login_uas(dev, ls, reg);
		}

		if (!reg->next_rem_ua_idx)
			scst_dlm_clear_sent_uas(ls, reg);

		scst_dlm_lock_wait(ls, DLM_LOCK_CR, &reg->lksb,
				   DLM_LKF_CONVERT | DLM_LKF_VALBLK, NULL,
				   NULL);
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
	spin_unlock_bh(&dev->dev_lock);
}

/*
 * The UA lock names include the slot number. Read the old slot before
 * dropping any locks, even when another node published the UAs. The
 * shared count may already reflect an acknowledgment we have not seen.
 */
static int scst_dlm_stage_uas(struct scst_device *dev, struct scst_dev_registrant *reg,
			      struct list_head *staged)
{
	dlm_lockspace_t *ls = dev->pr_dlm->ls;
	struct scst_lksb slot = {};
	char name[32];
	int res;

	snprintf(name, sizeof(name), PR_REG_LOCK, reg->dlm_idx);
	slot.lksb.sb_lvbptr = reg->lvb;
	res = scst_dlm_lock_wait(ls, DLM_LOCK_PR, &slot, DLM_LKF_VALBLK, name, NULL);
	if (res >= 0) {
		if (scst_dlm_valid_slot(&slot, reg)) {
			const struct pr_reg_lvb *lvb = (void *)reg->lvb;

			scst_dlm_ack_move(reg, be16_to_cpu(lvb->move_ack));
			res = scst_dlm_read_uas(dev, ls, reg, staged, true);
		} else {
			res = -EIO;
		}
	}
	scst_dlm_remove_lock(ls, &slot, name);
	return res;
}

static bool scst_dlm_is_victim(const struct list_head *victims,
			       const struct scst_dev_registrant *reg)
{
	const struct scst_dev_registrant *victim;

	list_for_each_entry(victim, victims, aux_list_entry)
		if (victim == reg)
			return true;
	return false;
}

/*
 * PR_LOCK keeps the slot map stable until publication. Stage only surviving
 * registrations outside the compacted range. A reservation transfer can
 * keep the issuer even when its key matched the PREEMPT list.
 */
int scst_dlm_prepare_removal(struct scst_device *dev, const struct list_head *victims,
			     const struct scst_dev_registrant *keep)
{
	struct scst_dev_registrant *reg;
	struct scst_dlm_rem_ua *ua, *next;
	LIST_HEAD(staged);
	int survivors;

	lockdep_assert_pr_write_lock_held(dev);
	survivors = scst_pr_num_regs(dev);
	list_for_each_entry(reg, victims, aux_list_entry)
		if (reg != keep)
			survivors--;

	list_for_each_entry(reg, &dev->dev_registrants_list, dev_registrants_list_entry) {
		if (reg->dlm_idx < survivors ||
		    (!reg->next_rem_ua_idx && !scst_dlm_has_move_retry(reg)) ||
		    (reg != keep && scst_dlm_is_victim(victims, reg)))
			continue;
		if (scst_dlm_stage_uas(dev, reg, &staged))
			goto failed;
	}

	/* Prepend in reverse order so older UAs stay ahead of new ones. */
	list_for_each_entry_safe_reverse(ua, next, &staged, rem_ua_list_entry) {
		list_move(&ua->rem_ua_list_entry, &ua->move_to->pending_rem_ua_list);
		ua->move_to = NULL;
	}
	return 0;

failed:
	list_for_each_entry_safe(ua, next, &staged, rem_ua_list_entry)
		scst_dlm_pr_reg_release_rem_ua(ua);
	return -EIO;
}

/*
 * Update PR and registrant information in the DLM LVB's. Caller must hold
 * PR_DATA_LOCK in PW mode.
 */
SCST_KUNIT_VISIBLE
void scst_copy_to_dlm(struct scst_device *dev, dlm_lockspace_t *ls)
{
	struct scst_pr_dlm_data *const pr_dlm = dev->pr_dlm;
	struct pr_lvb *lvb = (void *)pr_dlm->lvb;
	struct pr_reg_lvb *reg_lvb;
	struct scst_dev_registrant *reg;
	struct scst_dlm_rem_ua *ua, *next;
	char reg_name[32];
	u32 nr_registrants, tid_size;

	lockdep_assert_held(&pr_dlm->ls_mutex);

	scst_copy_res_to_dlm(dev, lvb);

	scst_pr_write_lock(dev);

	nr_registrants = scst_pr_num_regs(dev);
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

			snprintf(reg_name, sizeof(reg_name), PR_REG_LOCK, i);
			if (scst_dlm_lock_wait(ls, DLM_LOCK_NL,
					       &reg->lksb, 0, reg_name, NULL)
			    >= 0) {
				reg->dlm_idx = i;
				/* A peer may have registered our nexus with ALL_TG_PT. */
				if (reg->tgt_dev || !reg->registered_by_nodeid)
					reg->registered_by_nodeid = pr_dlm->local_nodeid;
				reg->next_rem_ua_idx = 0;
			}
		}
	}

	/*
	 * Publish the RESERVE issuer with the reservation after slot assignment.
	 * A stale per-slot flag must not cancel an unrelated release retry.
	 */
	lvb->reserve_issuer = 0;
	list_for_each_entry(reg, &dev->dev_registrants_list,
			    dev_registrants_list_entry) {
		if (WARN_ON(!reg->lksb.lksb.sb_lkid))
			continue;
		if (reg == pr_dlm->reserve_issuer)
			lvb->reserve_issuer = cpu_to_be32(reg->dlm_idx + 1);
		snprintf(reg_name, sizeof(reg_name), PR_REG_LOCK, reg->dlm_idx);
		if (scst_dlm_lock_wait(ls, DLM_LOCK_PW, &reg->lksb,
				       DLM_LKF_VALBLK | DLM_LKF_CONVERT,
				       reg_name, NULL) >= 0) {
			__be16 move_ack = 0;

			reg_lvb = (void *)reg->lksb.lksb.sb_lvbptr;
			/* The peer may have acknowledged before our reread work ran. */
			if (scst_dlm_valid_slot(&reg->lksb, reg)) {
				move_ack = reg_lvb->move_ack;
				scst_dlm_ack_move(reg, be16_to_cpu(move_ack));
			}
			if (!(reg->lksb.lksb.sb_flags & DLM_SBF_VALNOTVALID) &&
			    reg_lvb->version == 1 && !reg_lvb->next_rem_ua_idx)
				reg->next_rem_ua_idx = 0;
			memset(reg->lvb, 0, sizeof(reg->lvb));
			reg_lvb->move_ack = move_ack;
			reg_lvb->key = reg->key;
			reg_lvb->rel_tgt_id = cpu_to_be16(reg->rel_tgt_id);
			reg_lvb->version = 1;
			reg_lvb->is_holder = dev->pr_holder == reg;
			reg_lvb->registered_by_nodeid = cpu_to_be32(reg->registered_by_nodeid);
			reg_lvb->next_rem_ua_idx = cpu_to_be16(reg->next_rem_ua_idx);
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

			/*
			 * If the destination has consumed all the UAs, then
			 * remove any that we sent and recorded.
			 */
			if (reg->next_rem_ua_idx == 0)
				scst_dlm_clear_sent_uas(ls, reg);

			/* A send can move or free the entry. Retry failures in order. */
			list_for_each_entry_safe(ua, next, &reg->pending_rem_ua_list,
						 rem_ua_list_entry) {
				if (scst_dlm_local_ua_target(dev, reg))
					break;
				if (!scst_dlm_pr_reg_send_rem_ua(dev, ls, reg, ua))
					break;
			}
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
	struct scst_lksb lksb;
	int i, res;
	char lock_name[32];

	memset(&lksb, 0, sizeof(lksb));
	for (i = 0; i < pr_dlm->participants; i++) {
		if (pr_dlm->nodeid[i] == pr_dlm->local_nodeid)
			continue;
		/* Preserve the signed node-ID representation in existing lock names. */
		snprintf(lock_name, sizeof(lock_name), fmt, (int)pr_dlm->nodeid[i]);
		lksb.lksb.sb_lkid = 0;
		res = scst_dlm_lock_wait(ls, DLM_LOCK_PR, &lksb, 0,
					 lock_name, NULL);
		if (res < 0)
			PRINT_WARNING("Locking %s.%s failed (%d)",
				      pr_dlm->dev->virt_name, lock_name, res);
		if (!lksb.lksb.sb_lkid)
			continue;
		scst_dlm_remove_lock(ls, &lksb, lock_name);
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
}

/*
 * Use a separate lock so a failed acknowledgment cannot leave the
 * long-lived registration lock in PW mode. PR_LOCK excludes slot moves.
 * Return positive on acknowledgment or a negative error on failure.
 */
static int scst_dlm_drain_slot(struct scst_device *dev, dlm_lockspace_t *ls,
			       struct scst_dev_registrant *reg)
{
	struct pr_reg_lvb *lvb = (void *)reg->lvb;
	struct scst_lksb slot = {};
	LIST_HEAD(received);
	char name[32];
	u16 count = 0, saved = scst_dlm_login_ack(reg);
	__be16 old_ack;
	int res;

	lockdep_assert_pr_write_lock_held(dev);
	if (!ls)
		return -ENOTCONN;

	snprintf(name, sizeof(name), PR_REG_LOCK, reg->dlm_idx);
	slot.lksb.sb_lvbptr = reg->lvb;
	res = scst_dlm_lock_wait(ls, DLM_LOCK_PW, &slot, DLM_LKF_VALBLK, name, NULL);
	if (res < 0)
		goto out;
	res = -EIO;
	if (!scst_dlm_valid_slot(&slot, reg))
		goto out;

	count = be16_to_cpu(lvb->next_rem_ua_idx);
	reg->next_rem_ua_idx = count;
	old_ack = lvb->move_ack;
	res = scst_dlm_receive_uas(dev, ls, reg, &received, saved);
	if (res)
		goto out;

	res = scst_dlm_lock_wait(ls, DLM_LOCK_CR, &slot, DLM_LKF_VALBLK | DLM_LKF_CONVERT,
				 NULL, NULL);
	if (res < 0) {
		reg->next_rem_ua_idx = count;
		lvb->next_rem_ua_idx = cpu_to_be16(count);
		lvb->move_ack = old_ack;
		goto out;
	}
	if (saved) {
		struct scst_dlm_rem_ua *ua;

		/* A peer can echo our acknowledgment before the last LUN attaches. */
		list_for_each_entry(ua, &reg->pending_rem_ua_list, rem_ua_list_entry) {
			if (!scst_dlm_login_idx(ua))
				continue;
			ua->for_login = true;
			ua->move_idx = 0;
			ua->login_idx = 0;
		}
	}
	scst_dlm_clear_sent_uas(ls, reg);
out:
	if (!res)
		scst_dlm_keep_uas(reg, &received, true);
	else
		scst_dlm_complete_uas(&received, NULL);
	scst_dlm_remove_lock(ls, &slot, name);
	return res ? res : (count || saved);
}

/*
 * The command passed the local UA check before taking PR_LOCK. Retry a
 * failed peer read here and let the next command see any queued UA before
 * granting a new reservation. The normal PR write unlock notifies peers.
 */
bool scst_dlm_reserve_ready(struct scst_tgt_dev *tgt_dev)
{
	struct scst_device *dev = tgt_dev->dev;
	struct scst_dev_registrant *reg = tgt_dev->registrant;
	struct scst_tgt_dev *dst;

	lockdep_assert_pr_write_lock_held(dev);
	/* A live session can find the LUN before login commits its UA queue. */
	dst = scst_pr_ua_tgt_dev(dev, reg);
	if (!dst || test_bit(SCST_TGT_DEV_PR_PENDING, &dst->tgt_dev_flags))
		return false;

	if (reg->next_rem_ua_idx && scst_dlm_drain_slot(dev, dev->pr_dlm->ls, reg) < 0)
		return false;

	scst_dlm_complete_uas(&reg->pending_rem_ua_list, dst);
	return !test_bit(SCST_TGT_DEV_UA_PENDING, &dst->tgt_dev_flags) &&
		!test_bit(SCST_TGT_DEV_UA_PENDING, &tgt_dev->tgt_dev_flags);
}

/* Called under scst_mutex before the new nexus accepts commands. */
int scst_dlm_login_uas(struct scst_tgt_dev *tgt_dev)
{
	struct scst_device *dev = tgt_dev->dev;
	struct scst_pr_dlm_data *dlm = dev->pr_dlm;
	dlm_lockspace_t *ls = dlm->ls;
	struct scst_lksb lock = {};
	struct scst_dev_registrant *reg;
	int res;

	/* Let the peer update workers run while waiting for PR_LOCK. */
	res = 0;
	if (ls) {
		res = scst_dlm_lock_wait(ls, DLM_LOCK_EX, &lock, 0, PR_LOCK, NULL);
		if (res < 0)
			goto out;
	}

	mutex_lock(&dlm->ls_mutex);
	scst_pr_write_lock(dev);
	/* A peer may have moved or removed the registration in the meantime. */
	reg = scst_pr_find_reg(dev, tgt_dev->sess->transport_id, tgt_dev->sess->tgt->rel_tgt_id);
	if (!reg || reg->tgt_dev)
		goto unlock;

	tgt_dev->registrant = reg;
	reg->tgt_dev = tgt_dev;
	if (scst_dlm_has_login_uas(reg))
		res = scst_dlm_drain_slot(dev, ls, reg);
	if (res < 0) {
		tgt_dev->registrant = NULL;
		reg->tgt_dev = NULL;
	}
unlock:
	scst_pr_write_unlock(dev);
	if (res > 0) {
		scst_trigger_reread_lvb(dlm, ls);
		res = 0;
	}
	mutex_unlock(&dlm->ls_mutex);
out:
	if (ls)
		scst_dlm_remove_lock(ls, &lock, PR_LOCK);
	return res;
}

/* Finish both received UAs and private retries before accepting commands. */
void scst_dlm_finish_login(struct scst_tgt_dev *tgt_dev)
{
	struct scst_device *dev = tgt_dev->dev;
	struct scst_dev_registrant *reg;

	scst_pr_write_lock(dev);
	clear_bit(SCST_TGT_DEV_PR_PENDING, &tgt_dev->tgt_dev_flags);
	reg = tgt_dev->registrant;
	/* A replaced mapping keeps the registration for its in-flight commands. */
	if (!reg)
		reg = scst_pr_find_reg(dev, tgt_dev->sess->transport_id,
				       tgt_dev->sess->tgt->rel_tgt_id);
	if (reg && scst_pr_ua_tgt_dev(dev, reg) == tgt_dev)
		scst_dlm_complete_uas(&reg->pending_rem_ua_list, tgt_dev);
	scst_pr_write_unlock(dev);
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
	if (res == 0)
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
	case 1:
		res = scst_copy_from_dlm(dev, ls, &modified_lvb);
		break;
	default:
		PRINT_ERROR("%s: Wrong PR LVB version %d", dev->virt_name,
			    lvb->version);
		goto release_lockspace;
	}

	scst_dlm_lock_wait(ls, DLM_LOCK_CR, &pr_dlm->data_lksb,
			   DLM_LKF_CONVERT | DLM_LKF_VALBLK, PR_DATA_LOCK,
			   NULL);

	if (res == -EINVAL)
		scst_trigger_lvb_update(pr_dlm, ls);
	else if (modified_lvb)
		scst_trigger_reread_lvb(pr_dlm, ls);

	scst_dlm_remove_lock(ls, &pr_lksb, PR_LOCK);

	/*
	 * Only store the lockspace pointer in pr_dlm->ls after the lockspace
	 * has been fully initialized. Storing it earlier would create a risk
	 * that a concurrent get_lockspace() call returns a pointer to the
	 * lockspace that is under creation.
	 */
	pr_dlm->ls = ls;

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
	cancel_work_sync(&pr_dlm->copy_to_dlm_work);
	cancel_work_sync(&pr_dlm->lvb_upd_work);
	cancel_work_sync(&pr_dlm->reread_lvb_work);

	release_lockspace(ls, pr_dlm->cl_dev_id);
	goto out_unlock_ls_cr;
}

static bool scst_dlm_pr_is_set(struct scst_device *dev)
{
	get_lockspace(dev);
	return dev->pr_is_set;
}

static void scst_dlm_pr_write_lock(struct scst_device *dev,
				   struct scst_lksb *pr_lksb)
{
	struct scst_pr_dlm_data *const pr_dlm = dev->pr_dlm;
	dlm_lockspace_t *ls;

	memset(pr_lksb, 0, sizeof(*pr_lksb));

	ls = get_lockspace(dev);
	if (!ls)
		goto out;

	scst_dlm_lock_wait(ls, DLM_LOCK_EX, pr_lksb, 0, PR_LOCK, NULL);
	if (pr_lksb->lksb.sb_lkid) {
		scst_pr_toggle_lock(pr_dlm, ls, PR_POST_UPDATE_LOCK);
		scst_pr_toggle_lock(pr_dlm, ls, PR_PRE_UPDATE_LOCK);
		scst_dlm_lock_wait(ls, DLM_LOCK_PW,
				   &pr_dlm->data_lksb,
				   DLM_LKF_CONVERT | DLM_LKF_VALBLK,
				   PR_DATA_LOCK, NULL);
	}

out:
	/*
	 * Note: invoking scst_copy_from_dlm(dev) here is not necessary
	 * because that function is already invoked after joining the
	 * lockspace and from inside post_bast().
	 */
	scst_pr_write_lock(dev);
}

static void scst_dlm_pr_write_unlock(struct scst_device *dev,
				     struct scst_lksb *pr_lksb)
{
	struct scst_pr_dlm_data *const pr_dlm = dev->pr_dlm;
	dlm_lockspace_t *ls = pr_dlm->ls;

	scst_pr_write_unlock(dev);

	if (!pr_lksb->lksb.sb_lkid)
		return;

	scst_copy_to_dlm(dev, ls);
	scst_dlm_lock_wait(ls, DLM_LOCK_CR, &pr_dlm->data_lksb,
			   DLM_LKF_CONVERT | DLM_LKF_VALBLK, PR_DATA_LOCK,
			   NULL);
	scst_pr_toggle_lock(pr_dlm, ls, PR_POST_UPDATE_LOCK);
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
	struct scst_pr_dlm_data *const pr_dlm = dev->pr_dlm;
	dlm_lockspace_t *ls;

	WARN_ON_ONCE(in_hardirq() || irqs_disabled());
	memset(pr_lksb, 0, sizeof(*pr_lksb));
	ls = get_lockspace(dev);
	if (!ls)
		goto out;

	scst_dlm_lock_wait(ls, DLM_LOCK_EX, pr_lksb, 0, PR_LOCK, NULL);
	if (pr_lksb->lksb.sb_lkid) {
		scst_dlm_lock_wait(ls, DLM_LOCK_PW, &pr_dlm->data_lksb,
				   DLM_LKF_CONVERT | DLM_LKF_VALBLK,
				   PR_DATA_LOCK, NULL);
	}

out:
	spin_lock_bh(&dev->dev_lock);
}

static void scst_dlm_res_unlock(struct scst_device *dev,
				struct scst_lksb *pr_lksb)
	__releases(&dev->dev_lock)
{
	struct scst_pr_dlm_data *const pr_dlm = dev->pr_dlm;
	dlm_lockspace_t *ls = pr_dlm->ls;
	struct pr_lvb *lvb = (void *)pr_dlm->lvb;
	bool update_lvb;

	spin_unlock_bh(&dev->dev_lock);

	if (!pr_lksb->lksb.sb_lkid)
		return;

	update_lvb = (be32_to_cpu(lvb->reserved_by_nodeid) !=
		      pr_dlm->reserved_by_nodeid);

	if (update_lvb)
		scst_copy_to_dlm(dev, ls);
	scst_dlm_lock_wait(ls, DLM_LOCK_CR, &pr_dlm->data_lksb,
			   DLM_LKF_CONVERT | DLM_LKF_VALBLK, PR_DATA_LOCK,
			   NULL);
	if (update_lvb) {
		scst_pr_toggle_lock(pr_dlm, ls, PR_PRE_UPDATE_LOCK);
		scst_pr_toggle_lock(pr_dlm, ls, PR_POST_UPDATE_LOCK);
	}
	scst_dlm_remove_lock(ls, pr_lksb, PR_LOCK);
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
	scst_dlm_lock_wait(ls, DLM_LOCK_EX, &pr_dlm->pre_join_lksb,
			   DLM_LKF_CONVERT, NULL, scst_dlm_pre_bast);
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
	scst_dlm_lock_wait(ls, DLM_LOCK_CR, &pr_dlm->data_lksb,
			   DLM_LKF_CONVERT | DLM_LKF_VALBLK, PR_DATA_LOCK,
			   NULL);

unlock_pr:
	dlm_lock(ls, DLM_LOCK_NL, &pr_dlm->post_join_lksb.lksb,
		 DLM_LKF_CONVERT, NULL, 0, 0, scst_dlm_post_ast,
		      &pr_dlm->post_join_lksb, scst_dlm_post_bast);

	PRINT_INFO("Finished copying PR state to the DLM");

	scst_dlm_update_nodeids(pr_dlm);

	scst_pr_toggle_lock(pr_dlm, ls, PR_POST_UPDATE_LOCK);
	scst_pr_toggle_lock(pr_dlm, ls, PR_PRE_UPDATE_LOCK);
	scst_pr_toggle_lock(pr_dlm, ls, PR_POST_UPDATE_LOCK);

unlock_ls:
	mutex_unlock(&pr_dlm->ls_mutex);

	PRINT_INFO("Finished notifying other nodes about the new PR state");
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
static void scst_copy_from_dlm_work(struct work_struct *work)
{
	struct scst_pr_dlm_data *pr_dlm = container_of(work,
				struct scst_pr_dlm_data, copy_from_dlm_work);
	struct scst_device *dev = pr_dlm->dev;
	dlm_lockspace_t *ls;
	int res = -ENOENT;
	bool modified_lvb = false;

	mutex_lock(&pr_dlm->ls_mutex);
	ls = pr_dlm->ls;
	if (!ls)
		goto unlock_ls;
	scst_dlm_lock_wait(ls, DLM_LOCK_EX, &pr_dlm->pre_upd_lksb,
			   DLM_LKF_CONVERT, NULL, scst_dlm_pre_bast);
	res = scst_dlm_lock_wait(ls, DLM_LOCK_PW, &pr_dlm->data_lksb,
				 DLM_LKF_CONVERT | DLM_LKF_VALBLK, PR_DATA_LOCK,
				 NULL);
	if (res < 0) {
		PRINT_WARNING("dlm_lock(%s.%s) returned %d", dev->virt_name,
			      PR_DATA_LOCK, res);
		goto unlock_pr;
	}
	if (pr_dlm->data_lksb.lksb.sb_flags & DLM_SBF_VALNOTVALID) {
		PRINT_WARNING("%s.%s has an invalid lock value block",
			      dev->virt_name, PR_DATA_LOCK);
		res = -EINVAL;
		goto unlock_pr;
	}
	res = scst_copy_from_dlm(dev, ls, &modified_lvb);
	scst_dlm_lock_wait(ls, DLM_LOCK_CR, &pr_dlm->data_lksb,
			   DLM_LKF_CONVERT | DLM_LKF_VALBLK, PR_DATA_LOCK,
			   NULL);

unlock_pr:
	dlm_lock(ls, DLM_LOCK_NL, &pr_dlm->post_upd_lksb.lksb,
		 DLM_LKF_CONVERT, NULL, 0, 0, scst_dlm_post_ast,
		      &pr_dlm->post_upd_lksb, scst_dlm_post_bast);

	scst_dlm_update_nodeids(pr_dlm);

unlock_ls:
	mutex_unlock(&pr_dlm->ls_mutex);

	if (res == -EINVAL)
		queue_work(pr_dlm->upd_wq, &pr_dlm->lvb_upd_work);
	else if (modified_lvb)
		queue_work(pr_dlm->upd_wq, &pr_dlm->reread_lvb_work);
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
	struct scst_lksb lksb = {};
	dlm_lockspace_t *ls;
	int res;

	mutex_lock(&pr_dlm->ls_mutex);
	ls = pr_dlm->ls;
	mutex_unlock(&pr_dlm->ls_mutex);
	if (!ls)
		return;

	res = scst_dlm_lock_wait(ls, DLM_LOCK_EX, &lksb, 0, PR_LOCK, NULL);
	if (res >= 0) {
		mutex_lock(&pr_dlm->ls_mutex);
		if (pr_dlm->ls == ls) {
			if (reread)
				scst_trigger_reread_lvb(pr_dlm, ls);
			else
				scst_trigger_lvb_update(pr_dlm, ls);
		}
		mutex_unlock(&pr_dlm->ls_mutex);
	}
	scst_dlm_remove_lock(ls, &lksb, PR_LOCK);
}

/* Tell other nodes to refresh their local state from the lock value blocks. */
SCST_KUNIT_VISIBLE
void scst_reread_lvb_work(struct work_struct *work)
{
	struct scst_pr_dlm_data *pr_dlm = container_of(work,
				struct scst_pr_dlm_data, reread_lvb_work);

	scst_dlm_notify_peers(pr_dlm, true);
}

/* Tell other nodes to update the DLM lock value blocks. */
static void scst_lvb_upd_work(struct work_struct *work)
{
	struct scst_pr_dlm_data *pr_dlm = container_of(work,
				struct scst_pr_dlm_data, lvb_upd_work);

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
	mutex_init(&pr_dlm->ls_cr_mutex);
	mutex_init(&pr_dlm->ls_mutex);
	pr_dlm->data_lksb.lksb.sb_lvbptr = pr_dlm->lvb;
	INIT_WORK(&pr_dlm->pre_join_work, scst_pre_join_work);
	INIT_WORK(&pr_dlm->pre_upd_work, scst_pre_upd_work);
	INIT_WORK(&pr_dlm->copy_from_dlm_work, scst_copy_from_dlm_work);
	INIT_WORK(&pr_dlm->copy_to_dlm_work, scst_copy_to_dlm_work);
	INIT_WORK(&pr_dlm->lvb_upd_work, scst_lvb_upd_work);
	INIT_WORK(&pr_dlm->reread_lvb_work, scst_reread_lvb_work);
	pr_dlm->latest_lscr_attempt = jiffies - 100 * HZ;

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
		memset(&pr_lksb, 0, sizeof(pr_lksb));

		scst_dlm_lock_wait(ls, DLM_LOCK_EX, &pr_lksb, 0, PR_LOCK, NULL);
		mutex_lock(&pr_dlm->ls_mutex);
		scst_dlm_remove_locks(pr_dlm, ls);
		pr_dlm->ls = NULL;
		mutex_unlock(&pr_dlm->ls_mutex);
		scst_dlm_remove_lock(ls, &pr_lksb, PR_LOCK);

		if (pr_dlm->from_wq)
			cancel_work_sync(&pr_dlm->copy_from_dlm_work);
		if (pr_dlm->to_wq)
			cancel_work_sync(&pr_dlm->copy_to_dlm_work);
		if (pr_dlm->upd_wq) {
			cancel_work_sync(&pr_dlm->lvb_upd_work);
			cancel_work_sync(&pr_dlm->reread_lvb_work);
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
	struct scst_dlm_rem_ua *ua;
	bool for_login;

	TRACE_ENTRY();
	lockdep_assert_pr_write_lock_held(dev);

	/* An earlier publication may have failed before reaching this UA. */
	for_login = !!scst_dlm_local_ua_target(dev, reg);
	ua = scst_dlm_find_ua(&reg->pending_rem_ua_list, key, asc, ascq);
	if (ua) {
		if (for_login)
			ua->for_login = true;
		/* A previous move acknowledgment cannot cover a fresh event. */
		if (!ua->for_login)
			ua->move_idx = 0;
		goto out;
	}

	ua = scst_dlm_alloc_rem_ua();
	if (!ua) {
		PRINT_ERROR("Unable to allocate unit attention for dlm registrant");
		return;
	}

	ua->key = key;
	ua->asc = asc;
	ua->ascq = ascq;
	ua->for_login = for_login;

	/* Both DLM copy paths access this list under dev_pr_mutex. */
	list_add_tail(&ua->rem_ua_list_entry, &reg->pending_rem_ua_list);

out:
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
 * Return true after publishing the UA or dropping a duplicate. On failure
 * leave it on the pending list for the next update, without a lock.
 */
static bool scst_dlm_pr_reg_send_rem_ua(struct scst_device *dev, dlm_lockspace_t *ls,
					struct scst_dev_registrant *reg, struct scst_dlm_rem_ua *ua)
{
	char reg_ua_name[32];
	struct dlm_ua_lvb *ua_lvb;

	TRACE_ENTRY();

	/* Check sent UAs only after processing the peer's acknowledgment. */
	if (scst_dlm_find_ua(&reg->sent_rem_ua_list, ua->key, ua->asc, ua->ascq)) {
		scst_dlm_pr_reg_release_rem_ua(ua);
		goto out;
	}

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
	ua_lvb->move_idx = cpu_to_be16(scst_dlm_login_idx(ua));

	if (scst_dlm_lock_wait(ls, DLM_LOCK_CR, &ua->lksb,
			       DLM_LKF_CONVERT | DLM_LKF_VALBLK, reg_ua_name, NULL) < 0) {
		PRINT_ERROR("Failed to publish %s.%s", dev->virt_name, reg_ua_name);
		goto failed;
	}
	reg->next_rem_ua_idx++;
	list_move_tail(&ua->rem_ua_list_entry, &reg->sent_rem_ua_list);

out:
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
 * This will read unit attention that was 'published' by another node as a lock.  The resultant
 * struct scst_dlm_rem_ua will NOT be inserted into a list on this node.
 */
static struct scst_dlm_rem_ua *scst_dlm_pr_reg_recv_rem_ua(struct scst_device *dev,
							   dlm_lockspace_t *ls,
							   const struct scst_dev_registrant *reg,
							   int index)
{
	char reg_ua_name[32];
	struct scst_dlm_rem_ua *ua;
	struct dlm_ua_lvb *ua_lvb;
	int res;

	ua = scst_dlm_alloc_rem_ua();
	if (!ua)
		return NULL;

	ua_lvb = (void *)ua->lksb.lksb.sb_lvbptr;
	snprintf(reg_ua_name, sizeof(reg_ua_name), PR_REG_UA_LOCK, reg->dlm_idx, index);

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
	ua->login_idx = be16_to_cpu(ua_lvb->move_idx);

	/*
	 * Now unlock again, we're done reading this from the DLM and have no
	 * further interest in this lock object.
	 */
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

#else

void scst_pr_set_login_tgt_dev(struct scst_device *dev, struct scst_tgt_dev *tgt_dev)
{
}

#endif
