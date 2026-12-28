// SPDX-License-Identifier: GPL-2.0-only
/*
 *  scst_pres.c
 *
 *  Copyright (C) 2009 - 2010 Alexey Obitotskiy <alexeyo1@open-e.com>
 *  Copyright (C) 2009 - 2010 Open-E, Inc.
 *  Copyright (C) 2009 - 2018 Vladislav Bolkhovitin <vst@vlnb.net>
 *
 *  This program is free software; you can redistribute it and/or
 *  modify it under the terms of the GNU General Public License
 *  as published by the Free Software Foundation, version 2
 *  of the License.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 *  GNU General Public License for more details.
 */

#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/errno.h>
#include <linux/list.h>
#include <linux/spinlock.h>
#include <linux/slab.h>
#include <linux/sched.h>
#include <linux/unistd.h>
#include <linux/string.h>
#include <linux/kthread.h>
#include <linux/delay.h>
#include <linux/time.h>
#include <linux/ctype.h>
#include <asm/byteorder.h>
#include <linux/syscalls.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/fcntl.h>
#include <linux/uaccess.h>
#include <linux/namei.h>
#include <linux/random.h>
#ifndef INSIDE_KERNEL_TREE
#include <linux/version.h>
#endif
#include <linux/vmalloc.h>
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 4, 0)
#include <linux/hex.h>
#endif

#ifdef INSIDE_KERNEL_TREE
#include <scst/scst.h>
#include <scst/scst_const.h>
#else
#include "scst.h"
#include "scst_const.h"
#endif
#include "scst_test.h"
#include "scst_priv.h"
#include "scst_pres.h"
#include "scst_pres_test.h"

#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 16, 0) &&		\
	(!defined(RHEL_RELEASE_CODE) ||				\
	 RHEL_RELEASE_CODE - 0 < RHEL_RELEASE_VERSION(9, 1))
#include <stdarg.h>
#else
#include <linux/stdarg.h>
#endif

#undef DEFAULT_SYMBOL_NAMESPACE
#define DEFAULT_SYMBOL_NAMESPACE	SCST_NAMESPACE

#define SCST_PR_ROOT_ENTRY	"pr"
#define SCST_PR_FILE_SIGN	0xBBEEEEAAEEBBDD77LLU
#define SCST_PR_FILE_VERSION	1LLU

#define FILE_BUFFER_SIZE	512

/* Lockdep configurations pass the device's mutex to the kernel lock checker. */
/* cppcheck-suppress constParameterPointer symbolName=dev */
static inline void scst_assert_pr_mutex_held(struct scst_device *dev)
{
#if defined(CONFIG_LOCKDEP)
	if (dev->dev_list_entry.next && !list_empty(&dev->dev_list_entry))
		lockdep_assert_held(&dev->dev_pr_mutex);
#endif
}

u32 scst_tid_size(const u8 *tid)
{
	sBUG_ON(!tid);

	if ((tid[0] & 0x0f) == SCSI_TRANSPORTID_PROTOCOLID_ISCSI)
		return get_unaligned_be16(&tid[2]) + 4;
	else
		return TID_COMMON_SIZE;
}

/* Secures transport ID by setting 0 in the last byte of ASCII transport IDs */
static bool tid_secure(u8 *tid, unsigned int buf_size)
{
	if ((tid[0] & 0x0f) == SCSI_TRANSPORTID_PROTOCOLID_ISCSI) {
		const u32 size = scst_tid_size(tid);

		if (size > buf_size)
			return false;
		tid[size - 1] = '\0';
	}

	return true;
}

/* Returns false if tid's are not equal, true otherwise */
bool tid_equal(const u8 *tid_a, const u8 *tid_b)
{
	int len;

	if (!tid_a || !tid_b)
		return false;

	if ((tid_a[0] & 0x0f) != (tid_b[0] & 0x0f)) {
		TRACE_DBG("Different protocol IDs");
		return false;
	}

	if ((tid_a[0] & 0x0f) == SCSI_TRANSPORTID_PROTOCOLID_ISCSI) {
		const u8 tid_a_fmt = tid_a[0] & 0xc0;
		const u8 tid_b_fmt = tid_b[0] & 0xc0;
		u32 tid_a_len, tid_a_max = scst_tid_size(tid_a) - 4;
		u32 tid_b_len, tid_b_max = scst_tid_size(tid_b) - 4;
		int i;

		tid_a += 4;
		tid_b += 4;

		if (tid_a_fmt == 0x00) {
			tid_a_len = strnlen(tid_a, tid_a_max);
		} else if (tid_a_fmt == 0x40) {
			if (tid_a_fmt != tid_b_fmt) {
				const u8 *p = strnchr(tid_a, tid_a_max, ',');

				if (!p)
					goto out_error;
				tid_a_len = p - tid_a;

				sBUG_ON(tid_a_len > tid_a_max);
			} else {
				tid_a_len = strnlen(tid_a, tid_a_max);
			}
		} else {
			goto out_error;
		}

		if (tid_b_fmt == 0x00) {
			tid_b_len = strnlen(tid_b, tid_b_max);
		} else if (tid_b_fmt == 0x40) {
			if (tid_a_fmt != tid_b_fmt) {
				const u8 *p = strnchr(tid_b, tid_b_max, ',');

				if (!p)
					goto out_error;
				tid_b_len = p - tid_b;

				sBUG_ON(tid_b_len > tid_b_max);
			} else {
				tid_b_len = strnlen(tid_b, tid_b_max);
			}
		} else {
			goto out_error;
		}

		if (tid_a_len != tid_b_len)
			return false;

		len = tid_a_len;

		/* ISCSI names are case insensitive */
		for (i = 0; i < len; i++)
			if (tolower(tid_a[i]) != tolower(tid_b[i]))
				return false;
		return true;
	}

	len = TID_COMMON_SIZE;

	return memcmp(tid_a, tid_b, len) == 0;

out_error:
	PRINT_ERROR("Invalid initiator port transport id");
	return false;
}

/* Must be called under dev_pr_mutex */
void scst_pr_set_holder(struct scst_device *dev, struct scst_dev_registrant *holder, u8 scope,
			u8 type)
{
	scst_assert_pr_mutex_held(dev);

	dev->pr_is_set = 1;
	dev->pr_scope = scope;
	dev->pr_type = type;
	if (dev->pr_type != TYPE_EXCLUSIVE_ACCESS_ALL_REG &&
	    dev->pr_type != TYPE_WRITE_EXCLUSIVE_ALL_REG)
		dev->pr_holder = holder;
}

/* Must be called under dev_pr_mutex */
static bool scst_pr_is_holder(struct scst_device *dev, struct scst_dev_registrant *reg)
{
	bool res = false;

	TRACE_ENTRY();

	scst_assert_pr_mutex_held(dev);

	if (!dev->pr_is_set)
		goto out;

	if (dev->pr_type == TYPE_EXCLUSIVE_ACCESS_ALL_REG ||
	    dev->pr_type == TYPE_WRITE_EXCLUSIVE_ALL_REG)
		res = reg;
	else
		res = (dev->pr_holder == reg);

out:
	TRACE_EXIT_RES(res);
	return res;
}

#if defined(CONFIG_SCST_DEBUG) || defined(CONFIG_SCST_TRACING)

/* Must be called under dev_pr_mutex */
void scst_pr_dump_prs(struct scst_device *dev, bool force)
{
	scst_assert_pr_mutex_held(dev);

	if (!force) {
#if defined(CONFIG_SCST_DEBUG)
		if ((trace_flag & TRACE_PRES) == 0)
#endif
			return;
	}

	PRINT_INFO("Persistent reservations for device %s:", dev->virt_name);

	if (list_empty(&dev->dev_registrants_list)) {
		PRINT_INFO("  No registrants");
	} else {
		struct scst_dev_registrant *reg;
		int i = 0;

		list_for_each_entry(reg, &dev->dev_registrants_list, dev_registrants_list_entry) {
			PRINT_INFO("  [%d] registrant %s/%d, key %016llx (reg %p, tgt_dev %p)",
				   i++, debug_transport_id_to_initiator_name(reg->transport_id),
				   reg->rel_tgt_id, be64_to_cpu(reg->key), reg, reg->tgt_dev);
		}
	}

	if (dev->pr_is_set) {
		struct scst_dev_registrant *holder = dev->pr_holder;

		if (holder)
			PRINT_INFO("Reservation holder is %s/%d (key %016llx, scope %x, type %x, reg %p, tgt_dev %p)",
				   debug_transport_id_to_initiator_name(holder->transport_id),
				   holder->rel_tgt_id, be64_to_cpu(holder->key),
				   dev->pr_scope, dev->pr_type, holder, holder->tgt_dev);
		else
			PRINT_INFO("All registrants are reservation holders (scope %x, type %x)",
				   dev->pr_scope, dev->pr_type);
	} else {
		PRINT_INFO("Not reserved");
	}
}

#endif /* defined(CONFIG_SCST_DEBUG) || defined(CONFIG_SCST_TRACING) */

/* dev_pr_mutex must be locked */
static void scst_pr_find_registrants_list_all(struct scst_device *dev,
					      struct scst_dev_registrant *exclude_reg,
					      struct list_head *list)
{
	struct scst_dev_registrant *reg;

	TRACE_ENTRY();

	scst_assert_pr_mutex_held(dev);

	TRACE_PR("Finding all registered records for device '%s' with exclude reg key %016llx",
		 dev->virt_name, be64_to_cpu(exclude_reg->key));

	list_for_each_entry(reg, &dev->dev_registrants_list, dev_registrants_list_entry) {
		if (reg == exclude_reg)
			continue;
		TRACE_PR("Adding registrant %s/%d (%p) to find list (key %016llx)",
			 debug_transport_id_to_initiator_name(reg->transport_id),
			 reg->rel_tgt_id, reg, be64_to_cpu(reg->key));
		list_add_tail(&reg->aux_list_entry, list);
	}

	TRACE_EXIT();
}

/* dev_pr_mutex must be locked */
static void scst_pr_find_registrants_list_key(struct scst_device *dev, __be64 key,
					      struct list_head *list)
{
	struct scst_dev_registrant *reg;

	TRACE_ENTRY();

	scst_assert_pr_mutex_held(dev);

	TRACE_PR("Finding registrants for device '%s' with key %016llx",
		 dev->virt_name, be64_to_cpu(key));

	list_for_each_entry(reg, &dev->dev_registrants_list, dev_registrants_list_entry) {
		if (reg->key == key) {
			TRACE_PR("Adding registrant %s/%d (%p) to the find list (key %016llx)",
				 debug_transport_id_to_initiator_name(reg->transport_id),
				 reg->rel_tgt_id, reg->tgt_dev, be64_to_cpu(key));
			list_add_tail(&reg->aux_list_entry, list);
		}
	}

	TRACE_EXIT();
}

static struct scst_dev_registrant *scst_pr_lookup_reg(const struct list_head *regs,
						      const u8 *transport_id, u16 rel_tgt_id)
{
	struct scst_dev_registrant *reg;

	list_for_each_entry(reg, regs, dev_registrants_list_entry) {
		if (reg->rel_tgt_id == rel_tgt_id && tid_equal(reg->transport_id, transport_id))
			return reg;
	}
	return NULL;
}

/* dev_pr_mutex must be locked */
struct scst_dev_registrant *scst_pr_find_reg(struct scst_device *dev, const u8 *transport_id,
					     const u16 rel_tgt_id)
{
	struct scst_dev_registrant *res;

	TRACE_ENTRY();

	scst_assert_pr_mutex_held(dev);
	res = scst_pr_lookup_reg(&dev->dev_registrants_list, transport_id, rel_tgt_id);

	TRACE_EXIT_HRES(res);
	return res;
}

/* Must be called under dev_pr_mutex */
static void scst_pr_clear_reservation(struct scst_device *dev)
{
	TRACE_ENTRY();

	scst_assert_pr_mutex_held(dev);

	WARN_ON(!dev->pr_is_set);

	dev->pr_is_set = 0;
	dev->pr_scope = SCOPE_LU;
	dev->pr_type = TYPE_UNSPECIFIED;

	dev->pr_holder = NULL;

	TRACE_EXIT();
}

/* Must be called under dev_pr_mutex */
void scst_pr_clear_holder(struct scst_device *dev)
{
	TRACE_ENTRY();

	scst_assert_pr_mutex_held(dev);

	WARN_ON(!dev->pr_is_set);

	if (dev->pr_type == TYPE_WRITE_EXCLUSIVE_ALL_REG ||
	    dev->pr_type == TYPE_EXCLUSIVE_ACCESS_ALL_REG) {
		if (list_empty(&dev->dev_registrants_list))
			scst_pr_clear_reservation(dev);
	} else {
		scst_pr_clear_reservation(dev);
	}

	dev->pr_holder = NULL;

	TRACE_EXIT();
}

SCST_KUNIT_VISIBLE
struct scst_dev_registrant *scst_pr_alloc_registrant(u32 tid_len, u16 rel_tgt_id,
						     __be64 key, gfp_t gfp_flags)
{
	struct scst_dev_registrant *reg;

	SCST_KUNIT_REDIRECT(scst_pr_alloc_registrant, tid_len, rel_tgt_id, key, gfp_flags);

	reg = kzalloc_obj(*reg, gfp_flags);
	if (!reg) {
		PRINT_ERROR("Unable to allocate registration record");
		return NULL;
	}

	reg->transport_id = kmalloc(tid_len, gfp_flags);
	if (!reg->transport_id) {
		PRINT_ERROR("Unable to allocate initiator port transport id");
		kfree(reg);
		return NULL;
	}

	reg->rel_tgt_id = rel_tgt_id;
	reg->key = key;
	return reg;
}

static void scst_pr_free_registrant(const struct scst_dev_registrant *reg)
{
	kfree(reg->transport_id);
	kfree(reg);
}

/* Must be called under dev_pr_mutex with a fully populated registrant. */
static void scst_pr_link_registrant(struct scst_device *dev, struct scst_dev_registrant *reg,
				    bool dev_lock_locked)
{
	struct scst_tgt_dev *t;

	scst_assert_pr_mutex_held(dev);
	dev->cl_ops->pr_init_reg(dev, reg);

	/*
	 * We can't use scst_mutex here, because of the circular
	 * locking dependency with dev_pr_mutex.
	 */
#if !defined(__CHECKER__)
	if (!dev_lock_locked)
		spin_lock_bh(&dev->dev_lock);
#endif
	list_for_each_entry(t, &dev->dev_tgt_dev_list, dev_tgt_dev_list_entry) {
		if (tid_equal(t->sess->transport_id, reg->transport_id) &&
		    t->sess->tgt->rel_tgt_id == reg->rel_tgt_id && !t->registrant) {
			/*
			 * We must assign here, because t can die
			 * immediately after we release dev_lock.
			 */
			TRACE_PR("Found tgt_dev %p", t);
			reg->tgt_dev = t;
			t->registrant = reg;
			break;
		}
	}
#if !defined(__CHECKER__)
	if (!dev_lock_locked)
		spin_unlock_bh(&dev->dev_lock);
#endif

	list_add_tail(&reg->dev_registrants_list_entry, &dev->dev_registrants_list);

	TRACE_PR("Reg %p registered (dev %s, tgt_dev %p)",
		 reg, dev->virt_name, reg->tgt_dev);
}

/* Must be called under dev_pr_mutex */
struct scst_dev_registrant *scst_pr_add_registrant(struct scst_device *dev,
						   const u8 *transport_id,
						   const u16 rel_tgt_id, __be64 key,
						   bool dev_lock_locked)
{
	struct scst_dev_registrant *reg;
	u32 tid_len;
	gfp_t gfp_flags = dev_lock_locked ? GFP_ATOMIC : GFP_KERNEL;

	if (WARN_ON_ONCE(!dev || !transport_id))
		return NULL;

	TRACE_ENTRY();

	scst_assert_pr_mutex_held(dev);

	TRACE_PR("Registering %s/%d (dev %s)",
		 debug_transport_id_to_initiator_name(transport_id), rel_tgt_id, dev->virt_name);

	reg = scst_pr_find_reg(dev, transport_id, rel_tgt_id);
	if (reg) {
		/*
		 * It might happen when a target driver would make >1 session
		 * from the same initiator to the same target.
		 */
		PRINT_ERROR("Registrant %p/%d (dev %s) already exists!",
			    reg, rel_tgt_id, dev->virt_name);
		PRINT_BUFFER("TransportID", transport_id, 24);
		WARN_ON(1);
		reg = NULL;
		goto out;
	}

	tid_len = scst_tid_size(transport_id);
	reg = scst_pr_alloc_registrant(tid_len, rel_tgt_id, key, gfp_flags);
	if (!reg)
		goto out;

	memcpy(reg->transport_id, transport_id, tid_len);
	scst_pr_link_registrant(dev, reg, dev_lock_locked);

out:
	TRACE_EXIT_HRES(reg);
	return reg;
}

/* Must be called under dev_pr_mutex */
void scst_pr_remove_registrant(struct scst_device *dev, struct scst_dev_registrant *reg)
{
	TRACE_ENTRY();

	scst_assert_pr_mutex_held(dev);

	TRACE_PR("Removing registrant %s/%d (reg %p, tgt_dev %p, key %016llx, dev %s)",
		 debug_transport_id_to_initiator_name(reg->transport_id), reg->rel_tgt_id,
		 reg, reg->tgt_dev, be64_to_cpu(reg->key), dev->virt_name);

	list_del(&reg->dev_registrants_list_entry);

	dev->cl_ops->pr_rm_reg(dev, reg);

	if (scst_pr_is_holder(dev, reg))
		scst_pr_clear_holder(dev);

	if (reg->tgt_dev)
		reg->tgt_dev->registrant = NULL;

	scst_pr_free_registrant(reg);

	TRACE_EXIT();
}

static void scst_pr_remove_registrants(struct scst_device *dev)
{
	struct scst_dev_registrant *reg, *tmp_reg;

	list_for_each_entry_safe(reg, tmp_reg, &dev->dev_registrants_list,
				 dev_registrants_list_entry)
		scst_pr_remove_registrant(dev, reg);
}

/*
 * Must be called under dev_pr_mutex.
 *
 * Return the tgt_dev to abort commands or queue unit attentions through for
 * @reg. That is reg->tgt_dev, unless a LUN delete or replace has unlinked it:
 * the registration stays with the unlinked tgt_dev until it is freed, so that
 * commands accepted before the unlink still find it. In that case return a
 * tgt_dev of the same I_T nexus still linked to @dev, such as one mapped again
 * in the same session, or NULL if there is none. If there are several, the
 * first is returned. Holding dev_pr_mutex keeps the returned tgt_dev from
 * being freed, since scst_free_tgt_dev() takes it, and its session too while
 * the tgt_dev stays linked.
 */
static struct scst_tgt_dev *scst_pr_reg_active_tgt_dev(struct scst_device *dev,
						       struct scst_dev_registrant *reg)
{
	struct scst_tgt_dev *t, *res = NULL;

	scst_assert_pr_mutex_held(dev);

	if (!test_bit(SCST_TGT_DEV_UNLINKED, &reg->tgt_dev->tgt_dev_flags))
		return reg->tgt_dev;

	spin_lock_bh(&dev->dev_lock);
	list_for_each_entry(t, &dev->dev_tgt_dev_list, dev_tgt_dev_list_entry) {
		if (t->sess->tgt->rel_tgt_id == reg->rel_tgt_id &&
		    tid_equal(t->sess->transport_id, reg->transport_id)) {
			res = t;
			break;
		}
	}
	spin_unlock_bh(&dev->dev_lock);

	return res;
}

/* Must be called under dev_pr_mutex */
void scst_pr_send_ua_reg(struct scst_device *dev, struct scst_dev_registrant *reg,
			 int key, int asc, int ascq)
{
	static u8 ua[SCST_STANDARD_SENSE_LEN];
	struct scst_tgt_dev *tgt_dev = NULL;

	TRACE_ENTRY();

	scst_assert_pr_mutex_held(dev);

	scst_set_sense(ua, sizeof(ua), dev->d_sense, key, asc, ascq);

	if (reg->tgt_dev) {
		tgt_dev = scst_pr_reg_active_tgt_dev(dev, reg);
		if (!tgt_dev)
			tgt_dev = reg->tgt_dev;
	}

	TRACE_PR("Queueing UA [%x %x %x]: registrant %s/%d (%p), tgt_dev %p, key %016llx",
		 ua[2], ua[12], ua[13], debug_transport_id_to_initiator_name(reg->transport_id),
		 reg->rel_tgt_id, reg, tgt_dev, be64_to_cpu(reg->key));

	if (tgt_dev)
		scst_check_set_UA(tgt_dev, ua, sizeof(ua), 0);
	else
		dev->cl_ops->pr_reg_queue_rem_ua(dev, reg, key, asc, ascq);

	TRACE_EXIT();
}

/* Must be called under dev_pr_mutex */
static void scst_pr_send_ua_all(struct scst_device *dev,
				const struct scst_dev_registrant *exclude_reg, int key, int asc,
				int ascq)
{
	struct scst_dev_registrant *reg;

	TRACE_ENTRY();

	scst_assert_pr_mutex_held(dev);

	list_for_each_entry(reg, &dev->dev_registrants_list, dev_registrants_list_entry) {
		if (!exclude_reg || reg != exclude_reg)
			scst_pr_send_ua_reg(dev, reg, key, asc, ascq);
	}

	TRACE_EXIT();
}

/* Must be called under dev_pr_mutex */
static void scst_pr_abort_reg(struct scst_device *dev, struct scst_cmd *pr_cmd,
			      struct scst_dev_registrant *reg)
{
	struct scst_tgt_dev *tgt_dev;
	struct scst_session *sess;
	__be64 packed_lun;
	int rc;

	TRACE_ENTRY();

	scst_assert_pr_mutex_held(dev);

	if (!reg->tgt_dev) {
		TRACE_PR("Registrant %s/%d (%p, key 0x%016llx) has no session",
			 debug_transport_id_to_initiator_name(reg->transport_id),
			 reg->rel_tgt_id, reg, be64_to_cpu(reg->key));
		goto out;
	}

	/*
	 * The abort below is sent by LUN number. For a tgt_dev that a LUN delete
	 * or replace has unlinked, that number no longer names it: it would find
	 * no LUN, or abort this initiator's commands on the replacement device.
	 * Send it through the initiator's current mapping of this device
	 * instead, or skip it if there is none. The flag is set without
	 * dev_pr_mutex, so this narrows the window for reaching a session being
	 * unregistered through an unlinked tgt_dev rather than closing it.
	 */
	tgt_dev = scst_pr_reg_active_tgt_dev(dev, reg);
	if (tgt_dev != reg->tgt_dev) {
		int cmds = atomic_read(&reg->tgt_dev->tgt_dev_cmd_count);

		/*
		 * Neither way aborts the commands still running on the
		 * unlinked tgt_dev: they are left to drain. Don't let the PR
		 * command report success while they may still run, but don't
		 * count the PR command itself if it arrived through that
		 * tgt_dev. New commands no longer find it, though one whose
		 * lookup started just before the unlink can still be counted
		 * after this, so this narrows the gap rather than closing it.
		 * Commands that have completed but not yet been responded to
		 * are counted too, which errs on the side of failing.
		 */
		if (reg->tgt_dev == pr_cmd->tgt_dev)
			cmds--;
		if (cmds > 0) {
			TRACE_PR("Registrant %s/%d (%p, key 0x%016llx): %d cmds on unlinked %p",
				 debug_transport_id_to_initiator_name(reg->transport_id),
				 reg->rel_tgt_id, reg, be64_to_cpu(reg->key), cmds, reg->tgt_dev);
			WRITE_ONCE(pr_cmd->pr_abort_counter->pr_abort_failed, true);
		}
	}
	if (!tgt_dev) {
		TRACE_PR("Registrant %s/%d (%p, key 0x%016llx): tgt_dev %p unlinked, not aborting",
			 debug_transport_id_to_initiator_name(reg->transport_id),
			 reg->rel_tgt_id, reg, be64_to_cpu(reg->key), reg->tgt_dev);
		goto out;
	}
	if (tgt_dev != reg->tgt_dev)
		TRACE_PR("Registrant %s/%d (%p, key 0x%016llx): tgt_dev %p unlinked, using %p",
			 debug_transport_id_to_initiator_name(reg->transport_id),
			 reg->rel_tgt_id, reg, be64_to_cpu(reg->key), reg->tgt_dev, tgt_dev);

	sess = tgt_dev->sess;

	TRACE_PR("Aborting %d commands for %s/%d (reg %p, key 0x%016llx, tgt_dev %p, sess %p)",
		 atomic_read(&tgt_dev->tgt_dev_cmd_count),
		 debug_transport_id_to_initiator_name(reg->transport_id),
		 reg->rel_tgt_id, reg, be64_to_cpu(reg->key), tgt_dev, sess);

	packed_lun = scst_pack_lun(tgt_dev->lun, sess->acg->addr_method);

	rc = scst_rx_mgmt_fn_lun(sess, SCST_PR_ABORT_ALL, &packed_lun, sizeof(packed_lun),
				 SCST_NON_ATOMIC, pr_cmd);
	if (rc != 0) {
		/* Nothing was aborted, so don't report success. */
		PRINT_ERROR("SCST_PR_ABORT_ALL failed %d (sess %p)",
			    rc, sess);
		WRITE_ONCE(pr_cmd->pr_abort_counter->pr_abort_failed, true);
		goto out;
	}

	/*
	 * Compare registrations rather than tgt_devs: the abort may have gone
	 * through the issuer's current mapping rather than the one its PR
	 * command arrived on, and the issuer gets no UA for its own
	 * registration.
	 */
	if (reg != pr_cmd->tgt_dev->registrant && !dev->tas) {
		u8 sense_buffer[SCST_STANDARD_SENSE_LEN];
		int sl;

		sl = scst_set_sense(sense_buffer, sizeof(sense_buffer), dev->d_sense,
				    SCST_LOAD_SENSE(scst_sense_cleared_by_another_ini_UA));
		/*
		 * Potentially, setting UA here, when the aborted commands are
		 * still running, can lead to a situation that one of them could
		 * take it, then that would be detected and the UA requeued.
		 * But, meanwhile, one or more subsequent, i.e. not aborted,
		 * commands can "leak" executed normally. So, as result, the
		 * UA would be delivered one or more commands "later". However,
		 * that should be OK, because, if multiple commands are being
		 * executed in parallel, you can't control exact order of UA
		 * delivery anyway.
		 */
		scst_check_set_UA(tgt_dev, sense_buffer, sl, 0);
	}

out:
	TRACE_EXIT();
}

/* A signed, inactive version 1 header supersedes any stale records. */
static const struct {
	u64 sign;
	u64 version;
	u8 aptpl, is_set, type, scope;
} __packed scst_pr_empty_header = {
	.sign = SCST_PR_FILE_SIGN,
	.version = SCST_PR_FILE_VERSION,
};

#define SCST_PR_HEADER_SIZE	sizeof(scst_pr_empty_header)
#define SCST_PR_FILE_LIMIT	(15 * 1024 * 1024)
/* A record starts with a holder flag of zero or one. */
#define SCST_PR_RECORD_END	0xff

/* Limit both load and rotation reads independently of the backing capacity. */
static loff_t scst_pr_read_size(const char *name)
{
	return min_t(loff_t, scst_file_or_bdev_size(name), SCST_PR_FILE_LIMIT);
}

/* Return the end of the last complete record, or zero for an invalid image. */
static size_t scst_pr_image_size(const u8 *buf, size_t len)
{
	/* Signature, version, APTPL, reservation flag, type and scope. */
	size_t pos = SCST_PR_HEADER_SIZE;

	if (len < pos)
		return 0;
	if (get_unaligned((const u64 *)buf) != SCST_PR_FILE_SIGN ||
	    get_unaligned((const u64 *)(buf + sizeof(u64))) != SCST_PR_FILE_VERSION)
		return 0;

	if (!memcmp(buf, &scst_pr_empty_header, pos))
		return pos;
	if (len == pos)
		return 0;

	while (pos < len) {
		/* An active header alone must never look like a successful CLEAR. */
		if (buf[pos] == SCST_PR_RECORD_END)
			return pos == SCST_PR_HEADER_SIZE ? 0 : pos;
		/*
		 * O_TRUNC does not shrink a block device. A sector-sized
		 * image (also when copied to .1) can have one spare byte
		 * that the version 1 reader has always skipped.
		 */
		if (len < SCST_PR_FILE_LIMIT && len - pos == 1 && IS_ALIGNED(len, 512))
			return pos;
		/* Holder flag followed by at least the TransportID header. */
		if (len - pos < 1 + 4)
			return 0;
		pos++;
		pos += scst_tid_size(buf + pos);
		pos += sizeof(__be64) + sizeof(u16);
	}
	/* At the read limit only an explicit end marker proves completeness. */
	return pos == len && len < SCST_PR_FILE_LIMIT ? pos : 0;
}

/* O_TRUNC leaves the tail of a block device intact, including old keys. */
SCST_KUNIT_VISIBLE
int scst_pr_finish_image_mode(struct file *file, loff_t pos, umode_t mode)
{
	const u8 end = SCST_PR_RECORD_END;
	loff_t size;
	ssize_t res;

	if (pos >= SCST_PR_FILE_LIMIT)
		return -EFBIG;
	if (S_ISBLK(mode))
		size = vfs_llseek(file, 0, SEEK_END);
	else
		size = i_size_read(file_inode(file));
	if (size < 0)
		return size;
	if (size == pos)
		return 0;
	if (size < pos)
		return -EIO;
	res = kernel_write(file, &end, sizeof(end), &pos);
	if (res != sizeof(end))
		return res < 0 ? res : -EIO;
	return 0;
}

static int scst_pr_finish_image(struct file *file, loff_t pos)
{
	return scst_pr_finish_image_mode(file, pos, file_inode(file)->i_mode);
}

SCST_KUNIT_VISIBLE
struct scst_dev_registrant *scst_pr_load_registrant(struct scst_device *dev, const u8 *tid,
						    u16 rel_tgt_id, __be64 key)
{
	SCST_KUNIT_REDIRECT(scst_pr_load_registrant, dev, tid, rel_tgt_id, key);
	return scst_pr_add_registrant(dev, tid, rel_tgt_id, key, false);
}

/* Called under scst_mutex */
static int scst_pr_do_load_device_file(struct scst_device *dev, const char *file_name)
{
	int res = 0, rc;
	struct file *file = NULL;
	u8 *buf = NULL;
	loff_t file_size, pos;
	struct scst_dev_registrant *reg, *tmp, *holder = NULL;
	bool was_reserved;
	LIST_HEAD(previous);
	__be64 key;
	u16 rel_tgt_id;

	TRACE_ENTRY();

	scst_assert_pr_mutex_held(dev);

	TRACE_PR("Loading persistent file '%s'", file_name);

	file_size = scst_pr_read_size(file_name);
	if (file_size < 0) {
		res = file_size;
		goto out;
	}

	file = scst_filp_open(file_name, O_RDONLY, 0);
	if (IS_ERR(file)) {
		res = PTR_ERR(file);
		TRACE_PR("Unable to open file '%s' - error %d", file_name, res);
		goto out;
	}

	if (!file_size) {
		PRINT_ERROR("Empty PR file '%s'", file_name);
		res = -EINVAL;
		goto out_close;
	}

	buf = vmalloc(file_size);
	if (!buf) {
		res = -ENOMEM;
		PRINT_ERROR("Unable to allocate buffer");
		goto out_close;
	}

	pos = 0;
	rc = kernel_read(file, buf, file_size, &pos);
	if (rc != file_size) {
		res = rc < 0 ? rc : -EIO;
		PRINT_ERROR("Unable to read file '%s' - error %d", file_name, res);
		goto out_close;
	}

	file_size = scst_pr_image_size(buf, file_size);
	if (!file_size) {
		res = -EINVAL;
		PRINT_ERROR("Invalid PR file '%s' - bad signature, version or record length",
			    file_name);
		goto out_close;
	}

	/* No target nexuses exist while switching an unexported device. */
	list_splice_init(&dev->dev_registrants_list, &previous);
	was_reserved = dev->pr_is_set;
	dev->pr_is_set = 0;
	pos = SCST_PR_HEADER_SIZE;
	while (pos < file_size) {
		u8 is_holder;
		const u8 *tid;

		is_holder = buf[pos++];

		tid = &buf[pos];
		pos += scst_tid_size(tid);

		key = get_unaligned((__be64 *)&buf[pos]);
		pos += sizeof(key);

		rel_tgt_id = get_unaligned((u16 *)&buf[pos]);
		pos += sizeof(rel_tgt_id);

		reg = scst_pr_load_registrant(dev, tid, rel_tgt_id, key);
		if (!reg) {
			scst_pr_remove_registrants(dev);
			list_splice_init(&previous, &dev->dev_registrants_list);
			dev->pr_is_set = was_reserved;
			res = -ENOMEM;
			goto out_close;
		}

		if (is_holder)
			holder = reg;
	}

	list_for_each_entry_safe(reg, tmp, &previous, dev_registrants_list_entry)
		scst_pr_remove_registrant(dev, reg);
	pos = 2 * sizeof(u64);
	dev->pr_aptpl = !!buf[pos++];
	dev->pr_is_set = !!buf[pos++];
	dev->pr_type = buf[pos++];
	dev->pr_scope = buf[pos];
	dev->pr_holder = holder;

out_close:
	filp_close(file, NULL);

out:
	vfree(buf);

	TRACE_EXIT_RES(res);
	return res;
}

static int scst_pr_load_device_file(struct scst_device *dev)
{
	int res, rc;

	TRACE_ENTRY();

	scst_assert_pr_mutex_held(dev);

	if (!dev->pr_file_name || !dev->pr_file_name1) {
		PRINT_ERROR("Invalid file paths for '%s'", dev->virt_name);
		res = -EINVAL;
		goto out;
	}

	res = scst_pr_do_load_device_file(dev, dev->pr_file_name);
	if (res == 0) {
		dev->pr_loaded_from_backup = 0;
		goto out_dump;
	}
	if (res == -ENOMEM)
		goto out;

	rc = res;

	res = scst_pr_do_load_device_file(dev, dev->pr_file_name1);
	if (res != 0) {
		if (res == -ENOENT)
			res = rc;
		goto out;
	}
	dev->pr_loaded_from_backup = 1;

out_dump:
	if (list_empty(&dev->dev_registrants_list))
		dev->pr_type = TYPE_UNSPECIFIED;
	scst_pr_dump_prs(dev, false);

out:
	TRACE_EXIT_RES(res);
	return res;
}

/*
 * Only unlink an ordinary file with a single name. Removing a local
 * symlink or device node leaves the image accessible to the next owner
 * and prevents subsequent saves from reaching the same storage.
 */
static int scst_pr_unlink_file(const char *name, int *sync_error)
{
	struct path path;
	int res;

	res = scst_kern_path(name, 0, &path);
	if (res)
		return res;
	res = scst_unlink_path(&path, name, true, sync_error);
	path_put(&path);
	return res;
}

static void scst_pr_remove_file(const char *name)
{
	int sync_error = 0;
	int res = scst_pr_unlink_file(name, &sync_error);

	if (sync_error)
		PRINT_CRIT_ERROR("Unable to remove PR file '%s' - directory sync error %d",
				 name, sync_error);
	if (res && res != -ENOENT && res != -EMLINK)
		PRINT_CRIT_ERROR("Unable to remove PR file '%s' - error %d", name, res);
}

SCST_KUNIT_VISIBLE
char *scst_pr_readlink(struct dentry *dentry)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 9, 0)
	/* d60874cd58fc ("vfs: add vfs_get_link() helper") */
	DEFINE_DELAYED_CALL(done);
	const char *link;
	char *target;

	SCST_KUNIT_REDIRECT(scst_pr_readlink, dentry);

	link = vfs_get_link(dentry, &done);
	if (IS_ERR_OR_NULL(link))
		target = ERR_PTR(link ? PTR_ERR(link) : -EINVAL);
	else
		target = kstrdup(link, GFP_KERNEL);
	do_delayed_call(&done);
	return target ? target : ERR_PTR(-ENOMEM);
#else
	return ERR_PTR(-EOPNOTSUPP);
#endif
}

/* link(2) must create the missing target, never replace a dangling .1 link. */
static char *scst_pr_backup_target(const char *backup)
{
	char *name = kstrdup(backup, GFP_KERNEL);
	unsigned int links = 0;
	int res;

	while (name) {
		const char *slash = strrchr(name, '/');
		struct path path;
		char *target;

		if (!slash) {
			res = -EINVAL;
			break;
		}
		res = scst_kern_path(name, 0, &path);
		if (res == -ENOENT)
			return name;
		if (res)
			break;
		if (++links > 40) {
			path_put(&path);
			res = -ELOOP;
			break;
		}
		target = scst_pr_readlink(path.dentry);
		path_put(&path);
		if (IS_ERR(target)) {
			res = PTR_ERR(target);
			break;
		}
		if (target[0] != '/') {
			char *relative = target;

			target = kasprintf(GFP_KERNEL, "%.*s%s", (int)(slash - name + 1),
					   name, relative);
			kfree(relative);
		}
		kfree(name);
		name = target;
	}
	if (!name)
		return ERR_PTR(-ENOMEM);
	kfree(name);
	return ERR_PTR(res);
}

static char *scst_pr_parent_dir(const char *name)
{
	const char *slash = strrchr(name, '/');
	char *dir;

	if (!slash)
		return ERR_PTR(-EINVAL);
	dir = kstrndup(name, slash - name + 1, GFP_KERNEL);
	return dir ? dir : ERR_PTR(-ENOMEM);
}

static struct file *scst_pr_open_tmpfile(const char *name, char **tmp_name)
{
	struct file *file;
	const char *dir = scst_pr_parent_dir(name);
	char *tmp;
	u64 nonce;

	if (IS_ERR(dir))
		return ERR_CAST(dir);
	file = scst_filp_open(dir, O_WRONLY | O_TMPFILE, 0644);
	if (file != ERR_PTR(-EOPNOTSUPP))
		goto out;

	/*
	 * NFS can link a regular file but cannot create an anonymous one.
	 * A new name per attempt keeps interrupted writes out of the way
	 * of both recovery and the next save.
	 */
	get_random_bytes(&nonce, sizeof(nonce));
	tmp = kasprintf(GFP_KERNEL, "%s.scst-pr-%016llx", dir, nonce);
	if (!tmp) {
		file = ERR_PTR(-ENOMEM);
		goto out;
	}
	file = scst_filp_open(tmp, O_WRONLY | O_CREAT | O_EXCL, 0644);
	if (IS_ERR(file))
		kfree(tmp);
	else
		*tmp_name = tmp;
out:
	kfree(dir);
	return file;
}

static void scst_pr_close_file(struct file *file, char *tmp_name)
{
	if (tmp_name) {
		int res = scst_unlink_tmpfile(file, tmp_name);

		if (res && res != -ENOENT)
			PRINT_ERROR("Unable to remove temporary PR file '%s' - error %d",
				    tmp_name, res);
		kfree(tmp_name);
	}
	filp_close(file, NULL);
}

/* Preserve the initial empty state before creating a dangling link's target. */
static int scst_pr_seed_backup(const char *backup)
{
	struct file *file;
	const char *target;
	char *tmp_name = NULL;
	loff_t pos = 0;
	int res;

	/*
	 * A previous link can be visible even if syncing its directory
	 * failed. Retry that sync without replacing the recovery image.
	 */
	file = scst_filp_open(backup, O_RDONLY | O_NONBLOCK | O_LARGEFILE, 0);
	if (!IS_ERR(file)) {
		res = scst_sync_file_parent(file);
		filp_close(file, NULL);
		return res;
	}
	if (PTR_ERR(file) != -ENOENT)
		return PTR_ERR(file);

	/*
	 * A fenced owner cannot roll back a short write. Publish the backup
	 * only when a peer can recover from the complete header.
	 */
	target = scst_pr_backup_target(backup);
	if (IS_ERR(target))
		return PTR_ERR(target);
	file = scst_pr_open_tmpfile(target, &tmp_name);
	if (IS_ERR(file)) {
		res = PTR_ERR(file);
		goto out;
	}

	res = kernel_write(file, &scst_pr_empty_header, SCST_PR_HEADER_SIZE, &pos);
	if (res == SCST_PR_HEADER_SIZE)
		res = vfs_fsync(file, 0);
	else if (res >= 0)
		res = -EIO;
	if (!res)
		res = scst_link_tmpfile(file, target);
	scst_pr_close_file(file, tmp_name);
out:
	kfree(target);
	return res;
}

static int scst_pr_prepare_create(const struct scst_device *dev, bool *stage_primary)
{
	struct path path;
	int res;

	/*
	 * Keep the first image out of the primary path until signed.
	 * A peer can still load the old backup or an empty pair.
	 * An existing symlink must keep pointing at its original target.
	 */
	res = scst_kern_path(dev->pr_file_name, 0, &path);
	if (res == -ENOENT) {
		*stage_primary = true;
		return 0;
	}
	if (res)
		return res;
	path_put(&path);
	return scst_pr_seed_backup(dev->pr_file_name1);
}

SCST_KUNIT_VISIBLE
int scst_pr_clear_image(struct file *file, umode_t mode)
{
	const size_t size = sizeof(scst_pr_empty_header);
	u64 header[2];
	loff_t pos = 0;
	int res, rc;

	if (!S_ISREG(mode) && !S_ISBLK(mode))
		return -EINVAL;

	/* A link or device node may refer to storage that was never a PR file. */
	res = kernel_read(file, header, sizeof(header), &pos);
	if (res < 0)
		return res;
	if (res != sizeof(header) || header[0] != SCST_PR_FILE_SIGN ||
	    header[1] != SCST_PR_FILE_VERSION)
		return -EINVAL;

	/* Publish the empty header before discarding the old records. */
	pos = 0;
	res = kernel_write(file, &scst_pr_empty_header, size, &pos);
	if (S_ISBLK(mode)) {
		/* Fixed-capacity images retain their trailing bytes. */
		if (res != size)
			return res < 0 ? res : -EIO;
		return vfs_fsync(file, 0);
	}
	if (res != size) {
		/*
		 * A failed write may have left the active flags intact.
		 * Preserve the signature and version of a valid file and
		 * zero the remaining fields by extending it again.
		 */
		res = vfs_truncate(&file->f_path, offsetof(typeof(scst_pr_empty_header), aptpl));
		if (res)
			return res;
	}
	res = vfs_truncate(&file->f_path, size);
	rc = vfs_fsync(file, 0);
	return res ? res : rc;
}

/* After a failed update the primary unlink can be visible but not durable. */
static int scst_pr_sync_missing_parent(const char *name)
{
	const char *dir = scst_pr_parent_dir(name);
	struct path parent;
	int res;

	if (IS_ERR(dir))
		return PTR_ERR(dir);
	res = scst_kern_path(dir, LOOKUP_FOLLOW | LOOKUP_DIRECTORY, &parent);
	kfree(dir);
	if (res)
		return res;
	res = scst_sync_directory(&parent);
	path_put(&parent);
	return res;
}

static int scst_pr_clear_file(const char *name, bool may_unlink, bool sync_missing)
{
	struct file *file;
	int res;

	if (may_unlink) {
		int sync_error = 0;

		res = scst_pr_unlink_file(name, &sync_error);
		if (res == -ENOENT && sync_missing)
			sync_error = scst_pr_sync_missing_parent(name);
		/* Reopening a removed name cannot repair a failed directory sync. */
		if (sync_error) {
			PRINT_CRIT_ERROR("Unable to clear PR file '%s' - directory sync error %d",
					 name, sync_error);
			return sync_error;
		}
		if (!res || res == -ENOENT)
			return 0;
	}

	/* Follow the same path as save and load, without creating a new copy. */
	file = scst_filp_open(name, O_RDWR | O_NONBLOCK, 0);
	if (IS_ERR(file)) {
		res = PTR_ERR(file);
	} else {
		res = scst_pr_clear_image(file, file_inode(file)->i_mode);
		filp_close(file, NULL);
	}
	if (res == -ENOENT)
		return 0;
	if (res)
		PRINT_CRIT_ERROR("Unable to clear PR file '%s' - error %d", name, res);
	return res;
}

static void scst_pr_remove_device_files(struct scst_device *dev)
{
	const char *first = dev->pr_file_name1, *last = dev->pr_file_name;
	int res = 0;

	TRACE_ENTRY();

	scst_assert_pr_mutex_held(dev);

	/*
	 * Clear the recovery image last. An interrupted write can leave
	 * either name pointing to unsigned data. If it cannot be removed,
	 * the loader needs a signed empty image at the other name.
	 */
	if (dev->pr_loaded_from_backup)
		swap(first, last);
	/* Retry the primary directory sync even after reloading the backup. */
	if (first)
		res = scst_pr_clear_file(first, true, dev->pr_loaded_from_backup);
	if (last)
		scst_pr_clear_file(last, !res, false);

	TRACE_EXIT();
}

/* Must be called under dev_pr_mutex */
void scst_pr_sync_device_file(struct scst_device *dev)
{
	int res = 0;
	struct file *file;
	char *tmp_name = NULL;
	loff_t primary_size, pos = 0;
	bool stage_primary = false;
	u64 sign;
	u64 version;
	u8 pr_is_set, aptpl;
	struct scst_dev_registrant *reg;

	TRACE_ENTRY();

	scst_assert_pr_mutex_held(dev);

	if (dev->pr_aptpl == 0 || list_empty(&dev->dev_registrants_list)) {
		scst_pr_remove_device_files(dev);
		goto out;
	}

	if (!dev->pr_file_name || !dev->pr_file_name1) {
		res = -EINVAL;
		goto out;
	}

	primary_size = scst_pr_read_size(dev->pr_file_name);
	if (primary_size == -ENOENT)
		res = scst_pr_prepare_create(dev, &stage_primary);
	else
		res = scst_backup_file_checked(dev->pr_file_name, dev->pr_file_name1,
					       primary_size, scst_pr_image_size,
					       scst_pr_finish_image, &dev->pr_loaded_from_backup);
	if (res) {
		PRINT_ERROR("Unable to back up PR file '%s' - error %d",
			    dev->pr_file_name, res);
		goto out;
	}

	if (stage_primary)
		file = scst_pr_open_tmpfile(dev->pr_file_name, &tmp_name);
	else if (primary_size == -ENOENT)
		file = scst_filp_open(dev->pr_file_name, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	else
		file = scst_filp_open(dev->pr_file_name, O_WRONLY | O_TRUNC, 0);
	if (IS_ERR(file)) {
		res = PTR_ERR(file);
		PRINT_ERROR("Unable to (re)create PR file '%s' - error %d",
			    dev->pr_file_name, res);
		goto out;
	}

	TRACE_PR("Updating pr file '%s'", dev->pr_file_name);

	/*
	 * signature
	 */
	sign = 0;
	pos = 0;
	res = kernel_write(file, &sign, sizeof(sign), &pos);
	if (res != sizeof(sign))
		goto write_error;

	/*
	 * version
	 */
	version = SCST_PR_FILE_VERSION;
	res = kernel_write(file, &version, sizeof(version), &pos);
	if (res != sizeof(version))
		goto write_error;

	/*
	 * APTPL
	 */
	aptpl = dev->pr_aptpl;
	res = kernel_write(file, &aptpl, sizeof(aptpl), &pos);
	if (res != sizeof(aptpl))
		goto write_error;

	/*
	 * reservation
	 */
	pr_is_set = dev->pr_is_set;
	res = kernel_write(file, &pr_is_set, sizeof(pr_is_set), &pos);
	if (res != sizeof(pr_is_set))
		goto write_error;

	res = kernel_write(file, &dev->pr_type, sizeof(dev->pr_type), &pos);
	if (res != sizeof(dev->pr_type))
		goto write_error;

	res = kernel_write(file, &dev->pr_scope, sizeof(dev->pr_scope), &pos);
	if (res != sizeof(dev->pr_scope))
		goto write_error;

	/*
	 * registration records
	 */
	list_for_each_entry(reg, &dev->dev_registrants_list,
			    dev_registrants_list_entry) {
		u8 is_holder = 0;
		u32 size;

		is_holder = (dev->pr_holder == reg);

		res = kernel_write(file, &is_holder, sizeof(is_holder), &pos);
		if (res != sizeof(is_holder))
			goto write_error;

		size = scst_tid_size(reg->transport_id);
		res = kernel_write(file, reg->transport_id, size, &pos);
		if (res != size)
			goto write_error;

		res = kernel_write(file, &reg->key, sizeof(reg->key), &pos);
		if (res != sizeof(reg->key))
			goto write_error;

		res = kernel_write(file, &reg->rel_tgt_id,
				   sizeof(reg->rel_tgt_id), &pos);
		if (res != sizeof(reg->rel_tgt_id))
			goto write_error;
	}

	res = scst_pr_finish_image(file, pos);
	if (res)
		goto write_error;

	res = vfs_fsync(file, 1);
	if (res != 0) {
		PRINT_ERROR("fsync() of the PR file failed: %d", res);
		goto write_error_close;
	}

	sign = SCST_PR_FILE_SIGN;
	pos = 0;
	res = kernel_write(file, &sign, sizeof(sign), &pos);
	if (res != sizeof(sign))
		goto write_error;

	res = vfs_fsync(file, 1);
	if (res != 0) {
		PRINT_ERROR("fsync() of the PR file failed: %d", res);
		goto write_error_close;
	}

	if (stage_primary) {
		res = scst_link_tmpfile(file, dev->pr_file_name);
	} else if (primary_size <= 0) {
		/* New and empty files skipped the parent sync during rotation. */
		res = scst_sync_file_parent(file);
		if (res)
			dev->pr_loaded_from_backup = 1;
	}
	if (res)
		PRINT_ERROR("Unable to publish PR file '%s' - error %d", dev->pr_file_name, res);
	else
		dev->pr_loaded_from_backup = 0;
	scst_pr_close_file(file, tmp_name);

out:
	if (res != 0) {
		PRINT_CRIT_ERROR("Unable to save persistent information (device %s)",
				 dev->virt_name);
		 /*
		  * It's safer to not return any error to the initiator and expect
		  * operator's intervention to be able to save the PR's state next
		  * time, than to screw up all the interactions with this initiator.
		  */
	}

	TRACE_EXIT();
	return;

write_error:
	res = res < 0 ? res : -EIO;
	PRINT_ERROR("Error writing to '%s' - error %d", dev->pr_file_name, res);

write_error_close:
	scst_pr_close_file(file, tmp_name);
	/* A failed staged write never owned the primary name. */
	if (stage_primary)
		goto out;

	/* A CLEAR before the next reload must preserve the backup too. */
	dev->pr_loaded_from_backup = 1;
	scst_pr_remove_file(dev->pr_file_name);
	goto out;
}

/**
 * scst_pr_set_file_name - install a PR file pair and load its state
 * @dev:  Unexported SCST device.
 * @fmt:  Full path of the file in which to save PR info.
 *
 * This function must be called either while @dev is not on the device list
 * or with scst_mutex held.
 */
int scst_pr_set_file_name(struct scst_device *dev, const char *fmt, ...)
{
	va_list args;
	char *pr_file_name = NULL, *bkp = NULL;
	int file_mode, res;

	scst_assert_pr_mutex_held(dev);

	sBUG_ON(!fmt);

	res = -ENOMEM;
	va_start(args, fmt);
	pr_file_name = kvasprintf(GFP_KERNEL, fmt, args);
	va_end(args);
	if (!pr_file_name) {
		PRINT_ERROR("Unable to kvasprintf() new PR file name");
		goto out;
	}

	res = -EINVAL;
	if (pr_file_name[0] != '/') {
		PRINT_ERROR("PR file name %s must be absolute!", pr_file_name);
		goto out;
	}

	file_mode = scst_get_file_mode(pr_file_name);
	if (file_mode >= 0 && !S_ISREG(file_mode) && !S_ISBLK(file_mode)) {
		PRINT_ERROR("PR file name %s must be file or block device!",
			    pr_file_name);
		goto out;
	}

	res = -ENOENT;
	if (!scst_parent_dir_exists(pr_file_name)) {
		PRINT_ERROR("PR file name %s parent directory doesn't exist",
			    pr_file_name);
		goto out;
	}

	res = -ENOMEM;
	bkp = kasprintf(GFP_KERNEL, "%s.1", pr_file_name);
	if (!bkp) {
		PRINT_ERROR("Unable to kasprintf() backup PR file name");
		goto out;
	}
	/* Keep both old paths until the replacement state is complete. */
	swap(dev->pr_file_name, pr_file_name);
	swap(dev->pr_file_name1, bkp);
	res = scst_pr_init_dev(dev);
	if (res) {
		PRINT_ERROR("%s: loading PR from %s failed (%d)",
			    dev->virt_name, dev->pr_file_name, res);
		swap(dev->pr_file_name, pr_file_name);
		swap(dev->pr_file_name1, bkp);
	}

out:
	kfree(pr_file_name);
	kfree(bkp);
	return res;
}

/* Initialize the PR members in *dev. */
int scst_pr_init(struct scst_device *dev)
{
	mutex_init(&dev->dev_pr_mutex);
	dev->cl_ops = &scst_no_dlm_cl_ops;
	dev->pr_generation = 0;
	dev->pr_is_set = 0;
	dev->pr_holder = NULL;
	dev->pr_scope = SCOPE_LU;
	dev->pr_type = TYPE_UNSPECIFIED;
	INIT_LIST_HEAD(&dev->dev_registrants_list);

	return 0;
}

/* Caller must hold scst_mutex and activity must be suspended. */
/* DLM configurations update the device's cluster operations and registrations. */
/* cppcheck-suppress-begin constParameterCallback symbolName=dev */
int scst_pr_set_cluster_mode(struct scst_device *dev, bool cluster_mode,
			     const char *cl_dev_id)
{
	/* cppcheck-suppress-end constParameterCallback symbolName=dev */
	int res = 0;

#if (defined(CONFIG_DLM) || defined(CONFIG_DLM_MODULE)) && \
	!defined(CONFIG_SCST_NO_DLM)
	bool cluster_mode_enabled = false;

	/* Serialize both policy changes under scst_mutex. */
	if (cluster_mode && dev->force_pr_aptpl)
		return -EOPNOTSUPP;

	cluster_mode_enabled = dev->cl_ops == &scst_dlm_cl_ops;

	if (cluster_mode_enabled == cluster_mode)
		goto out;

	PRINT_INFO("%s: changing cluster_mode from %d into %d", dev->virt_name,
		   cluster_mode_enabled, cluster_mode);
	dev->cl_ops->pr_cleanup(dev);
	dev->cl_ops = cluster_mode ? &scst_dlm_cl_ops : &scst_no_dlm_cl_ops;
	res = dev->cl_ops->pr_init(dev, cl_dev_id);
	if (res) {
		PRINT_ERROR("%s: changing cluster_mode into %d failed: %d",
			    dev->virt_name, cluster_mode, res);
		dev->cl_ops = &scst_no_dlm_cl_ops;
	}

out:
#else
	res = cluster_mode ? -EOPNOTSUPP : 0;
#endif

	return res;
}
EXPORT_SYMBOL(scst_pr_set_cluster_mode);

/* Must be called under dev_pr_mutex or before dev is on the device list. */
int scst_pr_init_dev(struct scst_device *dev)
{
	int res = 0;

	TRACE_ENTRY();

	scst_assert_pr_mutex_held(dev);

	sBUG_ON(!dev->pr_file_name || !dev->pr_file_name1);

	res = scst_pr_load_device_file(dev);
	if (res == -ENOENT) {
		/* A new file pair starts with no persistent registrations. */
		if (dev->pr_is_set)
			scst_pr_clear_reservation(dev);
		dev->pr_holder = NULL;
		scst_pr_remove_registrants(dev);
		dev->pr_aptpl = 0;
		dev->pr_loaded_from_backup = 0;
		res = 0;
	}

	TRACE_EXIT_RES(res);
	return res;
}

/* Called under scst_mutex with no handler attached or commands in flight. */
void scst_pr_clear_dev(struct scst_device *dev)
{
	TRACE_ENTRY();

	/*
	 * A peer update can still import registrations and sync the PR file
	 * while cluster cleanup waits for PR_LOCK. Drain the workers before
	 * freeing either. The lockspace no longer owns any registrant locks.
	 */
	dev->cl_ops->pr_cleanup(dev);
	dev->cl_ops = &scst_no_dlm_cl_ops;

	scst_pr_write_lock(dev);
	scst_pr_remove_registrants(dev);
	scst_pr_write_unlock(dev);

	kfree(dev->pr_file_name);
	kfree(dev->pr_file_name1);

	TRACE_EXIT();
}

/* Called under scst_mutex */
int scst_pr_init_tgt_dev(struct scst_tgt_dev *tgt_dev)
{
	int res = 0;
	struct scst_dev_registrant *reg;
	struct scst_device *dev = tgt_dev->dev;
	const u8 *transport_id = tgt_dev->sess->transport_id;
	const u16 rel_tgt_id = tgt_dev->sess->tgt->rel_tgt_id;

	TRACE_ENTRY();

	if (!tgt_dev->sess->transport_id)
		goto out;

	scst_pr_write_lock(dev);

	reg = scst_pr_find_reg(dev, transport_id, rel_tgt_id);
	if (reg && !reg->tgt_dev) {
		TRACE_PR("Assigning reg %s/%d (%p) to tgt_dev %p (dev %s)",
			 debug_transport_id_to_initiator_name(transport_id),
			 rel_tgt_id, reg, tgt_dev, dev->virt_name);
		tgt_dev->registrant = reg;
		reg->tgt_dev = tgt_dev;
	}

	scst_pr_write_unlock(dev);

out:
	TRACE_EXIT_RES(res);
	return res;
}

/* Called under scst_mutex */
void scst_pr_clear_tgt_dev(struct scst_tgt_dev *tgt_dev)
{
	struct scst_device *dev = tgt_dev->dev;
	struct scst_dev_registrant *reg;
	struct scst_tgt_dev *t;

	TRACE_ENTRY();

	scst_pr_write_lock(dev);

	reg = tgt_dev->registrant;
	if (reg) {
		tgt_dev->registrant = NULL;
		reg->tgt_dev = NULL;

		/* Just in case, actually. It should never happen. */
		list_for_each_entry(t, &dev->dev_tgt_dev_list, dev_tgt_dev_list_entry) {
			if (t == tgt_dev)
				continue;
			if (t->sess->tgt->rel_tgt_id == reg->rel_tgt_id &&
			    tid_equal(t->sess->transport_id, reg->transport_id)) {
				TRACE_PR("Reassigning reg %s/%d (%p) to tgt_dev %p (being cleared tgt_dev %p)",
					 debug_transport_id_to_initiator_name(reg->transport_id),
					 reg->rel_tgt_id, reg, t, tgt_dev);
				t->registrant = reg;
				reg->tgt_dev = t;
				break;
			}
		}
	}

	scst_pr_write_unlock(dev);

	TRACE_EXIT();
}

/* Called with dev_pr_mutex locked. Might also be called under scst_mutex2. */
static int scst_pr_register_with_spec_i_pt(struct scst_cmd *cmd, const u16 rel_tgt_id,
					   u8 *buffer, int buffer_size,
					   struct list_head *rollback_list)
{
	int res = 0;
	int offset;
	unsigned int ext_size;
	__be64 action_key;
	struct scst_device *dev = cmd->dev;
	struct scst_dev_registrant *reg;

	scst_assert_pr_mutex_held(cmd->dev);

	action_key = get_unaligned((__be64 *)&buffer[8]);

	ext_size = get_unaligned_be32(&buffer[24]);
	if ((ext_size + 28) > buffer_size) {
		TRACE_PR("Invalid buffer size %d (max %d)",
			 buffer_size, ext_size + 28);
		scst_set_cmd_error(cmd, SCST_LOAD_SENSE(scst_sense_parameter_list_length_invalid));
		res = -EINVAL;
		goto out;
	}

	offset = 0;
	while (offset < ext_size) {
		u8 *const transport_id = &buffer[28 + offset];
		const u32 tid_size = scst_tid_size(transport_id);

		if (offset + tid_size > ext_size) {
			TRACE_PR("Invalid transport_id size %d (max %d)",
				 tid_size, ext_size - offset);
			scst_set_invalid_field_in_parm_list(cmd, 24, 0);
			res = -EINVAL;
			goto out;
		}
		WARN_ON_ONCE(!tid_secure(transport_id, tid_size));
		offset += tid_size;
	}

	offset = 0;
	while (offset < ext_size) {
		u8 *transport_id = &buffer[28 + offset];
		struct scst_tgt_dev *t;

		TRACE_PR("rel_tgt_id %d, transport_id %s",
			 rel_tgt_id, debug_transport_id_to_initiator_name(transport_id));

		if ((transport_id[0] & 0x0f) == SCSI_TRANSPORTID_PROTOCOLID_ISCSI &&
		    (transport_id[0] & 0xc0) == 0) {
			TRACE_PR("Wildcard iSCSI TransportID %s", &transport_id[4]);
			/*
			 * We can't use scst_mutex here because the caller
			 * already holds dev_pr_mutex.
			 */
			spin_lock_bh(&dev->dev_lock);
			list_for_each_entry(t, &dev->dev_tgt_dev_list, dev_tgt_dev_list_entry) {
				/*
				 * We must go over all matching tgt_devs and
				 * register them on the requested rel_tgt_id
				 */
				if (!tid_equal(t->sess->transport_id, transport_id))
					continue;

				reg = scst_pr_find_reg(dev, t->sess->transport_id, rel_tgt_id);
				if (!reg) {
					reg = scst_pr_add_registrant(dev, t->sess->transport_id,
								     rel_tgt_id, action_key, true);
					if (!reg) {
						spin_unlock_bh(&dev->dev_lock);
						scst_set_busy(cmd);
						res = -ENOMEM;
						goto out;
					}
				} else if (reg->key != action_key) {
					TRACE_PR("Changing key of reg %p (tgt_dev %p)", reg, t);
					reg->rollback_key = reg->key;
					reg->key = action_key;
				} else {
					continue;
				}

				list_add_tail(&reg->aux_list_entry, rollback_list);
			}
			spin_unlock_bh(&dev->dev_lock);
		} else {
			reg = scst_pr_find_reg(dev, transport_id, rel_tgt_id);
			if (reg) {
				if (reg->key == action_key)
					goto next;
				TRACE_PR("Changing key of reg %p (tgt_dev %p)",
					 reg, reg->tgt_dev);
				reg->rollback_key = reg->key;
				reg->key = action_key;
			} else {
				reg = scst_pr_add_registrant(dev, transport_id, rel_tgt_id,
							     action_key, false);
				if (!reg) {
					scst_set_busy(cmd);
					res = -ENOMEM;
					goto out;
				}
			}

			list_add_tail(&reg->aux_list_entry, rollback_list);
		}
next:
		offset += scst_tid_size(transport_id);
	}
out:
	return res;
}

/* Called with dev_pr_mutex locked, no IRQ */
static void scst_pr_unregister(struct scst_device *dev, struct scst_dev_registrant *reg)
{
	bool is_holder;
	u8 pr_type;

	TRACE_ENTRY();

	scst_assert_pr_mutex_held(dev);

	TRACE_PR("Unregistering key %0llx", reg->key);

	is_holder = scst_pr_is_holder(dev, reg);
	pr_type = dev->pr_type;

	scst_pr_remove_registrant(dev, reg);

	if (is_holder && !dev->pr_is_set) {
		/* A registration just released */
		switch (pr_type) {
		case TYPE_WRITE_EXCLUSIVE_REGONLY:
		case TYPE_EXCLUSIVE_ACCESS_REGONLY:
			scst_pr_send_ua_all(dev, NULL,
					    SCST_LOAD_SENSE(scst_sense_reservation_released));
			break;
		}
	}

	TRACE_EXIT();
}

/* Called with dev_pr_mutex locked, no IRQ */
static void scst_pr_unregister_all_tg_pt(struct scst_device *dev, const u8 *transport_id)
{
	struct scst_tgt_template *tgtt;
	u8 proto_id = transport_id[0] & 0x0f;

	TRACE_ENTRY();

	scst_assert_pr_mutex_held(dev);

	/*
	 * We can't use scst_mutex here since the caller already holds
	 * dev_pr_mutex.
	 */
	mutex_lock(&scst_mutex2);

	list_for_each_entry(tgtt, &scst_template_list, scst_template_list_entry) {
		struct scst_tgt *tgt;

		if (!tgtt->get_initiator_port_transport_id)
			continue;

		list_for_each_entry(tgt, &tgtt->tgt_list, tgt_list_entry) {
			struct scst_dev_registrant *reg;

			if (tgtt->get_initiator_port_transport_id(tgt, NULL, NULL) != proto_id)
				continue;

			reg = scst_pr_find_reg(dev, transport_id, tgt->rel_tgt_id);
			if (!reg)
				continue;

			scst_pr_unregister(dev, reg);
		}
	}

	mutex_unlock(&scst_mutex2);

	TRACE_EXIT();
}

/* Called with dev_pr_mutex locked. Might also be called under scst_mutex2. */
static int scst_pr_register_on_tgt_id(struct scst_cmd *cmd, const u16 rel_tgt_id,
				      u8 *buffer, int buffer_size, bool spec_i_pt,
				      struct list_head *rollback_list)
{
	int res;

	TRACE_ENTRY();

	scst_assert_pr_mutex_held(cmd->dev);

	TRACE_PR("rel_tgt_id %d, spec_i_pt %d", rel_tgt_id, spec_i_pt);

	if (spec_i_pt) {
		res = scst_pr_register_with_spec_i_pt(cmd, rel_tgt_id, buffer, buffer_size,
						      rollback_list);
		if (res != 0)
			goto out;
	}

	/* tgt_dev can be among TIDs for scst_pr_register_with_spec_i_pt() */

	if (!scst_pr_find_reg(cmd->dev, cmd->sess->transport_id, rel_tgt_id)) {
		__be64 action_key;
		struct scst_dev_registrant *reg;

		action_key = get_unaligned((__be64 *)&buffer[8]);

		reg = scst_pr_add_registrant(cmd->dev, cmd->sess->transport_id, rel_tgt_id,
					     action_key, false);
		if (!reg) {
			res = -ENOMEM;
			scst_set_busy(cmd);
			goto out;
		}

		list_add_tail(&reg->aux_list_entry, rollback_list);
	}

	res = 0;

out:
	TRACE_EXIT_RES(res);
	return res;
}

/* Add registrants for remote ports. Called with dev_pr_mutex locked, no IRQ. */
static int scst_register_remote_ports(struct scst_cmd *cmd, u8 *buffer, int buffer_size,
				      bool spec_i_pt, struct list_head *rollback_list)
{
	struct scst_dev_group *dg;
	struct scst_target_group *tg;
	struct scst_tg_tgt *tgtgt;
	int res = 0;

	scst_alua_lock();

	dg = scst_lookup_dg_by_dev(cmd->dev);
	if (!dg)
		goto out_unlock;

	list_for_each_entry(tg, &dg->tg_list, entry) {
		list_for_each_entry(tgtgt, &tg->tgt_list, entry) {
			/* Skip local target ports */
			if (tgtgt->tgt)
				continue;
			/* To do: check the initiator port transport ID. */
			if (tgtgt->rel_tgt_id == 0)
				continue;
			res = scst_pr_register_on_tgt_id(cmd, tgtgt->rel_tgt_id,
							 buffer, buffer_size,
							 spec_i_pt,
							 rollback_list);
			if (res != 0)
				goto out_unlock;
		}
	}
out_unlock:
	scst_alua_unlock();

	return res;
}

/* Register all target ports. Called with dev_pr_mutex locked, no IRQ. */
static int scst_pr_register_all_tg_pt(struct scst_cmd *cmd, u8 *buffer, int buffer_size,
				      bool spec_i_pt, struct list_head *rollback_list)
{
	int res = 0;
	struct scst_tgt_template *tgtt;
	u8 proto_id = cmd->sess->transport_id[0] & 0x0f;

	TRACE_ENTRY();

	scst_assert_pr_mutex_held(cmd->dev);

	/*
	 * We can't use scst_mutex here because the caller already holds
	 * dev_pr_mutex.
	 */
	mutex_lock(&scst_mutex2);

	list_for_each_entry(tgtt, &scst_template_list, scst_template_list_entry) {
		struct scst_tgt *tgt;

		if (!tgtt->get_initiator_port_transport_id)
			continue;

		TRACE_PR("tgtt %s, spec_i_pt %d", tgtt->name, spec_i_pt);

		list_for_each_entry(tgt, &tgtt->tgt_list, tgt_list_entry) {
			if (tgtt->get_initiator_port_transport_id(tgt, NULL, NULL) != proto_id)
				continue;
			if (tgt->rel_tgt_id == 0)
				continue;
			if (tgt->tgt_forward_dst) {
				TRACE_PR("ALL_TG_PT: skipping forwarding target %s",
					 tgt->tgt_name);
				continue;
			}
			TRACE_PR("tgt %s, rel_tgt_id %d",
				 tgt->tgt_name, tgt->rel_tgt_id);
			res = scst_pr_register_on_tgt_id(cmd, tgt->rel_tgt_id, buffer, buffer_size,
							 spec_i_pt, rollback_list);
			if (res != 0)
				goto out_unlock;
		}
	}

	res = scst_register_remote_ports(cmd, buffer, buffer_size, spec_i_pt,
					 rollback_list);

out_unlock:
	mutex_unlock(&scst_mutex2);

	TRACE_EXIT_RES(res);
	return res;
}

/* Called with dev_pr_mutex locked, no IRQ */
static int __scst_pr_register(struct scst_cmd *cmd, u8 *buffer, int buffer_size,
			      bool spec_i_pt, bool all_tg_pt)
{
	int res;
	struct scst_dev_registrant *reg, *treg;
	LIST_HEAD(rollback_list);

	TRACE_ENTRY();

	scst_assert_pr_mutex_held(cmd->dev);

	if (all_tg_pt) {
		res = scst_pr_register_all_tg_pt(cmd, buffer, buffer_size, spec_i_pt,
						 &rollback_list);
		if (res != 0)
			goto out_rollback;
	} else {
		res = scst_pr_register_on_tgt_id(cmd, cmd->sess->tgt->rel_tgt_id, buffer,
						 buffer_size, spec_i_pt, &rollback_list);
		if (res != 0)
			goto out_rollback;
	}

	list_for_each_entry(reg, &rollback_list, aux_list_entry)
		reg->rollback_key = 0;

out:
	TRACE_EXIT_RES(res);
	return res;

out_rollback:
	list_for_each_entry_safe(reg, treg, &rollback_list, aux_list_entry) {
		list_del(&reg->aux_list_entry);
		if (reg->rollback_key == 0) {
			scst_pr_remove_registrant(cmd->dev, reg);
		} else {
			reg->key = reg->rollback_key;
			reg->rollback_key = 0;
		}
	}
	goto out;
}

static void scst_pr_set_aptpl(struct scst_device *dev, bool requested)
{
	dev->pr_aptpl = requested || dev->force_pr_aptpl;
}

/* Called with dev_pr_mutex locked, no IRQ */
void scst_pr_register(struct scst_cmd *cmd, u8 *buffer, int buffer_size)
{
	int aptpl, spec_i_pt, all_tg_pt;
	__be64 key, action_key;
	struct scst_device *dev = cmd->dev;
	struct scst_tgt_dev *tgt_dev = cmd->tgt_dev;
	struct scst_session *sess = cmd->sess;
	struct scst_dev_registrant *reg;

	TRACE_ENTRY();

	scst_assert_pr_mutex_held(cmd->dev);

	aptpl = buffer[20] & 0x01;
	spec_i_pt = (buffer[20] >> 3) & 0x01;
	all_tg_pt = (buffer[20] >> 2) & 0x01;
	key = get_unaligned((__be64 *)&buffer[0]);
	action_key = get_unaligned((__be64 *)&buffer[8]);

	if (spec_i_pt == 0 && buffer_size != 24) {
		TRACE_PR("Invalid buffer size %d", buffer_size);
		scst_set_cmd_error(cmd, SCST_LOAD_SENSE(scst_sense_parameter_list_length_invalid));
		goto out;
	}

	reg = tgt_dev->registrant;

	TRACE_PR("Register: initiator %s/%d (%p), key %0llx, action_key %0llx (tgt_dev %p)",
		 debug_transport_id_to_initiator_name(sess->transport_id),
		 sess->tgt->rel_tgt_id, reg, be64_to_cpu(key),
		 be64_to_cpu(action_key), tgt_dev);

	if (!reg) {
		TRACE_PR("tgt_dev %p is not registered yet - registering",
			 tgt_dev);
		if (key) {
			TRACE_PR("Key must be zero on new registration");
			scst_set_cmd_error_status(cmd, SAM_STAT_RESERVATION_CONFLICT);
			goto out;
		}
		if (action_key) {
			int rc = __scst_pr_register(cmd, buffer, buffer_size, spec_i_pt,
						    all_tg_pt);
			if (rc != 0)
				goto out;
		} else {
			TRACE_PR("Doing nothing - action_key is zero");
		}
	} else {
		if (reg->key != key) {
			TRACE_PR("tgt_dev %p already registered - reservation key %0llx mismatch",
				 tgt_dev, be64_to_cpu(reg->key));
			scst_set_cmd_error_status(cmd, SAM_STAT_RESERVATION_CONFLICT);
			goto out;
		}
		if (spec_i_pt) {
			TRACE_PR("spec_i_pt must be zero in this case");
			scst_set_invalid_field_in_parm_list(cmd, 20,
							    SCST_INVAL_FIELD_BIT_OFFS_VALID | 3);
			goto out;
		}
		if (action_key == 0) {
			if (all_tg_pt)
				scst_pr_unregister_all_tg_pt(dev, sess->transport_id);
			else
				scst_pr_unregister(dev, reg);
		} else {
			reg->key = action_key;
		}
	}

	dev->pr_generation++;

	scst_pr_set_aptpl(dev, aptpl);

	scst_pr_dump_prs(dev, false);

out:
	TRACE_EXIT();
}

/* Called with dev_pr_mutex locked, no IRQ */
void scst_pr_register_and_ignore(struct scst_cmd *cmd, u8 *buffer, int buffer_size)
{
	int aptpl, all_tg_pt;
	__be64 action_key;
	struct scst_dev_registrant *reg = NULL;
	struct scst_device *dev = cmd->dev;
	struct scst_tgt_dev *tgt_dev = cmd->tgt_dev;
	struct scst_session *sess = cmd->sess;

	TRACE_ENTRY();

	scst_assert_pr_mutex_held(cmd->dev);

	aptpl = buffer[20] & 0x01;
	all_tg_pt = (buffer[20] >> 2) & 0x01;
	action_key = get_unaligned((__be64 *)&buffer[8]);

	if (buffer_size != 24) {
		TRACE_PR("Invalid buffer size %d", buffer_size);
		scst_set_cmd_error(cmd, SCST_LOAD_SENSE(scst_sense_parameter_list_length_invalid));
		goto out;
	}

	reg = tgt_dev->registrant;

	TRACE_PR("Register and ignore: initiator %s/%d (%p), action_key %016llx (tgt_dev %p)",
		 debug_transport_id_to_initiator_name(sess->transport_id),
		 sess->tgt->rel_tgt_id, reg, be64_to_cpu(action_key), tgt_dev);

	if (!reg) {
		TRACE_PR("Tgt_dev %p is not registered yet - trying to register", tgt_dev);
		if (action_key) {
			int rc = __scst_pr_register(cmd, buffer, buffer_size, false, all_tg_pt);

			if (rc != 0)
				goto out;
		} else {
			TRACE_PR("Doing nothing, action_key is zero");
		}
	} else {
		if (action_key == 0) {
			if (all_tg_pt)
				scst_pr_unregister_all_tg_pt(dev, sess->transport_id);
			else
				scst_pr_unregister(dev, reg);
		} else {
			reg->key = action_key;
		}
	}

	dev->pr_generation++;

	scst_pr_set_aptpl(dev, aptpl);

	scst_pr_dump_prs(dev, false);

out:
	TRACE_EXIT();
}

/* Called with dev_pr_mutex locked, no IRQ */
void scst_pr_register_and_move(struct scst_cmd *cmd, u8 *buffer, int buffer_size)
{
	int aptpl;
	int unreg;
	unsigned int tid_buffer_size;
	__be64 key, action_key;
	struct scst_device *dev = cmd->dev;
	struct scst_tgt_dev *tgt_dev = cmd->tgt_dev;
	const struct scst_session *sess = cmd->sess;
	struct scst_dev_registrant *reg, *reg_move;
	const u8 *transport_id = NULL;
	u8 *transport_id_move = NULL;
	u16 rel_tgt_id_move;

	TRACE_ENTRY();

	scst_assert_pr_mutex_held(cmd->dev);

	aptpl = buffer[17] & 0x01;
	key = get_unaligned((__be64 *)&buffer[0]);
	action_key = get_unaligned((__be64 *)&buffer[8]);
	unreg = (buffer[17] >> 1) & 0x01;
	tid_buffer_size = get_unaligned_be32(&buffer[20]);

	if ((tid_buffer_size + 24) > buffer_size) {
		TRACE_PR("Invalid buffer size %d (%d)",
			 buffer_size, tid_buffer_size + 24);
		scst_set_cmd_error(cmd, SCST_LOAD_SENSE(scst_sense_invalid_field_in_parm_list));
		goto out;
	}

	if (tid_buffer_size < 24) {
		TRACE_PR("Transport id buffer too small");
		scst_set_invalid_field_in_parm_list(cmd, 20, 0);
		goto out;
	}

	reg = tgt_dev->registrant;
	/* We already checked reg is not NULL */
	if (reg->key != key) {
		TRACE_PR("Registrant's %s/%d (%p) key %016llx mismatch with %016llx (tgt_dev %p)",
			 debug_transport_id_to_initiator_name(reg->transport_id),
			 reg->rel_tgt_id, reg, be64_to_cpu(reg->key),
			 be64_to_cpu(key), tgt_dev);
		scst_set_cmd_error_status(cmd, SAM_STAT_RESERVATION_CONFLICT);
		goto out;
	}

	if (!dev->pr_is_set) {
		TRACE_PR("There must be a PR");
		scst_set_cmd_error(cmd, SCST_LOAD_SENSE(scst_sense_invalid_field_in_cdb));
		goto out;
	}

	/*
	 * This check also required by table "PERSISTENT RESERVE OUT service
	 * actions that are allowed in the presence of various reservations".
	 */
	if (!scst_pr_is_holder(dev, reg)) {
		TRACE_PR("Registrant %s/%d (%p) is not a holder (tgt_dev %p)",
			 debug_transport_id_to_initiator_name(reg->transport_id),
			 reg->rel_tgt_id, reg, tgt_dev);
		scst_set_cmd_error_status(cmd, SAM_STAT_RESERVATION_CONFLICT);
		goto out;
	}

	if (action_key == 0) {
		TRACE_PR("Action key must be non-zero");
		scst_set_invalid_field_in_cdb(cmd, 8, 0);
		goto out;
	}

	transport_id = sess->transport_id;
	transport_id_move = (u8 *)&buffer[24];
	rel_tgt_id_move = get_unaligned_be16(&buffer[18]);

	if ((scst_tid_size(transport_id_move) + 24) > buffer_size) {
		TRACE_PR("Invalid buffer size %d (%d)",
			 buffer_size, scst_tid_size(transport_id_move) + 24);
		scst_set_cmd_error(cmd, SCST_LOAD_SENSE(scst_sense_invalid_field_in_parm_list));
		goto out;
	}

	if (!tid_secure(transport_id_move, buffer_size - 24)) {
		TRACE_PR("Transport ID length %d exceeds buffer size %d",
			 scst_tid_size(transport_id_move), buffer_size - 24);
		scst_set_cmd_error(cmd, SCST_LOAD_SENSE(scst_sense_invalid_field_in_parm_list));
		goto out;
	}

	if (dev->pr_type == TYPE_WRITE_EXCLUSIVE_ALL_REG ||
	    dev->pr_type == TYPE_EXCLUSIVE_ACCESS_ALL_REG) {
		TRACE_PR("Unable to finish operation due to wrong reservation type %02x",
			 dev->pr_type);
		scst_set_cmd_error_status(cmd, SAM_STAT_RESERVATION_CONFLICT);
		goto out;
	}

	if (tid_equal(transport_id, transport_id_move)) {
		TRACE_PR("Equal transport id's");
		scst_set_invalid_field_in_parm_list(cmd, 24, 0);
		goto out;
	}

	reg_move = scst_pr_find_reg(dev, transport_id_move, rel_tgt_id_move);
	if (!reg_move) {
		reg_move = scst_pr_add_registrant(dev, transport_id_move, rel_tgt_id_move,
						  action_key, false);
		if (!reg_move) {
			scst_set_busy(cmd);
			goto out;
		}
	} else if (reg_move->key != action_key) {
		TRACE_PR("Changing key for reg %p", reg);
		reg_move->key = action_key;
	}

	TRACE_PR("Register and move: from initiator %s/%d (%p, tgt_dev %p) to initiator %s/%d (%p, tgt_dev %p), key %016llx (unreg %d)",
		 debug_transport_id_to_initiator_name(reg->transport_id),
		 reg->rel_tgt_id, reg, reg->tgt_dev,
		 debug_transport_id_to_initiator_name(transport_id_move),
		 rel_tgt_id_move, reg_move, reg_move->tgt_dev, be64_to_cpu(action_key), unreg);

	/* Move the holder */
	scst_pr_set_holder(dev, reg_move, dev->pr_scope, dev->pr_type);

	if (unreg)
		scst_pr_remove_registrant(dev, reg);

	dev->pr_generation++;

	scst_pr_set_aptpl(dev, aptpl);

	scst_pr_dump_prs(dev, false);

out:
	TRACE_EXIT();
}

/* Called with dev_pr_mutex locked, no IRQ */
void scst_pr_reserve(struct scst_cmd *cmd, u8 *buffer, int buffer_size)
{
	u8 scope, type;
	__be64 key;
	struct scst_device *dev = cmd->dev;
	struct scst_tgt_dev *tgt_dev = cmd->tgt_dev;
	struct scst_dev_registrant *reg;

	TRACE_ENTRY();

	scst_assert_pr_mutex_held(dev);

	key = get_unaligned((__be64 *)&buffer[0]);
	scope = cmd->cdb[2] >> 4;
	type = cmd->cdb[2] & 0x0f;

	if (buffer_size != 24) {
		TRACE_PR("Invalid buffer size %d", buffer_size);
		scst_set_cmd_error(cmd, SCST_LOAD_SENSE(scst_sense_parameter_list_length_invalid));
		goto out;
	}

	if (!scst_pr_type_valid(type)) {
		TRACE_PR("Invalid reservation type %d", type);
		scst_set_invalid_field_in_cdb(cmd, 2, SCST_INVAL_FIELD_BIT_OFFS_VALID);
		goto out;
	}

	if (scope != SCOPE_LU) {
		TRACE_PR("Invalid reservation scope %d", scope);
		scst_set_invalid_field_in_cdb(cmd, 2, SCST_INVAL_FIELD_BIT_OFFS_VALID | 4);
		goto out;
	}

	reg = tgt_dev->registrant;

	TRACE_PR("Reserve: initiator %s/%d (%p), key %016llx, scope %d, type %d (tgt_dev %p)",
		 debug_transport_id_to_initiator_name(cmd->sess->transport_id),
		 cmd->sess->tgt->rel_tgt_id, reg, be64_to_cpu(key), scope, type, tgt_dev);

	/* We already checked reg is not NULL */
	if (reg->key != key) {
		TRACE_PR("Registrant's %p key %016llx mismatch with %016llx",
			 reg, be64_to_cpu(reg->key), be64_to_cpu(key));
		scst_set_cmd_error_status(cmd, SAM_STAT_RESERVATION_CONFLICT);
		goto out;
	}

	if (!dev->pr_is_set) {
		scst_pr_set_holder(dev, reg, scope, type);
	} else {
		if (!scst_pr_is_holder(dev, reg)) {
			/*
			 * This check also required by table "PERSISTENT
			 * RESERVE OUT service actions that are allowed in the
			 * presence of various reservations".
			 */
			TRACE_PR("Only holder can override - reg %p is not a holder", reg);
			scst_set_cmd_error_status(cmd, SAM_STAT_RESERVATION_CONFLICT);
			goto out;
		} else {
			if (dev->pr_scope != scope || dev->pr_type != type) {
				TRACE_PR("Error overriding scope or type for reg %p", reg);
				scst_set_cmd_error_status(cmd, SAM_STAT_RESERVATION_CONFLICT);
				goto out;
			} else {
				TRACE_PR("Do nothing: reservation of reg %p is the same", reg);
			}
		}
	}

	scst_pr_dump_prs(dev, false);

out:
	TRACE_EXIT();
}

/* Called with dev_pr_mutex locked, no IRQ */
void scst_pr_release(struct scst_cmd *cmd, u8 *buffer, int buffer_size)
{
	int scope, type;
	__be64 key;
	struct scst_device *dev = cmd->dev;
	struct scst_tgt_dev *tgt_dev = cmd->tgt_dev;
	struct scst_dev_registrant *reg;
	u8 cur_pr_type;

	TRACE_ENTRY();

	scst_assert_pr_mutex_held(dev);

	key = get_unaligned((__be64 *)&buffer[0]);
	scope = cmd->cdb[2] >> 4;
	type = cmd->cdb[2] & 0x0f;

	if (buffer_size != 24) {
		TRACE_PR("Invalid buffer size %d", buffer_size);
		scst_set_cmd_error(cmd, SCST_LOAD_SENSE(scst_sense_parameter_list_length_invalid));
		goto out;
	}

	if (!dev->pr_is_set) {
		TRACE_PR("There is no PR - do nothing");
		goto out;
	}

	reg = tgt_dev->registrant;

	TRACE_PR("Release: initiator %s/%d (%p), key %016llx, scope %d, type %d (tgt_dev %p)",
		 debug_transport_id_to_initiator_name(cmd->sess->transport_id),
		 cmd->sess->tgt->rel_tgt_id, reg, be64_to_cpu(key), scope, type, tgt_dev);

	/* We already checked reg is not NULL */
	if (reg->key != key) {
		TRACE_PR("Registrant's %p key %016llx mismatch with %016llx",
			 reg, be64_to_cpu(reg->key), be64_to_cpu(key));
		scst_set_cmd_error_status(cmd, SAM_STAT_RESERVATION_CONFLICT);
		goto out;
	}

	if (!scst_pr_is_holder(dev, reg)) {
		TRACE_PR("Registrant %p is not a holder - do nothing", reg);
		goto out;
	}

	if (dev->pr_scope != scope || dev->pr_type != type) {
		TRACE_PR("Released scope or type do not match with holder");
		scst_set_cmd_error(cmd, SCST_LOAD_SENSE(scst_sense_invalid_release));
		goto out;
	}

	cur_pr_type = dev->pr_type; /* it will be cleared */

	scst_pr_clear_reservation(dev);

	switch (cur_pr_type) {
	case TYPE_WRITE_EXCLUSIVE_REGONLY:
	case TYPE_EXCLUSIVE_ACCESS_REGONLY:
	case TYPE_WRITE_EXCLUSIVE_ALL_REG:
	case TYPE_EXCLUSIVE_ACCESS_ALL_REG:
		scst_pr_send_ua_all(dev, reg, SCST_LOAD_SENSE(scst_sense_reservation_released));
	}

	scst_pr_dump_prs(dev, false);

out:
	TRACE_EXIT();
}

/* Called with dev_pr_mutex locked, no IRQ */
void scst_pr_clear(struct scst_cmd *cmd, u8 *buffer, int buffer_size)
{
	__be64 key;
	struct scst_device *dev = cmd->dev;
	struct scst_tgt_dev *tgt_dev = cmd->tgt_dev;
	struct scst_dev_registrant *reg, *r, *t;

	TRACE_ENTRY();

	scst_assert_pr_mutex_held(dev);

	key = get_unaligned((__be64 *)&buffer[0]);

	if (buffer_size != 24) {
		TRACE_PR("Invalid buffer size %d", buffer_size);
		scst_set_cmd_error(cmd, SCST_LOAD_SENSE(scst_sense_parameter_list_length_invalid));
		goto out;
	}

	reg = tgt_dev->registrant;

	TRACE_PR("Clear: initiator %s/%d (%p), key %016llx (tgt_dev %p)",
		 debug_transport_id_to_initiator_name(cmd->sess->transport_id),
		 cmd->sess->tgt->rel_tgt_id, reg, be64_to_cpu(key), tgt_dev);

	/* We already checked reg is not NULL */
	if (reg->key != key) {
		TRACE_PR("Registrant's %p key %016llx mismatch with %016llx",
			 reg, be64_to_cpu(reg->key), be64_to_cpu(key));
		scst_set_cmd_error_status(cmd, SAM_STAT_RESERVATION_CONFLICT);
		goto out;
	}

	scst_pr_send_ua_all(dev, reg, SCST_LOAD_SENSE(scst_sense_reservation_preempted));

	list_for_each_entry_safe(r, t, &dev->dev_registrants_list, dev_registrants_list_entry)
		scst_pr_remove_registrant(dev, r);

	dev->pr_generation++;

	scst_pr_dump_prs(dev, false);

out:
	TRACE_EXIT();
}

static void scst_pr_do_preempt(struct scst_cmd *cmd, u8 *buffer, int buffer_size, bool abort)
{
	__be64 key, action_key;
	int scope, type;
	struct scst_device *dev = cmd->dev;
	struct scst_tgt_dev *tgt_dev = cmd->tgt_dev;
	struct scst_dev_registrant *reg, *r, *rt;
	int existing_pr_type = dev->pr_type;
	int existing_pr_scope = dev->pr_scope;
	LIST_HEAD(preempt_list);

	TRACE_ENTRY();

	if (buffer_size != 24) {
		TRACE_PR("Invalid buffer size %d", buffer_size);
		scst_set_cmd_error(cmd, SCST_LOAD_SENSE(scst_sense_parameter_list_length_invalid));
		goto out;
	}

	key = get_unaligned((__be64 *)&buffer[0]);
	action_key = get_unaligned((__be64 *)&buffer[8]);
	scope = cmd->cdb[2] >> 4;
	type = cmd->cdb[2] & 0x0f;

	/*
	 * TYPE is validated only on the paths that establish a reservation.
	 * When PREEMPT merely removes registrations (no reservation is held, or
	 * the service action key does not identify the holder), SPC-4 ignores
	 * TYPE, so a reserved value must not fail the command.
	 */

	reg = tgt_dev->registrant;

	TRACE_PR("Preempt%s: initiator %s/%d (%p), key %016llx, action_key %016llx, scope %x type %x (tgt_dev %p)",
		 abort ? " and abort" : "",
		 debug_transport_id_to_initiator_name(cmd->sess->transport_id),
		 cmd->sess->tgt->rel_tgt_id, reg, be64_to_cpu(key),
		 be64_to_cpu(action_key), scope, type, tgt_dev);

	/* We already checked reg is not NULL */
	if (reg->key != key) {
		TRACE_PR("Registrant's %p key %016llx mismatch with %016llx",
			 reg, be64_to_cpu(reg->key), be64_to_cpu(key));
		scst_set_cmd_error_status(cmd, SAM_STAT_RESERVATION_CONFLICT);
		goto out;
	}

	if (!dev->pr_is_set) {
		scst_pr_find_registrants_list_key(dev, action_key, &preempt_list);
		if (list_empty(&preempt_list))
			goto out_error;
		list_for_each_entry_safe(r, rt, &preempt_list, aux_list_entry) {
			if (abort)
				scst_pr_abort_reg(dev, cmd, r);
			/* Only the unit attention is skipped for the caller. */
			if (r != reg)
				scst_pr_send_ua_reg(dev, r,
						    /*
						     * checkpatch-suppress LONG_LINE ; Keep the
						     * complete symbolic sense name.
						     */
						    SCST_LOAD_SENSE(scst_sense_registrations_preempted));
			scst_pr_remove_registrant(dev, r);
		}
		goto done;
	}

	if (dev->pr_type == TYPE_WRITE_EXCLUSIVE_ALL_REG ||
	    dev->pr_type == TYPE_EXCLUSIVE_ACCESS_ALL_REG) {
		if (action_key == 0) {
			if (!scst_pr_type_valid(type)) {
				TRACE_PR("Invalid reservation type %d", type);
				scst_set_invalid_field_in_cdb(cmd, 2,
							      SCST_INVAL_FIELD_BIT_OFFS_VALID);
				goto out;
			}
			scst_pr_find_registrants_list_all(dev, reg, &preempt_list);
			list_for_each_entry_safe(r, rt, &preempt_list, aux_list_entry) {
				sBUG_ON(r == reg);
				if (abort)
					scst_pr_abort_reg(dev, cmd, r);
				scst_pr_send_ua_reg(dev, r,
						    /*
						     * checkpatch-suppress LONG_LINE ; Keep the
						     * complete symbolic sense name.
						     */
						    SCST_LOAD_SENSE(scst_sense_registrations_preempted));
				scst_pr_remove_registrant(dev, r);
			}
			scst_pr_set_holder(dev, reg, scope, type);
		} else {
			scst_pr_find_registrants_list_key(dev, action_key, &preempt_list);
			if (list_empty(&preempt_list))
				goto out_error;
			list_for_each_entry_safe(r, rt, &preempt_list, aux_list_entry) {
				if (abort)
					scst_pr_abort_reg(dev, cmd, r);
				/* Only the unit attention is skipped for the caller. */
				if (r != reg)
					scst_pr_send_ua_reg(dev, r,
							    /*
							     * checkpatch-suppress LONG_LINE ; Keep
							     * the complete symbolic sense name.
							     */
							    SCST_LOAD_SENSE(scst_sense_registrations_preempted));
				scst_pr_remove_registrant(dev, r);
			}
		}
		goto done;
	}

	if (dev->pr_holder->key != action_key) {
		if (action_key == 0) {
			scst_set_invalid_field_in_parm_list(cmd, 8, 0);
			goto out;
		} else {
			scst_pr_find_registrants_list_key(dev, action_key, &preempt_list);
			if (list_empty(&preempt_list))
				goto out_error;
			list_for_each_entry_safe(r, rt, &preempt_list, aux_list_entry) {
				if (abort)
					scst_pr_abort_reg(dev, cmd, r);
				if (r != reg)
					scst_pr_send_ua_reg(dev, r,
							    /*
							     * checkpatch-suppress LONG_LINE ; Keep
							     * the complete symbolic sense name.
							     */
							    SCST_LOAD_SENSE(scst_sense_registrations_preempted));
				scst_pr_remove_registrant(dev, r);
			}
			goto done;
		}
	}

	/* Reservation transfer: TYPE is applied here, so it must be valid. */
	if (!scst_pr_type_valid(type)) {
		TRACE_PR("Invalid reservation type %d", type);
		scst_set_invalid_field_in_cdb(cmd, 2, SCST_INVAL_FIELD_BIT_OFFS_VALID);
		goto out;
	}

	scst_pr_find_registrants_list_key(dev, action_key, &preempt_list);

	list_for_each_entry_safe(r, rt, &preempt_list, aux_list_entry) {
		if (abort)
			scst_pr_abort_reg(dev, cmd, r);
		if (r != reg) {
			scst_pr_send_ua_reg(dev, r,
					    SCST_LOAD_SENSE(scst_sense_registrations_preempted));
			scst_pr_remove_registrant(dev, r);
		}
	}

	scst_pr_set_holder(dev, reg, scope, type);

	if (existing_pr_type != type || existing_pr_scope != scope) {
		list_for_each_entry(r, &dev->dev_registrants_list, dev_registrants_list_entry) {
			if (r != reg)
				scst_pr_send_ua_reg(dev, r,
						    /*
						     * checkpatch-suppress LONG_LINE ; Keep the
						     * complete symbolic sense name.
						     */
						    SCST_LOAD_SENSE(scst_sense_reservation_released));
		}
	}

done:
	dev->pr_generation++;

	scst_pr_dump_prs(dev, false);

out:
	TRACE_EXIT();
	return;

out_error:
	TRACE_PR("Invalid key %016llx", be64_to_cpu(action_key));
	scst_set_cmd_error_status(cmd, SAM_STAT_RESERVATION_CONFLICT);
	goto out;
}

/* Called with dev_pr_mutex locked, no IRQ */
void scst_pr_preempt(struct scst_cmd *cmd, u8 *buffer, int buffer_size)
{
	TRACE_ENTRY();

	scst_assert_pr_mutex_held(cmd->dev);

	scst_pr_do_preempt(cmd, buffer, buffer_size, false);

	TRACE_EXIT();
}

static void scst_cmd_done_pr_preempt(struct scst_cmd *cmd, int next_state,
				     enum scst_exec_context pref_context)
{
	void (*saved_cmd_done)(struct scst_cmd *cmd, int next_state,
			       enum scst_exec_context pref_context);

	TRACE_ENTRY();

	if (!atomic_dec_and_test(&cmd->pr_abort_counter->pr_abort_pending_cnt))
		goto out;

	saved_cmd_done = cmd->pr_abort_counter->saved_cmd_done;
	kfree(cmd->pr_abort_counter);
	cmd->pr_abort_counter = NULL;

	saved_cmd_done(cmd, next_state, pref_context);

out:
	TRACE_EXIT();
}

/*
 * Called with dev_pr_mutex locked, no IRQ. Expects session_list_lock
 * not locked
 */
void scst_pr_preempt_and_abort(struct scst_cmd *cmd, u8 *buffer, int buffer_size)
{
	TRACE_ENTRY();

	scst_assert_pr_mutex_held(cmd->dev);

	cmd->pr_abort_counter = kzalloc_obj(*cmd->pr_abort_counter);
	if (!cmd->pr_abort_counter) {
		PRINT_ERROR("Unable to allocate PR abort counter (size %zd)",
			    sizeof(*cmd->pr_abort_counter));
		scst_set_busy(cmd);
		goto out;
	}

	/* 1 to protect cmd from be done by the TM thread too early */
	atomic_set(&cmd->pr_abort_counter->pr_abort_pending_cnt, 1);
	atomic_set(&cmd->pr_abort_counter->pr_aborting_cnt, 1);
	init_completion(&cmd->pr_abort_counter->pr_aborting_cmpl);

	cmd->pr_abort_counter->saved_cmd_done = cmd->scst_cmd_done;
	cmd->scst_cmd_done = scst_cmd_done_pr_preempt;

	scst_pr_do_preempt(cmd, buffer, buffer_size, true);

	if (!atomic_dec_and_test(&cmd->pr_abort_counter->pr_aborting_cnt))
		wait_for_completion(&cmd->pr_abort_counter->pr_aborting_cmpl);

out:
	TRACE_EXIT();
}

/* Checks if this is a Compatible Reservation Handling (CRH) case */
bool scst_pr_crh_case(struct scst_cmd *cmd)
{
	bool allowed;
	const struct scst_device *dev = cmd->dev;
	struct scst_tgt_dev *tgt_dev = cmd->tgt_dev;
	struct scst_dev_registrant *reg;
	u8 type;

	TRACE_ENTRY();

	TRACE_DBG("Test if there is a CRH case for command %s (%s) from %s",
		  cmd->op_name, scst_get_opcode_name(cmd), cmd->sess->initiator_name);

	if (!dev->pr_is_set) {
		TRACE_PR("PR not set");
		allowed = false;
		goto out;
	}

	reg = tgt_dev->registrant;
	type = dev->pr_type;

	switch (type) {
	case TYPE_WRITE_EXCLUSIVE:
	case TYPE_EXCLUSIVE_ACCESS:
		WARN_ON(!dev->pr_holder);
		if (reg == dev->pr_holder)
			allowed = true;
		else
			allowed = false;
		break;

	case TYPE_WRITE_EXCLUSIVE_REGONLY:
	case TYPE_EXCLUSIVE_ACCESS_REGONLY:
	case TYPE_WRITE_EXCLUSIVE_ALL_REG:
	case TYPE_EXCLUSIVE_ACCESS_ALL_REG:
		allowed = reg;
		break;

	default:
		PRINT_ERROR("Invalid PR type %x", type);
		allowed = false;
		break;
	}

	if (!allowed)
		TRACE_PR("Command %s (%s) from %s rejected due to not CRH reservation",
			 cmd->op_name, scst_get_opcode_name(cmd), cmd->sess->initiator_name);
	else
		TRACE_DBG("Command %s (%s) from %s is allowed to execute due to CRH",
			  cmd->op_name, scst_get_opcode_name(cmd), cmd->sess->initiator_name);

out:
	TRACE_EXIT_RES(allowed);
	return allowed;
}

/* Check if command allowed in presence of reservation */
bool scst_pr_is_cmd_allowed(struct scst_cmd *cmd)
{
	bool allowed;
	struct scst_device *dev = cmd->dev;
	const struct scst_tgt_dev *tgt_dev = cmd->tgt_dev;
	const struct scst_dev_registrant *reg;
	u8 type;

	TRACE_ENTRY();

	scst_pr_read_lock(dev);

	TRACE_DBG("Testing if command %s (%s) from %s allowed to execute",
		  cmd->op_name, scst_get_opcode_name(cmd), cmd->sess->initiator_name);

	/* Recheck, because it can change while we were waiting for the lock */
	if (unlikely(!dev->pr_is_set)) {
		allowed = true;
		goto out_unlock;
	}

	reg = tgt_dev->registrant;
	type = dev->pr_type;

	switch (type) {
	case TYPE_WRITE_EXCLUSIVE:
		if (reg && reg == dev->pr_holder)
			allowed = true;
		else
			allowed = (cmd->op_flags & SCST_WRITE_EXCL_ALLOWED) != 0;
		break;

	case TYPE_EXCLUSIVE_ACCESS:
		if (reg && reg == dev->pr_holder)
			allowed = true;
		else
			allowed = (cmd->op_flags & SCST_EXCL_ACCESS_ALLOWED) != 0;
		break;

	case TYPE_WRITE_EXCLUSIVE_REGONLY:
	case TYPE_WRITE_EXCLUSIVE_ALL_REG:
		if (reg)
			allowed = true;
		else
			allowed = (cmd->op_flags & SCST_WRITE_EXCL_ALLOWED) != 0;
		break;

	case TYPE_EXCLUSIVE_ACCESS_REGONLY:
	case TYPE_EXCLUSIVE_ACCESS_ALL_REG:
		if (reg)
			allowed = true;
		else
			allowed = (cmd->op_flags & SCST_EXCL_ACCESS_ALLOWED) != 0;
		break;

	default:
		PRINT_ERROR("Invalid PR type %x", type);
		allowed = false;
		break;
	}

	if (!allowed)
		TRACE_PR("Command %s (%s) from %s rejected due to PR",
			 cmd->op_name, scst_get_opcode_name(cmd),
			 cmd->sess->initiator_name);
	else
		TRACE_DBG("Command %s (%s) from %s is allowed to execute",
			  cmd->op_name, scst_get_opcode_name(cmd),
			  cmd->sess->initiator_name);

out_unlock:
	scst_pr_read_unlock(dev);

	TRACE_EXIT_RES(allowed);
	return allowed;
}

/* Called with dev_pr_mutex locked, no IRQ */
void scst_pr_read_keys(struct scst_cmd *cmd, u8 *buffer, int buffer_size)
{
	int offset = 0, size, size_max;
	struct scst_device *dev = cmd->dev;
	struct scst_dev_registrant *reg;

	TRACE_ENTRY();

	scst_assert_pr_mutex_held(dev);

	if (buffer_size < 8) {
		TRACE_PR("buffer_size too small: %d. expected >= 8 (buffer %p)",
			 buffer_size, buffer);
		goto skip;
	}

	TRACE_PR("Read Keys (dev %s): PRGen %d",
		 dev->virt_name, dev->pr_generation);

	put_unaligned_be32(dev->pr_generation, &buffer[0]);

	offset = 8;
	size = 0;
	size_max = buffer_size - 8;

	list_for_each_entry(reg, &dev->dev_registrants_list, dev_registrants_list_entry) {
		if (size_max - size >= 8) {
			TRACE_PR("Read Keys (dev %s): key 0x%llx",
				 dev->virt_name, reg->key);

			WARN_ON(reg->key == 0);

			put_unaligned(reg->key, (__be64 *)&buffer[offset]);

			offset += 8;
		}
		size += 8;
	}

	put_unaligned_be32(size, &buffer[4]);

skip:
	scst_set_resp_data_len(cmd, offset);

	TRACE_EXIT();
}

/* Called with dev_pr_mutex locked, no IRQ */
void scst_pr_read_reservation(struct scst_cmd *cmd, u8 *buffer, int buffer_size)
{
	struct scst_device *dev = cmd->dev;
	u8 b[24] = { };
	int size = 0;

	TRACE_ENTRY();

	scst_assert_pr_mutex_held(dev);

	if (buffer_size < 8) {
		TRACE_PR("buffer_size too small: %d. expected >= 8 (buffer %p)",
			 buffer_size, buffer);
		goto out;
	}

	put_unaligned_be32(dev->pr_generation, &b[0]);

	if (!dev->pr_is_set) {
		TRACE_PR("Read Reservation: no reservations for dev %s",
			 dev->virt_name);
		b[4] =
		b[5] =
		b[6] =
		b[7] = 0;

		size = 8;
	} else {
		__be64 key = dev->pr_holder ? dev->pr_holder->key : 0;

		TRACE_PR("Read Reservation: dev %s, holder %p, key 0x%llx, scope %d, type %d",
			 dev->virt_name, dev->pr_holder,
			 be64_to_cpu(key), dev->pr_scope, dev->pr_type);

		b[4] =
		b[5] =
		b[6] = 0;
		b[7] = 0x10;

		put_unaligned(key, (__be64 *)&b[8]);
		b[21] = dev->pr_scope << 4 | dev->pr_type;

		size = 24;
	}

out:
	size = min(size, buffer_size);
	memcpy(buffer, b, size);
	memset(buffer + size, 0, buffer_size - size);
	scst_set_resp_data_len(cmd, size);

	TRACE_EXIT();
}

/* Called with dev_pr_mutex locked, no IRQ */
void scst_pr_report_caps(struct scst_cmd *cmd, u8 *buffer, int buffer_size)
{
	int offset = 0;
	unsigned int crh = 1;
	unsigned int atp_c = 1;
	unsigned int sip_c = 1;
	unsigned int ptpl_c = 1;
	struct scst_device *dev = cmd->dev;

	TRACE_ENTRY();

	scst_assert_pr_mutex_held(dev);

	if (buffer_size < 8) {
		TRACE_PR("buffer_size too small: %d. expected >= 8 (buffer %p)",
			 buffer_size, buffer);
		goto skip;
	}

	TRACE_PR("Reporting capabilities (dev %s):  crh %x, sip_c %x, atp_c %x, ptpl_c %x, pr_aptpl %x",
		 dev->virt_name, crh, sip_c, atp_c, ptpl_c, dev->pr_aptpl);

	buffer[0] = 0;
	buffer[1] = 8;

	buffer[2] = crh << 4 | sip_c << 3 | atp_c << 2 | ptpl_c;
	buffer[3] = (1 << 7) | (4 << 4) | (dev->pr_aptpl > 0 ? 1 : 0);

	/* All commands supported */
	buffer[4] = 0xEA;
	buffer[5] = 0x1;

	offset += 8;

skip:
	scst_set_resp_data_len(cmd, offset);

	TRACE_EXIT();
}

/* Called with dev_pr_mutex locked, no IRQ */
void scst_pr_read_full_status(struct scst_cmd *cmd, u8 *buffer, int buffer_size)
{
	int offset = 0;
	size_t size, size_max;
	struct scst_device *dev = cmd->dev;
	struct scst_dev_registrant *reg;

	TRACE_ENTRY();

	scst_assert_pr_mutex_held(cmd->dev);

	/* A target-supplied SG entry can exceed the CDB allocation. */
	buffer_size = min(buffer_size, cmd->bufflen);
	if (buffer_size < 8)
		goto skip;

	put_unaligned_be32(dev->pr_generation, &buffer[0]);
	offset += 8;

	size = 0;
	size_max = buffer_size - 8;

	list_for_each_entry(reg, &dev->dev_registrants_list, dev_registrants_list_entry) {
		const u32 ts = scst_tid_size(reg->transport_id);
		const u32 rec_len = 24 + ts;

		/* Report the full length, but only return a prefix of whole records. */
		size += rec_len;
		if (size <= size_max) {
			memset(&buffer[offset], 0, rec_len);

			put_unaligned(reg->key, (__be64 *)(&buffer[offset]));

			if (dev->pr_is_set && scst_pr_is_holder(dev, reg)) {
				buffer[offset + 12] = 1;
				buffer[offset + 13] = (dev->pr_scope << 4) | dev->pr_type;
			}

			put_unaligned_be16(reg->rel_tgt_id,
					   &buffer[offset + 18]);
			put_unaligned_be32(ts, &buffer[offset + 20]);

			memcpy(&buffer[offset + 24], reg->transport_id, ts);

			offset += rec_len;
		}
	}

	put_unaligned_be32(size, &buffer[4]);

skip:
	scst_set_resp_data_len(cmd, offset);

	TRACE_EXIT();
}

/*
 * --- PR state serialisation / deserialisation ---
 *
 * Text format (version 1):
 *   version 1
 *   generation <decimal>
 *   reservation <type_hex2> <scope_hex2>    (only present when pr_is_set)
 *   registrant <rel_tgt_id_dec> <key_hex16> <holder_0_or_1> <tid_len_dec> <tid_hex>
 *   ...
 *
 * The generation counter is preserved so initiators that cached the previous
 * value are not confused by a generation reset after failover.
 *
 * Both sysfs and dev_disk use a single page. A partial list of registrants
 * must never be reported as a complete snapshot.
 */

/**
 * scst_pr_state_show - serialise in-memory PR state to a text buffer.
 * @dev:      SCST device whose PR state to serialise.
 * @buf:      Destination buffer.
 * @buf_size: Size of @buf in bytes.
 *
 * Must be called under dev_pr_mutex.
 * Returns the number of bytes written excluding the trailing NUL, or
 * -EOVERFLOW if the complete snapshot and its NUL do not fit.
 */
ssize_t scst_pr_state_show(struct scst_device *dev, char *buf, size_t buf_size)
{
	struct scst_dev_registrant *reg;
	size_t pos;

	scst_assert_pr_mutex_held(dev);

	pos = snprintf(buf, buf_size, "version 1\ngeneration %u\n", dev->pr_generation);
	if (pos >= buf_size)
		return -EOVERFLOW;

	if (dev->pr_is_set) {
		pos += snprintf(buf + pos, buf_size - pos, "reservation %02x %02x\n",
				(unsigned int)dev->pr_type, (unsigned int)dev->pr_scope);
		if (pos >= buf_size)
			return -EOVERFLOW;
	}

	list_for_each_entry(reg, &dev->dev_registrants_list,
			    dev_registrants_list_entry) {
		u32 tid_size = scst_tid_size(reg->transport_id);
		u8 holder = scst_pr_is_holder(dev, reg) ? 1 : 0;
		u32 i;

		pos += snprintf(buf + pos, buf_size - pos, "registrant %u %016llx %u %u ",
				(unsigned int)reg->rel_tgt_id, be64_to_cpu(reg->key),
				(unsigned int)holder, tid_size);

		/* Two hex digits per byte, a newline and the terminating NUL. */
		if (pos + 2 * tid_size + 1 >= buf_size)
			return -EOVERFLOW;

		for (i = 0; i < tid_size; i++)
			pos += scnprintf(buf + pos, buf_size - pos,
					 "%02x", reg->transport_id[i]);

		pos += scnprintf(buf + pos, buf_size - pos, "\n");
	}

	return pos;
}
EXPORT_SYMBOL(scst_pr_state_show);

/* Missing fields must also fail the numeric conversions below. */
static const char *scst_pr_next_field(char **line)
{
	if (!*line)
		return "";

	*line = skip_spaces(*line);
	return strsep(line, " \t");
}

static bool scst_pr_valid_tid(const u8 *tid, u32 len)
{
	if (len < 4 || scst_tid_size(tid) != len)
		return false;

	if ((tid[0] & 0x0f) != SCSI_TRANSPORTID_PROTOCOLID_ISCSI)
		return true;

	/* iSCSI formats 0 and 1 carry a NUL-terminated name after the header. */
	return !(tid[0] & 0x80) && len > 4 && !(len & 3) && tid[4] && !tid[len - 1];
}

static struct scst_dev_registrant *scst_pr_parse_registrant(char *line,
							    struct list_head *regs, u8 *holder)
{
	struct scst_dev_registrant *reg;
	const char *hex;
	u16 rel_tgt_id;
	u32 tid_len;
	u64 key;

	/* The default scst_local port can register with ID zero. */
	if (kstrtou16(scst_pr_next_field(&line), 10, &rel_tgt_id) ||
	    kstrtou64(scst_pr_next_field(&line), 16, &key) || !key ||
	    kstrtou8(scst_pr_next_field(&line), 10, holder) || *holder > 1 ||
	    kstrtou32(scst_pr_next_field(&line), 10, &tid_len) ||
	    !tid_len || tid_len > 512)
		return ERR_PTR(-EINVAL);

	hex = scst_pr_next_field(&line);
	if (line || strlen(hex) != tid_len * 2)
		return ERR_PTR(-EINVAL);

	reg = scst_pr_alloc_registrant(tid_len, rel_tgt_id, cpu_to_be64(key), GFP_KERNEL);
	if (!reg)
		return ERR_PTR(-ENOMEM);

	if (hex2bin(reg->transport_id, hex, tid_len) ||
	    !scst_pr_valid_tid(reg->transport_id, tid_len) ||
	    scst_pr_lookup_reg(regs, reg->transport_id, rel_tgt_id)) {
		scst_pr_free_registrant(reg);
		return ERR_PTR(-EINVAL);
	}

	list_add_tail(&reg->dev_registrants_list_entry, regs);
	return reg;
}

/**
 * scst_pr_state_store - restore PR state from text produced by scst_pr_state_show().
 * @dev:   SCST device to apply the state to.
 * @buf:   Text buffer in pr_state format.
 * @count: Length of @buf in bytes.
 *
 * Must be called under scst_mutex but not dev_pr_mutex.  The device must not
 * be exported (no active I_T nexuses) at the time of the call.
 *
 * Returns 0 on success or a negative errno with the old state intact.
 */
int scst_pr_state_store(struct scst_device *dev, const char *buf, size_t count)
{
	struct scst_dev_registrant *reg, *tmp, *holder_reg = NULL;
	unsigned int nr_regs = 0, nr_holders = 0;
	bool have_generation = false;
	u8 pr_type = 0, pr_scope = 0;
	u32 generation = 0;
	char *kbuf, *p, *line;
	LIST_HEAD(regs);
	int res;

	kbuf = kstrndup(buf, count, GFP_KERNEL);
	if (!kbuf)
		return -ENOMEM;

	p = kbuf;
	line = strsep(&p, "\n");
	if (strcmp(strim(line), "version 1")) {
		PRINT_ERROR("%s: pr_state: invalid or missing version line",
			    dev->virt_name);
		res = -EINVAL;
		goto out_free;
	}

	res = mutex_lock_interruptible(&dev->dev_pr_mutex);
	if (res)
		goto out_free;
	/* Text imports neither carry APTPL nor update the PR files. */
	if (dev->force_pr_aptpl) {
		res = -EOPNOTSUPP;
		goto out_unlock;
	}

	/* Keep the replacement private until every record has been checked. */
	while ((line = strsep(&p, "\n")) != NULL) {
		const char *field;
		u8 holder;

		line = strim(line);
		if (!*line)
			continue;

		field = scst_pr_next_field(&line);
		if (!strcmp(field, "generation")) {
			if (have_generation ||
			    kstrtou32(scst_pr_next_field(&line), 10, &generation) || line)
				goto invalid;
			have_generation = true;
		} else if (!strcmp(field, "reservation")) {
			if (pr_type || kstrtou8(scst_pr_next_field(&line), 16, &pr_type) ||
			    !scst_pr_type_valid(pr_type) ||
			    kstrtou8(scst_pr_next_field(&line), 16, &pr_scope) ||
			    pr_scope != SCOPE_LU || line)
				goto invalid;
		} else if (!strcmp(field, "registrant")) {
			reg = scst_pr_parse_registrant(line, &regs, &holder);
			if (IS_ERR(reg)) {
				res = PTR_ERR(reg);
				goto out_unlock;
			}
			nr_regs++;
			if (holder) {
				holder_reg = reg;
				nr_holders++;
			}
		} else {
			goto invalid;
		}
	}

	if (!have_generation)
		goto invalid;

	if (pr_type == TYPE_EXCLUSIVE_ACCESS_ALL_REG || pr_type == TYPE_WRITE_EXCLUSIVE_ALL_REG) {
		if (!nr_regs || nr_holders != nr_regs)
			goto invalid;
	} else if (nr_holders != (pr_type ? 1 : 0)) {
		goto invalid;
	}

	/* No more allocations or validation once the old state is removed. */
	if (dev->pr_is_set)
		scst_pr_clear_reservation(dev);
	/* A binary PR file may have supplied a holder without a reservation. */
	dev->pr_holder = NULL;
	scst_pr_remove_registrants(dev);
	list_for_each_entry_safe(reg, tmp, &regs, dev_registrants_list_entry) {
		list_del(&reg->dev_registrants_list_entry);
		scst_pr_link_registrant(dev, reg, false);
	}
	dev->pr_generation = generation;
	if (pr_type)
		scst_pr_set_holder(dev, holder_reg, pr_scope, pr_type);
	goto out_unlock;

invalid:
	res = -EINVAL;
out_unlock:
	mutex_unlock(&dev->dev_pr_mutex);
	list_for_each_entry_safe(reg, tmp, &regs, dev_registrants_list_entry) {
		list_del(&reg->dev_registrants_list_entry);
		scst_pr_free_registrant(reg);
	}
out_free:
	kfree(kbuf);
	return res;
}
