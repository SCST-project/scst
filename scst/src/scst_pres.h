/* SPDX-License-Identifier: GPL-2.0-only */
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

#ifndef SCST_PRES_H_
#define SCST_PRES_H_

#include <linux/delay.h>
#ifdef INSIDE_KERNEL_TREE
#include <scst/scst_debug.h>
#else
#include "scst_debug.h"
#endif

/* PERSISTENT RESERVE OUT service action code */
#define PR_REGISTER				0x00
#define PR_RESERVE				0x01
#define PR_RELEASE				0x02
#define PR_CLEAR				0x03
#define PR_PREEMPT				0x04
#define PR_PREEMPT_AND_ABORT			0x05
#define PR_REGISTER_AND_IGNORE			0x06
#define PR_REGISTER_AND_MOVE			0x07

/* PERSISTENT RESERVE IN service action code */
#define PR_READ_KEYS				0x00
#define PR_READ_RESERVATION			0x01
#define PR_REPORT_CAPS				0x02
#define PR_READ_FULL_STATUS			0x03

/* Persistent reservation TYPE field */
#define TYPE_UNSPECIFIED			(-1)
#define TYPE_WRITE_EXCLUSIVE			0x01
#define TYPE_EXCLUSIVE_ACCESS			0x03
#define TYPE_WRITE_EXCLUSIVE_REGONLY		0x05
#define TYPE_EXCLUSIVE_ACCESS_REGONLY		0x06
#define TYPE_WRITE_EXCLUSIVE_ALL_REG		0x07
#define TYPE_EXCLUSIVE_ACCESS_ALL_REG		0x08

/* Persistent reservation SCOPE field */
#define SCOPE_LU				0x00

static inline bool scst_pr_is_all_reg(u8 type)
{
	return type == TYPE_EXCLUSIVE_ACCESS_ALL_REG || type == TYPE_WRITE_EXCLUSIVE_ALL_REG;
}

static inline bool scst_pr_type_valid(u8 type)
{
	switch (type) {
	case TYPE_WRITE_EXCLUSIVE:
	case TYPE_EXCLUSIVE_ACCESS:
	case TYPE_WRITE_EXCLUSIVE_REGONLY:
	case TYPE_EXCLUSIVE_ACCESS_REGONLY:
	case TYPE_WRITE_EXCLUSIVE_ALL_REG:
	case TYPE_EXCLUSIVE_ACCESS_ALL_REG:
		return true;
	default:
		return false;
	}
}

static inline void scst_pr_read_lock(struct scst_device *dev)
{
	mutex_lock(&dev->dev_pr_mutex);
}

static inline void scst_pr_read_unlock(struct scst_device *dev)
{
	mutex_unlock(&dev->dev_pr_mutex);
}

static inline void lockdep_assert_pr_read_lock_held(struct scst_device *dev)
{
	lockdep_assert_held(&dev->dev_pr_mutex);
}

static inline void scst_pr_write_lock(struct scst_device *dev)
{
	mutex_lock(&dev->dev_pr_mutex);
}

static inline void scst_pr_write_unlock(struct scst_device *dev)
{
	mutex_unlock(&dev->dev_pr_mutex);
}

static inline void lockdep_assert_pr_write_lock_held(struct scst_device *dev)
{
	lockdep_assert_held(&dev->dev_pr_mutex);
}

int scst_pr_set_file_name(struct scst_device *dev, const char *fmt, ...) __printf(2, 3);

#ifdef SCST_KUNIT_ENABLED
struct scst_dev_registrant *scst_pr_load_registrant(struct scst_device *dev, const u8 *tid,
						    u16 rel_tgt_id, __be64 key);
#endif

int scst_pr_init_dev(struct scst_device *dev);
void scst_pr_clear_dev(struct scst_device *dev);

int scst_dlm_prepare_removal(struct scst_device *dev, const struct list_head *victims,
			     const struct scst_dev_registrant *keep);
bool scst_dlm_reserve_ready(struct scst_tgt_dev *tgt_dev);
bool scst_dlm_has_login_uas(const struct scst_dev_registrant *reg);
int scst_dlm_login_uas(struct scst_tgt_dev *tgt_dev);
void scst_dlm_finish_login(struct scst_tgt_dev *tgt_dev);
void scst_pr_set_login_tgt_dev(struct scst_device *dev, struct scst_tgt_dev *tgt_dev);
int scst_pr_init_tgt_dev(struct scst_tgt_dev *tgt_dev);
void scst_pr_finish_tgt_dev(struct scst_tgt_dev *tgt_dev);
void scst_pr_clear_tgt_dev(struct scst_tgt_dev *tgt_dev);

bool scst_pr_crh_case(struct scst_cmd *cmd);
bool scst_pr_is_cmd_allowed(struct scst_cmd *cmd);

void scst_pr_register(struct scst_cmd *cmd, u8 *buffer, int buffer_size);
void scst_pr_register_and_ignore(struct scst_cmd *cmd, u8 *buffer,
				 int buffer_size);
void scst_pr_register_and_move(struct scst_cmd *cmd, u8 *buffer,
			       int buffer_size);
void scst_pr_reserve(struct scst_cmd *cmd, u8 *buffer, int buffer_size);
void scst_pr_release(struct scst_cmd *cmd, u8 *buffer, int buffer_size);
void scst_pr_clear(struct scst_cmd *cmd, u8 *buffer, int buffer_size);
void scst_pr_preempt(struct scst_cmd *cmd, u8 *buffer, int buffer_size);
void scst_pr_preempt_and_abort(struct scst_cmd *cmd, u8 *buffer,
			       int buffer_size);

void scst_pr_read_keys(struct scst_cmd *cmd, u8 *buffer, int buffer_size);
void scst_pr_read_reservation(struct scst_cmd *cmd, u8 *buffer,
			      int buffer_size);
void scst_pr_report_caps(struct scst_cmd *cmd, u8 *buffer, int buffer_size);
void scst_pr_read_full_status(struct scst_cmd *cmd, u8 *buffer,
			      int buffer_size);

u32 scst_tid_size(const u8 *tid);
bool tid_equal(const u8 *tid_a, const u8 *tid_b);

struct scst_dev_registrant *scst_pr_find_reg(struct scst_device *dev,
					     const u8 *transport_id, const u16 rel_tgt_id);
struct scst_dev_registrant *scst_pr_add_registrant(struct scst_device *dev,
						   const u8 *transport_id,
						   const u16 rel_tgt_id,
						   __be64 key,
						   bool dev_lock_locked);
void scst_pr_remove_registrant(struct scst_device *dev,
			       struct scst_dev_registrant *reg);
struct scst_tgt_dev *scst_pr_ua_tgt_dev(struct scst_device *dev, struct scst_dev_registrant *reg);
void scst_pr_set_ua(struct scst_tgt_dev *tgt_dev, int key, int asc, int ascq);
void scst_pr_send_ua_reg(struct scst_device *dev,
			 struct scst_dev_registrant *reg,
			 int key, int asc, int ascq);
void scst_pr_set_holder(struct scst_device *dev,
			struct scst_dev_registrant *holder, u8 scope,
			u8 type);
void scst_pr_clear_holder(struct scst_device *dev);

void scst_pr_sync_device_file(struct scst_device *dev);

ssize_t scst_pr_state_show(struct scst_device *dev, char *buf, size_t buf_size);
int scst_pr_state_store(struct scst_device *dev, const char *buf, size_t count);

#if defined(CONFIG_SCST_DEBUG) || defined(CONFIG_SCST_TRACING)
void scst_pr_dump_prs(struct scst_device *dev, bool force);
#else
/* The disabled stub keeps the mutable-device signature of the debug implementation. */
/* cppcheck-suppress constParameterPointer symbolName=dev */
static inline void scst_pr_dump_prs(struct scst_device *dev, bool force) {}
#endif

#endif /* SCST_PRES_H_ */
