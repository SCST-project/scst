/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef SCST_PRES_TEST_H
#define SCST_PRES_TEST_H

#include "scst_test.h"

#ifdef SCST_KUNIT_ENABLED
char *scst_pr_readlink(struct dentry *dentry);
int scst_pr_finish_image_mode(struct file *file, loff_t pos, umode_t mode);
int scst_pr_clear_image(struct file *file, umode_t mode);

struct scst_dev_registrant *scst_pr_alloc_registrant(u32 tid_len, u16 rel_tgt_id,
						     __be64 key, gfp_t gfp_flags);
#endif

#endif /* SCST_PRES_TEST_H */
