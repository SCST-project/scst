/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef SCST_DLM_TEST_H
#define SCST_DLM_TEST_H

#include "scst_test.h"

#ifdef SCST_KUNIT_ENABLED
#include <linux/dlm.h>

struct scst_pr_dlm_data;
struct scst_device;
struct scst_dev_registrant;
struct scst_lksb;

int scst_dlm_lock_wait(dlm_lockspace_t *ls, int mode, struct scst_lksb *lksb, int flags,
		       const char *name, void (*bast)(void *, int));
bool scst_dlm_receive_remote_uas(struct scst_device *dev, dlm_lockspace_t *ls,
				 struct scst_dev_registrant *reg);

int scst_dlm_read_nodeids(char **entries);
int scst_dlm_update_nodeids(struct scst_pr_dlm_data *pr_dlm);
#endif

#endif /* SCST_DLM_TEST_H */
