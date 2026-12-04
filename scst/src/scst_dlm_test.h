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
struct work_struct;

int scst_dlm_submit_lock(dlm_lockspace_t *ls, int mode, struct scst_lksb *lksb, int flags,
			 const char *name, void (*bast)(void *, int));
int scst_dlm_submit_unlock(dlm_lockspace_t *ls, struct scst_lksb *lksb);
int scst_read_pr_lvb(struct scst_device *dev, dlm_lockspace_t *ls, bool *modified_lvb);
void scst_retry_remote_uas(struct work_struct *work);
void scst_dlm_receive_remote_uas(struct scst_device *dev, dlm_lockspace_t *ls,
				 struct scst_dev_registrant *reg, bool *modified_lvb);

int scst_dlm_read_nodeids(char **entries);
int scst_dlm_update_nodeids(struct scst_pr_dlm_data *pr_dlm);
#endif

#endif /* SCST_DLM_TEST_H */
