/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef SCST_DLM_TEST_H
#define SCST_DLM_TEST_H

#include "scst_test.h"

#ifdef SCST_KUNIT_ENABLED
struct scst_pr_dlm_data;

struct workqueue_struct *scst_dlm_create_wq(const char *name, const char *suffix);
int scst_dlm_lock_wait(dlm_lockspace_t *ls, int mode, struct scst_lksb *lksb, int flags,
		       const char *name, void (*bast)(void *, int));
void scst_dlm_remove_lock(dlm_lockspace_t *ls, struct scst_lksb *lksb, const char *name);
void scst_copy_to_dlm(struct scst_device *dev, dlm_lockspace_t *ls);
int scst_copy_from_dlm(struct scst_device *dev, dlm_lockspace_t *ls, bool *modified_lvb);
int scst_dlm_join_data(struct scst_device *dev, dlm_lockspace_t *ls);
void scst_pre_upd_work(struct work_struct *work);
void scst_reread_lvb_work(struct work_struct *work);

int scst_dlm_read_nodeids(char **entries);
int scst_dlm_update_nodeids(struct scst_pr_dlm_data *pr_dlm);
#endif

#endif /* SCST_DLM_TEST_H */
