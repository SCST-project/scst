/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef SCST_DLM_TEST_H
#define SCST_DLM_TEST_H

#include "scst_test.h"

#ifdef SCST_KUNIT_ENABLED
struct scst_pr_dlm_data;

void scst_dlm_reap_waiter(dlm_lockspace_t *ls, struct scst_lksb *lock, unsigned long timeout);
void scst_dlm_queue_reap(struct work_struct *work);
void scst_dlm_flush_reap(struct work_struct *work);
int scst_dlm_release_lockspace(dlm_lockspace_t *ls, const char *cl_dev_id);
void scst_dlm_release_waiters(struct scst_pr_dlm_data *pr_dlm, dlm_lockspace_t *ls);
void scst_dlm_clear_pending_uas(struct scst_dev_registrant *reg);
struct workqueue_struct *scst_dlm_create_wq(const char *name, const char *suffix);
void scst_dlm_ast(void *astarg);
int scst_dlm_drop_grant(dlm_lockspace_t *ls, struct scst_lksb *lksb, void (*bast)(void *, int));
int scst_dlm_unlock(dlm_lockspace_t *ls, struct scst_lksb *lksb, int flags);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 10, 0)
void scst_dlm_revert_ast(void *arg);
int scst_dlm_revert_pw(dlm_lockspace_t *ls, struct scst_lksb *lksb);
#endif
int scst_dlm_submit_lock(dlm_lockspace_t *ls, int mode, struct scst_lksb *lock, int flags,
			 const char *name, void (*bast)(void *, int));
int scst_dlm_lock_wait_timeout(dlm_lockspace_t *ls, int mode, struct scst_lksb *lock, int flags,
			       const char *name, void (*bast)(void *, int), unsigned long timeout);
void scst_dlm_schedule_import(struct scst_pr_dlm_data *pr_dlm, unsigned long delay);
void scst_dlm_import_update(struct scst_pr_dlm_data *pr_dlm, dlm_lockspace_t *ls);
void scst_dlm_schedule_release(struct scst_pr_dlm_data *pr_dlm, unsigned long delay);
void scst_dlm_release_work(struct work_struct *work);
int scst_dlm_lock_wait(dlm_lockspace_t *ls, int mode, struct scst_lksb *lksb, int flags,
		       const char *name, void (*bast)(void *, int));
void scst_dlm_remove_lock(dlm_lockspace_t *ls, struct scst_lksb *lksb, const char *name);
int scst_dlm_join_data(struct scst_device *dev, dlm_lockspace_t *ls);
int scst_dlm_join_lockspace(struct scst_device *dev, dlm_lockspace_t *ls);
void scst_dlm_convert_post(dlm_lockspace_t *ls, int mode, struct scst_lksb *post);
void scst_dlm_schedule_reread(struct scst_pr_dlm_data *pr_dlm);
void scst_copy_to_dlm_work(struct work_struct *work);
void scst_copy_from_dlm_work(struct work_struct *work);
void scst_pre_upd_work(struct work_struct *work);
void scst_reread_lvb_work(struct work_struct *work);
void scst_lvb_upd_work(struct work_struct *work);

int scst_dlm_read_nodeids(char **entries);
int scst_dlm_update_nodeids(struct scst_pr_dlm_data *pr_dlm);
#endif

#endif /* SCST_DLM_TEST_H */
