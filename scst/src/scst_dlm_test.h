/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef SCST_DLM_TEST_H
#define SCST_DLM_TEST_H

#include "scst_test.h"

#ifdef SCST_KUNIT_ENABLED
struct scst_pr_dlm_data;

void scst_dlm_clear_pending_uas(struct scst_dev_registrant *reg);
struct workqueue_struct *scst_dlm_create_wq(const char *name, const char *suffix);
void scst_dlm_ast(void *astarg);
void scst_dlm_reap_locks(struct scst_pr_dlm_data *pr_dlm, const dlm_lockspace_t *stopped);
void scst_dlm_unlock_temp(struct scst_pr_dlm_data *pr_dlm, dlm_lockspace_t *ls,
			  struct scst_lksb *handle, const char *name);
int scst_dlm_drop_grant(dlm_lockspace_t *ls, int mode, struct scst_lksb *lksb, int flags,
			void (*bast)(void *, int));
int scst_dlm_unlock(dlm_lockspace_t *ls, struct scst_lksb *lksb, int flags);
int scst_dlm_submit_lock(dlm_lockspace_t *ls, int mode, struct scst_lksb *lksb, int flags,
			 const char *name, void (*bast)(void *, int));
int scst_dlm_acquire(dlm_lockspace_t *ls, int mode, struct scst_lksb *lksb, int flags,
		     const char *name, void (*bast)(void *, int), unsigned long timeout);
int scst_dlm_wait_for_grant(dlm_lockspace_t *ls, int mode, struct scst_lksb *lksb,
			    int flags, const char *name, void (*bast)(void *, int),
			    unsigned long timeout);
int scst_dlm_join_data(struct scst_device *dev, dlm_lockspace_t *ls);
void scst_copy_to_dlm_work(struct work_struct *work);
int scst_copy_to_dlm(struct scst_device *dev, dlm_lockspace_t *ls);
int scst_copy_from_dlm(struct scst_device *dev, dlm_lockspace_t *ls, bool *modified_lvb);
void scst_dlm_schedule_ua_retry(struct scst_pr_dlm_data *pr_dlm);
void scst_retry_remote_uas(struct work_struct *work);
void scst_dlm_schedule_release(struct scst_pr_dlm_data *pr_dlm, unsigned long delay);
void scst_dlm_release_work(struct work_struct *work);
bool scst_dlm_try_cleanup(struct scst_pr_dlm_data *pr_dlm, struct scst_lksb *pr_lksb);
void scst_dlm_schedule_rearm(struct scst_pr_dlm_data *pr_dlm);
void scst_dlm_rearm_work(struct work_struct *work);
int scst_dlm_lock_wait(dlm_lockspace_t *ls, int mode, struct scst_lksb *lksb, int flags,
		       const char *name, void (*bast)(void *, int));
void scst_dlm_remove_lock(dlm_lockspace_t *ls, struct scst_lksb *lksb, const char *name);
void scst_copy_from_dlm_work(struct work_struct *work);
void scst_pre_upd_work(struct work_struct *work);
void scst_dlm_schedule_reread(struct scst_pr_dlm_data *pr_dlm, unsigned long delay);
void scst_reread_lvb_work(struct work_struct *work);

int scst_dlm_read_nodeids(char **entries);
int scst_dlm_update_nodeids(struct scst_pr_dlm_data *pr_dlm);
#endif

#endif /* SCST_DLM_TEST_H */
