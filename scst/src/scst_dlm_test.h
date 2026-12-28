/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef SCST_DLM_TEST_H
#define SCST_DLM_TEST_H

#include "scst_test.h"

#ifdef SCST_KUNIT_ENABLED
struct scst_pr_dlm_data;
struct scst_dlm_request;

void scst_dlm_clear_pending_uas(struct scst_dev_registrant *reg);
struct workqueue_struct *scst_dlm_create_wq(const char *name, const char *suffix);
void scst_dlm_ast(void *astarg);
int scst_dlm_unlock(dlm_lockspace_t *ls, struct scst_dlm_request *req, int flags);
int scst_dlm_drop_grant(dlm_lockspace_t *ls, struct scst_dlm_request *req,
			int flags, void (*bast)(void *, int));
int scst_dlm_wait_for_grant(dlm_lockspace_t *ls, int mode, struct scst_dlm_request *req,
			    int flags, void (*bast)(void *, int), unsigned long timeout);
int scst_dlm_lock_once(dlm_lockspace_t *ls, int mode, struct scst_dlm_request *req,
		       int flags, const char *name, void (*bast)(void *, int));
void scst_dlm_collect_retired(const dlm_lockspace_t *ls, struct list_head *retired);
void scst_dlm_queue_reap(struct scst_dlm_request *req);
void scst_dlm_reap_waiter(struct scst_dlm_request *req, unsigned long timeout);
void scst_dlm_schedule_release(struct scst_pr_dlm_data *pr_dlm, unsigned long delay);
void scst_dlm_release_work(struct work_struct *work);
void scst_dlm_lock_for_cleanup(struct scst_pr_dlm_data *pr_dlm, struct scst_lksb *pr_lksb);
int scst_dlm_lock_wait(dlm_lockspace_t *ls, int mode, struct scst_lksb *lksb, int flags,
		       const char *name, void (*bast)(void *, int));
void scst_dlm_remove_lock(dlm_lockspace_t *ls, struct scst_lksb *lksb, const char *name);
void scst_dlm_schedule_refresh(struct scst_pr_dlm_data *pr_dlm);
void scst_dlm_refresh_work(struct work_struct *work);
void scst_copy_from_dlm_work(struct work_struct *work);
void scst_pre_upd_work(struct work_struct *work);

int scst_dlm_read_nodeids(char **entries);
int scst_dlm_update_nodeids(struct scst_pr_dlm_data *pr_dlm);
#endif

#endif /* SCST_DLM_TEST_H */
