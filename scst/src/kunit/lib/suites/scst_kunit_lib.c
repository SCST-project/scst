// SPDX-License-Identifier: GPL-2.0-only
#include "../../scst_kunit.h"

#ifdef INSIDE_KERNEL_TREE
#include <scst/scst.h>
#else
#include "scst.h"
#endif

#include "../../../scst_priv.h"
#include "../../../scst_local_cmd.h"
#include "../../../scst_pres.h"
#include "../../../scst_pres_test.h"
#include "../../../scst_lib_test.h"
#include "../../../scst_main_test.h"
#include "../../../scst_dlm.h"
#include "../../../scst_dlm_test.h"

struct scst_port_id_fixture {
	unsigned int free_id;
	unsigned int probes;
	bool invalid_id;
};

static bool scst_port_id_available(u16 id, const struct scst_tgt *t)
{
	struct kunit *test = kunit_get_current_test();
	struct scst_port_id_fixture *fixture = test->priv;

	fixture->probes++;
	fixture->invalid_id |= id < SCST_MIN_REL_TGT_ID;
	return id == fixture->free_id;
}

static void scst_port_id_boundaries(struct kunit *test)
{
	static const struct {
		unsigned int start;
		unsigned int free_id;
		unsigned int next;
		unsigned int probes;
		int status;
	} cases[] = {
		{ 1, 1, 2, 1, 0 },
		{ 1, 3, 4, 3, 0 },
		{ SCST_MAX_REL_TGT_ID, SCST_MAX_REL_TGT_ID, 1, 1, 0 },
		{ SCST_MAX_REL_TGT_ID, 1, 2, 2, 0 },
		{ 42, 0, 42, SCST_MAX_REL_TGT_ID, -EOVERFLOW },
	};
	struct scst_port_id_fixture fixture;
	unsigned int i;

	test->priv = &fixture;
	kunit_activate_static_stub(test, __scst_is_relative_target_port_id_unique,
				   scst_port_id_available);
	for (i = 0; i < ARRAY_SIZE(cases); i++) {
		unsigned int next = cases[i].start;
		u16 id = 123;
		u16 expected_id = cases[i].free_id;

		if (cases[i].status)
			expected_id = id;

		memset(&fixture, 0, sizeof(fixture));
		fixture.free_id = cases[i].free_id;
		KUNIT_EXPECT_EQ(test, scst_alloc_relative_target_port_id(&id, &next),
				cases[i].status);
		KUNIT_EXPECT_EQ(test, next, cases[i].next);
		KUNIT_EXPECT_EQ(test, id, expected_id);
		KUNIT_EXPECT_EQ(test, fixture.probes, cases[i].probes);
		KUNIT_EXPECT_FALSE(test, fixture.invalid_id);
	}
	kunit_deactivate_static_stub(test, __scst_is_relative_target_port_id_unique);
	test->priv = NULL;
}

static void scst_lun_flat_encoding(struct kunit *test)
{
	/* Flat addressing: 01 in the top bits, followed by the 14-bit LUN. */
	__be64 wire_lun = cpu_to_be64(0x5234000000000000ULL);
	__be64 packed = scst_pack_lun(0x1234, SCST_LUN_ADDR_METHOD_FLAT);

	scst_kunit_log(test, "LUN 0x1234 encoded as 0x%016llx", be64_to_cpu(packed));
	KUNIT_EXPECT_EQ(test, be64_to_cpu(packed), 0x5234000000000000ULL);
	KUNIT_EXPECT_EQ(test, scst_unpack_lun((const u8 *)&wire_lun, sizeof(wire_lun)),
			(u64)0x1234);
}

static void scst_explicit_sg_buffers(struct kunit *test)
{
	struct scatterlist command_sg, selected_sg[2];
	struct scst_cmd *cmd;
	u8 *data, *buf;
	unsigned int i;

	cmd = kunit_kzalloc(test, sizeof(*cmd), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, cmd);
	data = kunit_kzalloc(test, 64, GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, data);
	sg_init_one(&command_sg, data, 8);
	sg_init_table(selected_sg, ARRAY_SIZE(selected_sg));
	sg_set_buf(&selected_sg[0], data + 8, 16);
	sg_set_buf(&selected_sg[1], data + 24, 32);
	cmd->sg_cnt = 1;

	/* An explicit list works with either another command list or none. */
	for (i = 0; i < 2; i++) {
		cmd->sg = i ? NULL : &command_sg;
		cmd->may_need_dma_sync = 0;
		KUNIT_ASSERT_EQ(test, scst_get_sg_buf_first(cmd, &buf, selected_sg, 2), 16);
		KUNIT_ASSERT_PTR_EQ(test, buf, data + 8);
		KUNIT_EXPECT_EQ(test, cmd->get_sg_buf_entry_num, 1);
		KUNIT_EXPECT_TRUE(test, cmd->may_need_dma_sync);
		scst_put_sg_buf(cmd, buf, selected_sg, 2);

		KUNIT_ASSERT_EQ(test, scst_get_sg_buf_next(cmd, &buf, selected_sg, 2), 32);
		KUNIT_ASSERT_PTR_EQ(test, buf, data + 24);
		scst_put_sg_buf(cmd, buf, selected_sg, 2);
		KUNIT_EXPECT_EQ(test, scst_get_sg_buf_next(cmd, &buf, selected_sg, 2), 0);
		KUNIT_EXPECT_NULL(test, buf);
		KUNIT_EXPECT_EQ(test, cmd->get_sg_buf_entry_num, 2);
	}
}

static void scst_empty_explicit_sg_buffers(struct kunit *test)
{
	struct scatterlist sg;
	struct scst_cmd *cmd;
	u8 *data, *buf;

	cmd = kunit_kzalloc(test, sizeof(*cmd), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, cmd);
	data = kunit_kzalloc(test, 16, GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, data);
	sg_init_one(&sg, data, 16);
	cmd->sg = &sg;
	cmd->sg_cnt = 1;

	buf = data;
	KUNIT_EXPECT_EQ(test, scst_get_sg_buf_first(cmd, &buf, NULL, 0), 0);
	KUNIT_EXPECT_NULL(test, buf);
	buf = data;
	KUNIT_EXPECT_EQ(test, scst_get_sg_buf_first(cmd, &buf, &sg, 0), 0);
	KUNIT_EXPECT_NULL(test, buf);
}

static void pr_import_on_detach(struct scst_device *dev)
{
	const u8 tid[TID_COMMON_SIZE] = { [8] = 0xab };
	struct scst_dev_registrant *reg;

	/* Model the last peer update while cleanup waits for PR_LOCK. */
	scst_pr_write_lock(dev);
	reg = scst_pr_add_registrant(dev, tid, 100, cpu_to_be64(1), false);
	scst_pr_write_unlock(dev);
	KUNIT_EXPECT_NOT_NULL(kunit_get_current_test(), reg);
	kunit_get_current_test()->priv = dev;
}

static void scst_pr_cleanup_late_update(struct kunit *test)
{
	struct scst_cl_ops ops = scst_no_dlm_cl_ops;
	struct scst_device *dev;

	dev = kunit_kzalloc(test, sizeof(*dev), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, dev);
	scst_pr_init(dev);
	dev->virt_name = "pr-cleanup-test";
	INIT_LIST_HEAD(&dev->dev_tgt_dev_list);
	spin_lock_init(&dev->dev_lock);
	ops.pr_cleanup = pr_import_on_detach;
	dev->cl_ops = &ops;

	scst_pr_clear_dev(dev);
	KUNIT_EXPECT_PTR_EQ(test, test->priv, dev);
	KUNIT_EXPECT_PTR_EQ(test, dev->cl_ops, &scst_no_dlm_cl_ops);
	KUNIT_EXPECT_TRUE(test, list_empty(&dev->dev_registrants_list));
	mutex_destroy(&dev->dev_pr_mutex);
}

#if (defined(CONFIG_DLM) || defined(CONFIG_DLM_MODULE)) && !defined(CONFIG_SCST_NO_DLM)
/* Never pass a fixture lockspace to the real DLM if stub allocation failed. */
static void dlm_assert_stub(struct kunit *test, void *fn, void *stub)
{
	KUNIT_ASSERT_PTR_EQ(test, kunit_hooks.get_static_stub_address(test, fn), stub);
}

static void dlm_test_unlock(dlm_lockspace_t *ls, struct scst_lksb *lksb, const char *name)
{
	lksb->lksb.sb_lkid = 0;
}

struct dlm_peer_fixture {
	struct scst_pr_dlm_data dlm;
	u32 nodes[2];
	int toggles;
	bool downgraded;
	bool detach;
};

static int dlm_peer_lock(dlm_lockspace_t *ls, int mode, struct scst_lksb *lksb, int flags,
			 const char *name, void (*bast)(void *, int))
{
	struct kunit *test = kunit_get_current_test();
	struct dlm_peer_fixture *f = test->priv;
	struct scst_pr_dlm_data *dlm = &f->dlm;

	lksb->lksb.sb_lkid = 1;
	if (name && !strcmp(name, PR_LOCK)) {
		/* The peer owns PR_LOCK and needs our pre-update downgrade. */
		KUNIT_EXPECT_FALSE(test, mutex_is_locked(&dlm->ls_mutex));
		if (mutex_is_locked(&dlm->ls_mutex))
			return -ETIMEDOUT;
		scst_pre_upd_work(&dlm->pre_upd_work);
		KUNIT_EXPECT_TRUE(test, f->downgraded);
		if (f->detach)
			dlm->ls = NULL;
	} else if (lksb == &dlm->pre_upd_lksb) {
		f->downgraded = mode == DLM_LOCK_NL;
	} else if (mode == DLM_LOCK_PR) {
		KUNIT_EXPECT_TRUE(test, mutex_is_locked(&dlm->ls_mutex));
		KUNIT_EXPECT_STREQ(test, name, f->toggles == 1 ? "pr_pre_17" : "pr_post_17");
		f->toggles++;
	}
	return 0;
}

static void scst_dlm_reread_after_peer_update(struct kunit *test)
{
	struct dlm_peer_fixture *f = kunit_kzalloc(test, sizeof(*f), GFP_KERNEL);
	struct scst_pr_dlm_data *dlm;

	KUNIT_ASSERT_NOT_NULL(test, f);
	test->priv = f;
	dlm = &f->dlm;
	mutex_init(&dlm->ls_mutex);
	dlm->ls = (void *)dlm;
	f->nodes[0] = 17;
	f->nodes[1] = 23;
	dlm->nodeid = f->nodes;
	dlm->local_nodeid = 23;
	dlm->participants = ARRAY_SIZE(f->nodes);
	kunit_activate_static_stub(test, scst_dlm_lock_wait, dlm_peer_lock);
	dlm_assert_stub(test, scst_dlm_lock_wait, dlm_peer_lock);
	kunit_activate_static_stub(test, scst_dlm_remove_lock, dlm_test_unlock);
	dlm_assert_stub(test, scst_dlm_remove_lock, dlm_test_unlock);

	scst_reread_lvb_work(&dlm->reread_lvb_work);
	KUNIT_EXPECT_EQ(test, f->toggles, 3);

	/* Teardown won PR_LOCK. Do not notify peers after detachment. */
	f->detach = true;
	f->downgraded = false;
	f->toggles = 0;
	scst_reread_lvb_work(&dlm->reread_lvb_work);
	KUNIT_EXPECT_EQ(test, f->toggles, 0);
	KUNIT_EXPECT_TRUE(test, f->downgraded);
	mutex_destroy(&dlm->ls_mutex);
}

static int dlm_cancel_lock(dlm_lockspace_t *ls, int mode, struct scst_lksb *lksb, int flags,
			   const char *name, void (*bast)(void *, int))
{
	struct kunit *test = kunit_get_current_test();

	KUNIT_EXPECT_STREQ(test, name, PR_LOCK);
	lksb->lksb.sb_lkid = 42;
	lksb->lksb.sb_status = -DLM_ECANCEL;
	return -ETIMEDOUT;
}

static void scst_dlm_cancelled_command(struct kunit *test)
{
	struct scst_pr_dlm_data *dlm;
	struct scst_device *dev;
	struct scst_lksb lksb;
	bool locked;

	dev = kunit_kzalloc(test, sizeof(*dev), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, dev);
	dlm = kunit_kzalloc(test, sizeof(*dlm), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, dlm);
	scst_pr_init(dev);
	spin_lock_init(&dev->dev_lock);
	dev->cl_ops = &scst_dlm_cl_ops;
	dev->pr_dlm = dlm;
	dlm->ls = (void *)dlm;
	mutex_init(&dlm->ls_mutex);
	kunit_activate_static_stub(test, scst_dlm_lock_wait, dlm_cancel_lock);
	dlm_assert_stub(test, scst_dlm_lock_wait, dlm_cancel_lock);
	kunit_activate_static_stub(test, scst_dlm_remove_lock, dlm_test_unlock);
	dlm_assert_stub(test, scst_dlm_remove_lock, dlm_test_unlock);

	/* A reset must leave the TM thread free to run the pending PR abort. */
	scst_res_lock(dev, &lksb);
	locked = mutex_is_locked(&dlm->ls_mutex);
	scst_res_unlock(dev, &lksb);
	KUNIT_EXPECT_FALSE(test, locked);
	KUNIT_EXPECT_NULL(test, lksb.pr_dlm);
	KUNIT_EXPECT_EQ(test, lksb.lksb.sb_lkid, 0U);
	KUNIT_EXPECT_NULL(test, dlm->command);

	dev->cl_ops->pr_write_lock(dev, &lksb);
	KUNIT_EXPECT_FALSE(test, mutex_is_locked(&dlm->ls_mutex));
	dev->cl_ops->pr_write_unlock(dev, &lksb);
	KUNIT_EXPECT_NULL(test, lksb.pr_dlm);
	KUNIT_EXPECT_EQ(test, lksb.lksb.sb_lkid, 0U);
	KUNIT_EXPECT_NULL(test, dlm->command);
	mutex_destroy(&dlm->ls_mutex);
}

/* Exercise real request tracking and cancellation without waiting for a grant. */
static int dlm_submit_pending(dlm_lockspace_t *ls, int mode, struct scst_lksb *lock, int flags,
			      const char *name, void (*bast)(void *, int))
{
	if (!(flags & DLM_LKF_CONVERT)) {
		KUNIT_EXPECT_TRUE(kunit_get_current_test(),
				  mutex_is_locked(&lock->pr_dlm->request_mutex));
		lock->lksb.sb_lkid = 42;
	}
	return 0;
}

static void dlm_pending_stub(struct kunit *test)
{
	kunit_activate_static_stub(test, scst_dlm_submit_lock, dlm_submit_pending);
	dlm_assert_stub(test, scst_dlm_submit_lock, dlm_submit_pending);
}

struct dlm_grant_fixture {
	struct scst_device dev;
	struct scst_session sess;
	struct scst_pr_dlm_data dlm;
	struct pr_lvb shared;
	int cancels;
	int downgrades;
	int publishes;
	int retries;
	int toggles;
	int rereads;
	int cr_failures;
	int imports;
	int syncs;
	u32 peer;
	bool pr_locked;
	bool pw;
	bool cancel;
	bool invalid_lvb;
};

static void dlm_schedule_release(struct scst_pr_dlm_data *pr_dlm, unsigned long delay)
{
	struct dlm_grant_fixture *f = kunit_get_current_test()->priv;

	f->retries++;
}

static void dlm_retry_import(struct scst_pr_dlm_data *pr_dlm, unsigned long delay)
{
	struct kunit *test = kunit_get_current_test();
	struct dlm_grant_fixture *f = test->priv;

	KUNIT_EXPECT_TRUE(test, pr_dlm->import_pending);
	KUNIT_EXPECT_GT(test, delay, 0UL);
	f->imports++;
}

static void dlm_late_unlock(dlm_lockspace_t *ls, struct scst_lksb *lksb, const char *name)
{
	struct kunit *test = kunit_get_current_test();
	struct dlm_grant_fixture *f = test->priv;

	KUNIT_EXPECT_TRUE(test, f->pr_locked);
	if (lksb == &f->dlm.data_lksb) {
		KUNIT_EXPECT_TRUE(test, f->pw);
		f->pw = false;
	} else if (name && !strcmp(name, PR_LOCK)) {
		KUNIT_EXPECT_FALSE(test, f->pw);
		f->pr_locked = false;
	}
	dlm_test_unlock(ls, lksb, name);
}

static int dlm_complete_cancel(dlm_lockspace_t *ls, struct scst_lksb *lksb, int flags)
{
	struct dlm_grant_fixture *f = kunit_get_current_test()->priv;

	f->cancels++;
	lksb->lksb.sb_status = f->cancel ? -DLM_ECANCEL : 0;
	complete(&lksb->completion);
	return 0;
}

static int dlm_late_lock(dlm_lockspace_t *ls, int mode, struct scst_lksb *lksb, int flags,
			 const char *name, void (*bast)(void *, int))
{
	struct kunit *test = kunit_get_current_test();
	struct dlm_grant_fixture *f = test->priv;
	int res;

	if (mode == DLM_LOCK_PW) {
		KUNIT_EXPECT_TRUE(test, flags & DLM_LKF_VALBLK);
		KUNIT_EXPECT_EQ(test, !!(flags & DLM_LKF_CONVERT), !!lksb->lksb.sb_lkid);
		if (!lksb->lksb.sb_lkid) {
			KUNIT_EXPECT_STREQ(test, name, PR_DATA_LOCK);
			KUNIT_EXPECT_PTR_NE(test, lksb, &f->dlm.data_lksb);
		}
	}
	if (!(flags & DLM_LKF_CONVERT))
		lksb->lksb.sb_lkid = 42;
	KUNIT_EXPECT_EQ(test, f->pr_locked, mode != DLM_LOCK_EX);
	if (mode == DLM_LOCK_PR) {
		KUNIT_EXPECT_FALSE(test, f->pw);
		if (f->invalid_lvb) {
			KUNIT_EXPECT_EQ(test, f->downgrades, 1);
			KUNIT_EXPECT_STREQ(test, name, f->toggles == 1 ? "pr_pre_join_17" :
					   "pr_post_join_17");
		}
		if (f->publishes && !strcmp(name, "pr_pre_17"))
			f->rereads++;
		f->toggles++;
		return 0;
	}
	if (mode == DLM_LOCK_CR) {
		KUNIT_EXPECT_TRUE(test, f->pw);
		KUNIT_EXPECT_TRUE(test, flags & DLM_LKF_CONVERT);
		if (f->invalid_lvb)
			KUNIT_EXPECT_FALSE(test, flags & DLM_LKF_VALBLK);
		if (f->cr_failures) {
			KUNIT_EXPECT_TRUE(test, flags & DLM_LKF_VALBLK);
			f->cr_failures--;
			return -ENOBUFS;
		}
		f->pw = false;
		f->downgrades++;
		if (flags & DLM_LKF_VALBLK) {
			memcpy(&f->shared, lksb->lksb.sb_lvbptr, sizeof(f->shared));
			f->publishes++;
		}
		return 0;
	}

	/* Both new grants and conversions race cancellation. */
	res = scst_dlm_lock_wait_timeout(ls, mode, lksb, flags, name, bast, 0);
	if (!res && mode == DLM_LOCK_EX)
		f->pr_locked = true;
	if (!res && mode == DLM_LOCK_PW) {
		KUNIT_EXPECT_FALSE(test, f->pw);
		lksb->lksb.sb_flags = f->invalid_lvb ? DLM_SBF_VALNOTVALID : 0;
		if (flags & DLM_LKF_VALBLK)
			memcpy(lksb->lksb.sb_lvbptr, &f->shared, sizeof(f->shared));
		f->pw = true;
	}
	return res;
}

static void dlm_grant_init(struct kunit *test)
{
	struct dlm_grant_fixture *f = kunit_kzalloc(test, sizeof(*f), GFP_KERNEL);
	struct scst_device *dev;

	KUNIT_ASSERT_NOT_NULL(test, f);
	test->priv = f;
	dlm_pending_stub(test);
	kunit_activate_static_stub(test, scst_dlm_unlock, dlm_complete_cancel);
	dlm_assert_stub(test, scst_dlm_unlock, dlm_complete_cancel);
	kunit_activate_static_stub(test, scst_dlm_schedule_release, dlm_schedule_release);
	dlm_assert_stub(test, scst_dlm_schedule_release, dlm_schedule_release);
	kunit_activate_static_stub(test, scst_dlm_lock_wait, dlm_late_lock);
	dlm_assert_stub(test, scst_dlm_lock_wait, dlm_late_lock);
	kunit_activate_static_stub(test, scst_dlm_remove_lock, dlm_late_unlock);
	dlm_assert_stub(test, scst_dlm_remove_lock, dlm_late_unlock);
	kunit_activate_static_stub(test, scst_dlm_schedule_import, dlm_retry_import);
	dlm_assert_stub(test, scst_dlm_schedule_import, dlm_retry_import);
	dev = &f->dev;
	dev->virt_name = "release-test";
	scst_pr_init(dev);
	spin_lock_init(&dev->dev_lock);
	dev->cl_ops = &scst_dlm_cl_ops;
	dev->pr_dlm = &f->dlm;
	f->dlm.dev = dev;
	f->dlm.ls = (void *)&f->dlm;
	mutex_init(&f->dlm.request_mutex);
	f->dlm.data_lksb.pr_dlm = &f->dlm;
	f->dlm.data_lksb.lksb.sb_lkid = 1;
	f->dlm.data_lksb.lksb.sb_lvbptr = f->dlm.lvb;
	f->dlm.local_nodeid = 23;
	f->dlm.participants = 1;
	f->peer = 17;
	f->dlm.nodeid = &f->peer;
	mutex_init(&f->dlm.ls_mutex);
}

static void scst_dlm_release_invalid_lvb(struct kunit *test)
{
	struct dlm_grant_fixture *f;

	dlm_grant_init(test);
	f = test->priv;
	/* The disconnected holder still appears in both reads. No peer repairs it. */
	f->shared.version = 1;
	f->shared.reserved_by_nodeid = cpu_to_be32(f->dlm.local_nodeid);
	f->invalid_lvb = true;
	scst_dlm_release_work(&f->dlm.release_work.work);

	KUNIT_EXPECT_EQ(test, f->cancels, 3);
	KUNIT_EXPECT_EQ(test, f->downgrades, 2);
	KUNIT_EXPECT_EQ(test, f->toggles, 3);
	KUNIT_EXPECT_EQ(test, f->publishes, 0);
	KUNIT_EXPECT_EQ(test, be32_to_cpu(f->shared.reserved_by_nodeid), f->dlm.local_nodeid);
	KUNIT_EXPECT_TRUE(test, f->dlm.import_pending);
	KUNIT_EXPECT_EQ(test, f->imports, 1);
	KUNIT_EXPECT_EQ(test, f->retries, 0);
	KUNIT_EXPECT_FALSE(test, f->pw);
	KUNIT_EXPECT_FALSE(test, f->pr_locked);
	mutex_destroy(&f->dlm.request_mutex);
	mutex_destroy(&f->dlm.ls_mutex);
	mutex_destroy(&f->dev.dev_pr_mutex);
}

static void dlm_grant_sync(struct scst_device *dev)
{
	struct dlm_grant_fixture *f = kunit_get_current_test()->priv;

	f->syncs++;
}

static void dlm_cmd_done(struct scst_cmd *cmd, int next_state, enum scst_exec_context context)
{
	atomic_dec(&cmd->sess->sess_cmd_count);
}

static void dlm_check_cmd_events(struct kunit *test, struct scst_tgt_dev *tgt_dev,
				 u8 opcode, u8 event_status)
{
	struct scst_cmd *cmd;

	cmd = kunit_kzalloc(test, sizeof(*cmd), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, cmd);
	cmd->dev = tgt_dev->dev;
	cmd->sess = tgt_dev->sess;
	cmd->tgt_dev = tgt_dev;
	cmd->tgt = cmd->sess->tgt;
	cmd->sess->init_phase = SCST_SESS_IPH_READY;
	atomic_set(&cmd->sess->sess_cmd_count, 1);
	cmd->cdb = cmd->cdb_buf;
	cmd->cdb[0] = opcode;
	if (opcode == READ_10 || opcode == WRITE_10)
		cmd->cdb[8] = 1;
	else if (opcode == INQUIRY)
		cmd->cdb[4] = 36;
	KUNIT_ASSERT_EQ(test, scst_get_cdb_info(cmd), 0);
	KUNIT_ASSERT_EQ(test, __scst_check_local_events(cmd, false), event_status != SAM_STAT_GOOD);
	KUNIT_EXPECT_EQ(test, cmd->status, event_status);
	if (opcode != RELEASE_6)
		return;

	/* RELEASE passes the event check even while A is the stale local holder. */
	cmd->scst_cmd_done = dlm_cmd_done;
	KUNIT_EXPECT_EQ(test, scst_release_local(cmd), SCST_EXEC_COMPLETED);
	KUNIT_EXPECT_EQ(test, atomic_read(&cmd->sess->sess_cmd_count), 0);
	KUNIT_EXPECT_TRUE(test, !!cmd->completed);
	KUNIT_EXPECT_EQ(test, cmd->status, SAM_STAT_BUSY);
}

static void scst_dlm_retry_invalid_lvb(struct kunit *test)
{
	struct dlm_grant_fixture *f;
	struct scst_tgt_dev *tgt_dev;
	struct scst_tgt *tgt;

	tgt_dev = kunit_kzalloc(test, sizeof(*tgt_dev), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, tgt_dev);
	tgt = kunit_kzalloc(test, sizeof(*tgt), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, tgt);
	dlm_grant_init(test);
	f = test->priv;
	f->sess.tgt = tgt;
	f->sess.initiator_name = "A";
	tgt_dev->dev = &f->dev;
	tgt_dev->sess = &f->sess;
	kunit_activate_static_stub(test, scst_pr_sync_device_file, dlm_grant_sync);
	dlm_assert_stub(test, scst_pr_sync_device_file, dlm_grant_sync);

	/* After a failed downgrade, the first invalid flag arrives on a new waiter. */
	f->dlm.data_lksb.lksb.sb_lkid = 0;
	f->dlm.data_lksb.lksb.sb_flags = 0;
	f->dlm.import_pending = true;
	f->dev.pr_generation = 7;
	f->shared.version = 1;
	f->shared.pr_generation = cpu_to_be32(9);
	f->invalid_lvb = true;
	scst_lvb_upd_work(&f->dlm.lvb_upd_work.work);

	/* The peer did not repair the block before the second PW grant. */
	KUNIT_EXPECT_EQ(test, f->dlm.data_lksb.lksb.sb_lkid, 42U);
	KUNIT_EXPECT_EQ(test, f->toggles, 3);
	KUNIT_EXPECT_EQ(test, f->downgrades, 2);
	KUNIT_EXPECT_EQ(test, f->publishes, 0);
	KUNIT_EXPECT_EQ(test, f->dev.pr_generation, 7U);
	KUNIT_EXPECT_EQ(test, f->syncs, 0);
	KUNIT_EXPECT_TRUE(test, f->dlm.import_pending);
	KUNIT_EXPECT_EQ(test, f->imports, 1);
	KUNIT_EXPECT_FALSE(test, f->pr_locked);

	/* An empty local cache cannot rule out a peer's first reservation. */
	KUNIT_EXPECT_FALSE(test, f->dev.pr_is_set);
	KUNIT_EXPECT_NULL(test, f->dev.reserved_by);
	KUNIT_EXPECT_EQ(test, f->dlm.reserved_by_nodeid, 0U);
	dlm_check_cmd_events(test, tgt_dev, WRITE_10, SAM_STAT_BUSY);

	/* The same empty registration list is valid on the next retry. */
	f->invalid_lvb = false;
	scst_lvb_upd_work(&f->dlm.lvb_upd_work.work);
	KUNIT_EXPECT_EQ(test, f->dev.pr_generation, 9U);
	KUNIT_EXPECT_EQ(test, f->syncs, 1);
	KUNIT_EXPECT_FALSE(test, f->dlm.import_pending);
	KUNIT_EXPECT_EQ(test, f->imports, 1);
	KUNIT_EXPECT_EQ(test, f->toggles, 3);
	KUNIT_EXPECT_FALSE(test, f->pr_locked);
	dlm_check_cmd_events(test, tgt_dev, WRITE_10, SAM_STAT_GOOD);
	mutex_destroy(&f->dlm.request_mutex);
	mutex_destroy(&f->dlm.ls_mutex);
	mutex_destroy(&f->dev.dev_pr_mutex);
}

static void scst_dlm_release_downgrade(struct kunit *test)
{
	struct dlm_grant_fixture *f;

	dlm_grant_init(test);
	f = test->priv;
	f->shared.version = 1;
	f->shared.reserved_by_nodeid = cpu_to_be32(23);
	f->cr_failures = 1;
	scst_dlm_release_work(&f->dlm.release_work.work);
	/* One EX and one PW grant cover the failed send and the peer reread. */
	KUNIT_EXPECT_EQ(test, f->cancels, 2);
	KUNIT_EXPECT_EQ(test, f->cr_failures, 0);
	KUNIT_EXPECT_EQ(test, f->publishes, 1);
	KUNIT_EXPECT_EQ(test, be32_to_cpu(f->shared.reserved_by_nodeid), 0U);
	KUNIT_EXPECT_EQ(test, f->toggles, 3);
	KUNIT_EXPECT_EQ(test, f->rereads, 1);
	KUNIT_EXPECT_FALSE(test, f->pr_locked);
	KUNIT_EXPECT_EQ(test, f->imports, 0);
	KUNIT_EXPECT_EQ(test, f->retries, 0);

	/* A persistent failure must leave no PW grant or unguarded retry. */
	f->shared.reserved_by_nodeid = cpu_to_be32(23);
	f->cr_failures = 2;
	scst_dlm_release_work(&f->dlm.release_work.work);
	KUNIT_EXPECT_EQ(test, f->cr_failures, 0);
	KUNIT_EXPECT_EQ(test, f->publishes, 1);
	KUNIT_EXPECT_EQ(test, be32_to_cpu(f->shared.reserved_by_nodeid), 23U);
	KUNIT_EXPECT_EQ(test, f->toggles, 3);
	KUNIT_EXPECT_EQ(test, f->rereads, 1);
	KUNIT_EXPECT_FALSE(test, f->pw);
	KUNIT_EXPECT_FALSE(test, f->pr_locked);
	KUNIT_EXPECT_EQ(test, f->dlm.data_lksb.lksb.sb_lkid, 0U);
	KUNIT_EXPECT_TRUE(test, f->dlm.import_pending);
	KUNIT_EXPECT_EQ(test, f->imports, 1);
	KUNIT_EXPECT_EQ(test, f->retries, 0);

	/* The queued import must acquire PR_DATA_LOCK by name after dropping PW. */
	scst_lvb_upd_work(&f->dlm.lvb_upd_work.work);
	KUNIT_EXPECT_EQ(test, f->dlm.data_lksb.lksb.sb_lkid, 42U);
	KUNIT_EXPECT_EQ(test, f->publishes, 2);
	KUNIT_EXPECT_EQ(test, be32_to_cpu(f->shared.reserved_by_nodeid), 0U);
	KUNIT_EXPECT_EQ(test, f->toggles, 6);
	KUNIT_EXPECT_EQ(test, f->rereads, 2);
	KUNIT_EXPECT_FALSE(test, f->pw);
	KUNIT_EXPECT_FALSE(test, f->pr_locked);
	KUNIT_EXPECT_FALSE(test, f->dlm.import_pending);
	KUNIT_EXPECT_EQ(test, f->imports, 1);
	KUNIT_EXPECT_EQ(test, f->retries, 0);
	mutex_destroy(&f->dlm.request_mutex);
	mutex_destroy(&f->dlm.ls_mutex);
	mutex_destroy(&f->dev.dev_pr_mutex);
}

static void scst_dlm_late_grants(struct kunit *test)
{
	struct dlm_grant_fixture *f;
	struct scst_lksb lksb = {};
	struct scst_device *dev;
	struct pr_lvb *lvb;

	dlm_grant_init(test);
	f = test->priv;
	dev = &f->dev;
	dev->cl_ops->pr_write_lock(dev, &lksb);
	dev->cl_ops->pr_write_unlock(dev, &lksb);
	KUNIT_EXPECT_EQ(test, f->cancels, 2);
	KUNIT_EXPECT_EQ(test, f->downgrades, 1);
	KUNIT_EXPECT_EQ(test, f->toggles, 3);
	KUNIT_EXPECT_FALSE(test, f->pw);

	/* Session teardown publishes a release even on a late PR_LOCK grant. */
	lvb = (void *)f->dlm.lvb;
	f->shared.reserved_by_nodeid = cpu_to_be32(23);
	dev->reserved_by = &f->sess;
	f->dlm.reserved_by_nodeid = 23;
	scst_res_lock(dev, &lksb);
	scst_clear_dev_reservation(dev);
	scst_res_unlock(dev, &lksb);
	KUNIT_EXPECT_EQ(test, f->cancels, 4);
	KUNIT_EXPECT_EQ(test, f->publishes, 2);
	KUNIT_EXPECT_EQ(test, f->toggles, 5);
	KUNIT_EXPECT_EQ(test, be32_to_cpu(lvb->reserved_by_nodeid), 0U);
	KUNIT_EXPECT_EQ(test, be32_to_cpu(f->shared.reserved_by_nodeid), 0U);
	KUNIT_EXPECT_EQ(test, f->retries, 0);

	/* A real cancellation detaches the session and requests a retry. */
	f->cancel = true;
	f->shared.reserved_by_nodeid = cpu_to_be32(23);
	*lvb = f->shared;
	dev->reserved_by = &f->sess;
	f->dlm.reserved_by_nodeid = 23;
	scst_res_lock(dev, &lksb);
	scst_clear_dev_reservation(dev);
	scst_res_unlock(dev, &lksb);
	KUNIT_EXPECT_NULL(test, dev->reserved_by);
	KUNIT_EXPECT_EQ(test, f->retries, 1);
	KUNIT_EXPECT_EQ(test, be32_to_cpu(lvb->reserved_by_nodeid), 23U);
	f->cancel = false;

	/* A peer took over while the local buffer still names node 23. */
	f->shared.reserved_by_nodeid = cpu_to_be32(17);
	scst_dlm_release_work(&f->dlm.release_work.work);
	KUNIT_EXPECT_EQ(test, be32_to_cpu(lvb->reserved_by_nodeid), 17U);
	KUNIT_EXPECT_EQ(test, be32_to_cpu(f->shared.reserved_by_nodeid), 17U);
	KUNIT_EXPECT_EQ(test, f->publishes, 2);

	/* A new local holder also prevents release. */
	f->shared.reserved_by_nodeid = cpu_to_be32(23);
	dev->reserved_by = &f->sess;
	scst_dlm_release_work(&f->dlm.release_work.work);
	KUNIT_EXPECT_EQ(test, be32_to_cpu(lvb->reserved_by_nodeid), 23U);
	KUNIT_EXPECT_EQ(test, be32_to_cpu(f->shared.reserved_by_nodeid), 23U);
	KUNIT_EXPECT_EQ(test, f->publishes, 2);
	dev->reserved_by = NULL;
	scst_dlm_release_work(&f->dlm.release_work.work);
	KUNIT_EXPECT_EQ(test, be32_to_cpu(lvb->reserved_by_nodeid), 0U);
	KUNIT_EXPECT_EQ(test, be32_to_cpu(f->shared.reserved_by_nodeid), 0U);
	KUNIT_EXPECT_EQ(test, f->publishes, 3);
	KUNIT_EXPECT_EQ(test, f->toggles, 8);

	/* A local release before joining has no peer state to update. */
	f->dlm.ls = NULL;
	dev->reserved_by = &f->sess;
	scst_res_lock(dev, &lksb);
	scst_clear_dev_reservation(dev);
	scst_res_unlock(dev, &lksb);
	KUNIT_EXPECT_EQ(test, f->retries, 1);

	/* A real cancel destroys a new request but preserves a conversion. */
	f->cancel = true;
	lksb.pr_dlm = &f->dlm;
	lksb.lksb.sb_lkid = 42;
	KUNIT_EXPECT_EQ(test, scst_dlm_lock_wait_timeout(NULL, DLM_LOCK_PW, &lksb,
							 DLM_LKF_CONVERT, NULL, NULL, 0),
			-DLM_ECANCEL);
	KUNIT_EXPECT_EQ(test, lksb.lksb.sb_lkid, 42U);
	KUNIT_EXPECT_EQ(test, scst_dlm_lock_wait_timeout(NULL, DLM_LOCK_EX, &lksb, 0,
							 PR_LOCK, NULL, 0),
			-DLM_ECANCEL);
	KUNIT_EXPECT_EQ(test, lksb.lksb.sb_lkid, 0U);
	mutex_destroy(&f->dlm.request_mutex);
	mutex_destroy(&f->dlm.ls_mutex);
	mutex_destroy(&dev->dev_pr_mutex);
}

struct dlm_missing_fixture {
	int cancels;
	int probes;
	int unlock_attempts;
	int busy_probes;
	bool vanished;
	bool released;
	struct scst_lksb *waiter;
	struct work_struct *work;
	bool busy;
	bool fail_cancel;
	bool fail_force;
	bool notify;
	const char *missing_lvb;
	int retries;
	int syncs;
	bool fail_release;
	int toggles;
	int released_pr;
};

static int dlm_missing_unlock(dlm_lockspace_t *ls, struct scst_lksb *lksb, int flags)
{
	struct kunit *test = kunit_get_current_test();
	struct dlm_missing_fixture *f = test->priv;

	KUNIT_EXPECT_EQ(test, lksb->lksb.sb_lkid, 42U);
	if (flags & DLM_LKF_CANCEL) {
		KUNIT_EXPECT_EQ(test, flags,
				DLM_LKF_CANCEL | (f->missing_lvb ? DLM_LKF_VALBLK : 0));
		f->cancels++;
		if (f->fail_cancel)
			return f->cancels == 1 ? -ENOBUFS : -EINVAL;
		return 0;
	}

	f->unlock_attempts++;
	KUNIT_EXPECT_EQ(test, flags, f->unlock_attempts == 1 ? DLM_LKF_FORCEUNLOCK : 0);
	if (f->fail_force && f->unlock_attempts == 1)
		return -ENOBUFS;
	/* A stale grant or NL downgrade cannot complete the destruction wait. */
	lksb->lksb.sb_status = 0;
	scst_dlm_ast(lksb);
	KUNIT_EXPECT_FALSE(test, completion_done(&lksb->drained));
	lksb->lksb.sb_status = -DLM_EUNLOCK;
	scst_dlm_ast(lksb);
	return 0;
}

static int dlm_probe_grant(dlm_lockspace_t *ls, struct scst_lksb *lksb, void (*bast)(void *, int))
{
	struct kunit *test = kunit_get_current_test();
	struct dlm_missing_fixture *f = test->priv;

	KUNIT_EXPECT_TRUE(test, mutex_is_locked(&lksb->pr_dlm->request_mutex));
	KUNIT_EXPECT_EQ(test, lksb->lksb.sb_lkid, 42U);
	f->probes++;
	/* A regression must fail the test instead of looping on a busy probe. */
	if (f->probes <= f->busy_probes)
		return -EBUSY;
	if (f->vanished && f->probes == f->busy_probes + 1)
		return -ENOENT;
	if (f->busy || f->vanished) {
		lksb->lksb.sb_status = -DLM_ECANCEL;
		scst_dlm_ast(lksb);
		return -EBUSY;
	}
	return 0;
}

static int dlm_waiter_lock(dlm_lockspace_t *ls, int mode, struct scst_lksb *lock, int flags,
			   const char *name, void (*bast)(void *, int))
{
	struct kunit *test = kunit_get_current_test();
	struct dlm_missing_fixture *f = test->priv;

	if (f->missing_lvb) {
		if (mode != DLM_LOCK_PW || strcmp(name, f->missing_lvb) || f->waiter) {
			lock->lksb.sb_lkid = 1;
			if (mode == DLM_LOCK_PW) {
				struct pr_lvb *lvb = (void *)lock->lksb.sb_lvbptr;

				KUNIT_EXPECT_STREQ(test, name, PR_DATA_LOCK);
				KUNIT_EXPECT_EQ(test, flags, DLM_LKF_VALBLK);
				if (f->waiter) {
					KUNIT_EXPECT_PTR_NE(test, lock, f->waiter);
					KUNIT_EXPECT_PTR_NE(test, lock->lksb.sb_lvbptr,
							    f->waiter->lksb.sb_lvbptr);
				}
				lvb->version = 1;
				lvb->pr_generation = cpu_to_be32(9);
				lvb->nr_registrants = cpu_to_be32(f->waiter ? 0 : 1);
			}
			return 0;
		}
		KUNIT_EXPECT_EQ(test, mode, DLM_LOCK_PW);
		KUNIT_EXPECT_EQ(test, flags, DLM_LKF_VALBLK);
		KUNIT_EXPECT_NULL(test, bast);
	} else if (f->notify) {
		if (mode == DLM_LOCK_EX) {
			KUNIT_EXPECT_STREQ(test, name, PR_LOCK);
			lock->lksb.sb_lkid = 1;
			return 0;
		}
		if (flags & DLM_LKF_CONVERT)
			return 0;
		KUNIT_EXPECT_EQ(test, mode, DLM_LOCK_PR);
		KUNIT_EXPECT_STREQ(test, name, f->toggles == 1 ? "pr_pre_17" : "pr_post_17");
		if (++f->toggles < 3) {
			lock->lksb.sb_lkid = 2;
			return 0;
		}
	} else {
		KUNIT_EXPECT_STREQ(test, name, PR_LOCK);
		KUNIT_EXPECT_EQ(test, mode, DLM_LOCK_EX);
	}
	KUNIT_EXPECT_NOT_NULL(test, lock->pr_dlm);
	f->waiter = lock;
	return scst_dlm_lock_wait_timeout(ls, mode, lock, flags, name, bast, 0);
}

static void dlm_capture_reap(struct work_struct *work)
{
	struct dlm_missing_fixture *f = kunit_get_current_test()->priv;

	KUNIT_EXPECT_NULL(kunit_get_current_test(), f->work);
	f->work = work;
}

static void dlm_flush_reap(struct work_struct *work)
{
	struct kunit *test = kunit_get_current_test();
	struct dlm_missing_fixture *f = test->priv;

	if (!f->work)
		return;
	KUNIT_ASSERT_PTR_EQ(test, work, f->work);
	work->func(work);
	f->work = NULL;
}

static int dlm_release_waiters(dlm_lockspace_t *ls, const char *cl_dev_id)
{
	struct kunit *test = kunit_get_current_test();
	struct dlm_missing_fixture *f = test->priv;

	KUNIT_EXPECT_PTR_EQ(test, ls, (dlm_lockspace_t *)f);
	KUNIT_EXPECT_NULL(test, f->work);
	if (f->fail_release)
		return -EBUSY;
	if (f->vanished && f->waiter) {
		/* The last callback can arrive after the lock ID has disappeared. */
		KUNIT_EXPECT_FALSE(test, completion_done(&f->waiter->completion));
		if (f->missing_lvb) {
			KUNIT_EXPECT_NOT_NULL(test, f->waiter->lksb.sb_lvbptr);
			if (f->waiter->lksb.sb_lvbptr)
				memset(f->waiter->lksb.sb_lvbptr, 0, PR_DLM_LVB_LEN);
		}
		f->waiter->lksb.sb_status = -DLM_ECANCEL;
		scst_dlm_ast(f->waiter);
		KUNIT_EXPECT_TRUE(test, completion_done(&f->waiter->completion));
	}
	f->released = true;
	return 0;
}

enum dlm_waiter_outcome {
	DLM_ID_GONE,
	DLM_LATE_GRANT,
	DLM_LATE_CANCEL,
	DLM_MISSED_GRANT,
	DLM_MISSED_CANCEL,
	DLM_REUSED_ID,
	DLM_DISTINCT_ID,
};

/* A cleanup retry reuses ID 42. A peer notification gets its own ID. */
static int dlm_next_grant(dlm_lockspace_t *ls, int mode, struct scst_lksb *lock, int flags,
			  const char *name, void (*bast)(void *, int))
{
	dlm_submit_pending(ls, mode, lock, flags, name, bast);
	if (mode == DLM_LOCK_PR)
		lock->lksb.sb_lkid = 43;
	scst_dlm_ast(lock);
	return 0;
}

static void dlm_grant_next_lock(struct kunit *test, struct scst_pr_dlm_data *dlm,
				dlm_lockspace_t *ls, enum dlm_waiter_outcome outcome)
{
	struct scst_lksb next = { .pr_dlm = dlm };
	bool reuse = outcome == DLM_REUSED_ID;
	int res;

	kunit_activate_static_stub(test, scst_dlm_submit_lock, dlm_next_grant);
	dlm_assert_stub(test, scst_dlm_submit_lock, dlm_next_grant);
	res = scst_dlm_lock_wait_timeout(ls, reuse ? DLM_LOCK_EX : DLM_LOCK_PR, &next, 0,
					 reuse ? PR_LOCK : "pr_post_17", NULL, 0);
	KUNIT_EXPECT_EQ(test, res, 0);
	KUNIT_EXPECT_EQ(test, next.lksb.sb_lkid, reuse ? 42U : 43U);
	dlm_pending_stub(test);
}

static void dlm_deferred_cancel(struct kunit *test, enum dlm_waiter_outcome outcome)
{
	bool callback = outcome == DLM_LATE_GRANT || outcome == DLM_LATE_CANCEL;
	bool grant = outcome == DLM_LATE_GRANT || outcome == DLM_MISSED_GRANT ||
		     outcome == DLM_DISTINCT_ID;
	struct dlm_missing_fixture f = {
		.busy_probes = outcome == DLM_ID_GONE ? 0 : 2,
		.vanished = outcome == DLM_ID_GONE || outcome == DLM_MISSED_CANCEL,
	};
	struct scst_pr_dlm_data *dlm;
	struct scst_device *dev;
	struct scst_lksb caller;
	dlm_lockspace_t *ls = (void *)&f;

	dev = kunit_kzalloc(test, sizeof(*dev), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, dev);
	dlm = kunit_kzalloc(test, sizeof(*dlm), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, dlm);
	spin_lock_init(&dev->dev_lock);
	dev->cl_ops = &scst_dlm_cl_ops;
	dev->pr_dlm = dlm;
	dlm->ls = ls;
	mutex_init(&dlm->ls_mutex);
	mutex_init(&dlm->request_mutex);
	init_llist_head(&dlm->retired);
	test->priv = &f;

	scst_res_lock(dev, &caller);
	scst_res_unlock(dev, &caller);
	KUNIT_EXPECT_FALSE(test, mutex_is_locked(&dlm->ls_mutex));
	KUNIT_EXPECT_NULL(test, caller.pr_dlm);
	KUNIT_EXPECT_NULL(test, dlm->command);
	KUNIT_EXPECT_EQ(test, caller.lksb.sb_lkid, 0U);
	KUNIT_EXPECT_EQ(test, f.cancels, 1);
	KUNIT_EXPECT_EQ(test, f.probes, 1);
	KUNIT_EXPECT_EQ(test, f.unlock_attempts, 0);
	KUNIT_EXPECT_EQ(test, !!f.work, outcome != DLM_ID_GONE);
	if (llist_empty(&dlm->retired)) {
		KUNIT_FAIL(test, "DLM waiter was not retained");
		f.waiter = NULL;
	}

	/* The reset has returned and the caller can reuse its stack. */
	caller.lksb.sb_lkid = 43;
	dlm->ls = NULL;
	if (f.work && f.waiter) {
		KUNIT_EXPECT_EQ(test, f.waiter->lksb.sb_lkid, 42U);
		if (callback) {
			/* Leave the reaper queued until lockspace cleanup flushes it. */
			f.waiter->lksb.sb_status = grant ? 0 : -DLM_ECANCEL;
			scst_dlm_ast(f.waiter);
		} else {
			if (outcome == DLM_REUSED_ID || outcome == DLM_DISTINCT_ID)
				dlm_grant_next_lock(test, dlm, ls, outcome);
			scst_dlm_reap_waiter(ls, f.waiter, 0);
			f.work = NULL;
		}
	}
	scst_dlm_release_waiters(dlm, ls);
	KUNIT_EXPECT_TRUE(test, hlist_empty(&dlm->pending));
	KUNIT_EXPECT_EQ(test, f.probes, callback || outcome == DLM_ID_GONE ||
			outcome == DLM_REUSED_ID ? 1 : 3);
	KUNIT_EXPECT_EQ(test, f.unlock_attempts, grant ? 1 : 0);
	KUNIT_EXPECT_EQ(test, f.cancels, 1);
	KUNIT_EXPECT_TRUE(test, f.released);
	KUNIT_EXPECT_TRUE(test, llist_empty(&dlm->retired));
	KUNIT_EXPECT_EQ(test, caller.lksb.sb_lkid, 43U);
	KUNIT_EXPECT_EQ(test, caller.lksb.sb_status, 0);
	mutex_destroy(&dlm->request_mutex);
	mutex_destroy(&dlm->ls_mutex);
	test->priv = NULL;
}

static void dlm_waiter_stubs(struct kunit *test)
{
	dlm_pending_stub(test);
	kunit_activate_static_stub(test, scst_dlm_lock_wait, dlm_waiter_lock);
	dlm_assert_stub(test, scst_dlm_lock_wait, dlm_waiter_lock);
	kunit_activate_static_stub(test, scst_dlm_unlock, dlm_missing_unlock);
	dlm_assert_stub(test, scst_dlm_unlock, dlm_missing_unlock);
	kunit_activate_static_stub(test, scst_dlm_drop_grant, dlm_probe_grant);
	dlm_assert_stub(test, scst_dlm_drop_grant, dlm_probe_grant);
	kunit_activate_static_stub(test, scst_dlm_queue_reap, dlm_capture_reap);
	dlm_assert_stub(test, scst_dlm_queue_reap, dlm_capture_reap);
	kunit_activate_static_stub(test, scst_dlm_flush_reap, dlm_flush_reap);
	dlm_assert_stub(test, scst_dlm_flush_reap, dlm_flush_reap);
	kunit_activate_static_stub(test, scst_dlm_release_lockspace, dlm_release_waiters);
	dlm_assert_stub(test, scst_dlm_release_lockspace, dlm_release_waiters);
}

static void scst_dlm_deferred_cancel(struct kunit *test)
{
	dlm_waiter_stubs(test);
	dlm_deferred_cancel(test, DLM_ID_GONE);
	dlm_deferred_cancel(test, DLM_LATE_GRANT);
	dlm_deferred_cancel(test, DLM_LATE_CANCEL);
	dlm_deferred_cancel(test, DLM_MISSED_GRANT);
	dlm_deferred_cancel(test, DLM_MISSED_CANCEL);
	dlm_deferred_cancel(test, DLM_REUSED_ID);
	dlm_deferred_cancel(test, DLM_DISTINCT_ID);
}

static void dlm_waiter_unlock(dlm_lockspace_t *ls, struct scst_lksb *lock, const char *name)
{
	struct kunit *test = kunit_get_current_test();
	struct dlm_missing_fixture *f = test->priv;

	if (f->missing_lvb && !lock->lksb.sb_lkid)
		return;
	KUNIT_EXPECT_PTR_NE(test, lock, f->waiter);
	if (name && !strcmp(name, PR_LOCK))
		f->released_pr++;
	dlm_test_unlock(ls, lock, name);
}

static void scst_dlm_vanished_post(struct kunit *test)
{
	struct dlm_missing_fixture f = { .notify = true, .vanished = true };
	struct scst_pr_dlm_data *dlm;
	struct scst_device *dev;
	struct scst_lksb caller;
	u32 peer = 17;

	dev = kunit_kzalloc(test, sizeof(*dev), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, dev);
	dlm = kunit_kzalloc(test, sizeof(*dlm), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, dlm);
	test->priv = &f;
	dlm_waiter_stubs(test);
	kunit_activate_static_stub(test, scst_dlm_remove_lock, dlm_waiter_unlock);
	dlm_assert_stub(test, scst_dlm_remove_lock, dlm_waiter_unlock);
	scst_pr_init(dev);
	spin_lock_init(&dev->dev_lock);
	dev->virt_name = "post-test";
	dev->cl_ops = &scst_dlm_cl_ops;
	dev->pr_dlm = dlm;
	dlm->dev = dev;
	dlm->ls = (void *)&f;
	dlm->local_nodeid = 23;
	dlm->participants = 1;
	dlm->nodeid = &peer;
	dlm->data_lksb.lksb.sb_lkid = 3;
	dlm->data_lksb.lksb.sb_lvbptr = dlm->lvb;
	mutex_init(&dlm->ls_mutex);
	mutex_init(&dlm->request_mutex);
	init_llist_head(&dlm->retired);

	dev->cl_ops->pr_write_lock(dev, &caller);
	KUNIT_EXPECT_PTR_EQ(test, caller.pr_dlm, dlm);
	dev->cl_ops->pr_write_unlock(dev, &caller);
	KUNIT_EXPECT_EQ(test, f.toggles, 3);
	KUNIT_EXPECT_EQ(test, f.cancels, 1);
	KUNIT_EXPECT_EQ(test, f.probes, 1);
	KUNIT_EXPECT_EQ(test, f.unlock_attempts, 0);
	KUNIT_EXPECT_NULL(test, f.work);
	KUNIT_EXPECT_EQ(test, f.released_pr, 1);
	KUNIT_EXPECT_FALSE(test, mutex_is_locked(&dlm->ls_mutex));
	KUNIT_EXPECT_NULL(test, dlm->command);
	KUNIT_EXPECT_TRUE(test, hlist_empty(&dlm->pending));
	if (llist_empty(&dlm->retired)) {
		KUNIT_FAIL(test, "Last POST waiter was not retained");
		f.waiter = NULL;
	}
	/* Deliver the missing CANCEL callback only after PR_LOCK is free. */
	scst_dlm_release_waiters(dlm, dlm->ls);
	KUNIT_EXPECT_TRUE(test, f.released);
	mutex_destroy(&dlm->request_mutex);
	mutex_destroy(&dlm->ls_mutex);
	mutex_destroy(&dev->dev_pr_mutex);
	test->priv = NULL;
}

enum dlm_vanished_request {
	DLM_JOIN_MISSED_CANCEL,
	DLM_JOIN_LATE_CANCEL,
	DLM_REREAD_LATE_CANCEL,
};

static void dlm_vanished_pr_lock(struct kunit *test, enum dlm_vanished_request request)
{
	struct dlm_missing_fixture f = { .vanished = true };
	dlm_lockspace_t *ls = (void *)&f;
	struct scst_pr_dlm_data *dlm;
	struct scst_device *dev;

	dev = kunit_kzalloc(test, sizeof(*dev), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, dev);
	dlm = kunit_kzalloc(test, sizeof(*dlm), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, dlm);
	dev->pr_dlm = dlm;
	dlm->dev = dev;
	mutex_init(&dlm->ls_mutex);
	mutex_init(&dlm->request_mutex);
	init_llist_head(&dlm->retired);
	test->priv = &f;

	if (request != DLM_REREAD_LATE_CANCEL) {
		int res;

		mutex_lock(&dlm->ls_mutex);
		res = scst_dlm_join_lockspace(dev, ls);
		mutex_unlock(&dlm->ls_mutex);
		KUNIT_EXPECT_EQ(test, res, -ETIMEDOUT);
		KUNIT_EXPECT_NULL(test, dlm->ls);
	} else {
		dlm->ls = ls;
		scst_reread_lvb_work(&dlm->reread_lvb_work);
		dlm->ls = NULL;
	}
	KUNIT_EXPECT_EQ(test, f.cancels, 1);
	KUNIT_EXPECT_EQ(test, f.probes, 1);
	KUNIT_EXPECT_EQ(test, f.unlock_attempts, 0);
	KUNIT_EXPECT_NULL(test, f.work);
	if (llist_empty(&dlm->retired)) {
		KUNIT_FAIL(test, "DLM waiter was not retained");
		f.waiter = NULL;
	}
	if (f.waiter)
		KUNIT_EXPECT_EQ(test, f.waiter->lksb.sb_lkid, 0U);
	/* Otherwise deliver the late AST from the lockspace release stub. */
	if (request == DLM_JOIN_MISSED_CANCEL)
		f.waiter = NULL;
	scst_dlm_release_waiters(dlm, ls);
	KUNIT_EXPECT_TRUE(test, f.released);
	KUNIT_EXPECT_TRUE(test, llist_empty(&dlm->retired));
	mutex_destroy(&dlm->request_mutex);
	mutex_destroy(&dlm->ls_mutex);
	test->priv = NULL;
}

static void scst_dlm_vanished_pr_lock(struct kunit *test)
{
	dlm_waiter_stubs(test);
	dlm_vanished_pr_lock(test, DLM_JOIN_MISSED_CANCEL);
	dlm_vanished_pr_lock(test, DLM_JOIN_LATE_CANCEL);
	dlm_vanished_pr_lock(test, DLM_REREAD_LATE_CANCEL);
}

static void dlm_vanished_join_data(struct kunit *test, const char *name, bool fail_release)
{
	struct dlm_missing_fixture f = {
		.vanished = true, .fail_release = fail_release, .missing_lvb = name,
	};
	bool slot = strcmp(name, PR_DATA_LOCK) != 0;
	dlm_lockspace_t *ls = (void *)&f;
	struct scst_pr_dlm_data *dlm;
	struct scst_device *dev;
	int res;

	dev = kunit_kzalloc(test, sizeof(*dev), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, dev);
	dlm = kunit_kzalloc(test, sizeof(*dlm), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, dlm);
	test->priv = &f;
	scst_pr_init(dev);
	dev->pr_dlm = dlm;
	dlm->dev = dev;
	dlm->data_lksb.pr_dlm = dlm;
	dlm->data_lksb.lksb.sb_lvbptr = dlm->lvb;
	dev->virt_name = "join-test";
	mutex_init(&dlm->ls_mutex);
	mutex_init(&dlm->request_mutex);
	init_llist_head(&dlm->retired);

	mutex_lock(&dlm->ls_mutex);
	res = scst_dlm_join_lockspace(dev, ls);
	mutex_unlock(&dlm->ls_mutex);
	KUNIT_EXPECT_EQ(test, res, -ETIMEDOUT);
	KUNIT_EXPECT_NULL(test, dlm->ls);
	KUNIT_EXPECT_EQ(test, f.cancels, 1);
	KUNIT_EXPECT_EQ(test, f.probes, 1);
	KUNIT_EXPECT_EQ(test, f.unlock_attempts, 0);
	KUNIT_EXPECT_EQ(test, f.released_pr, 1);
	KUNIT_EXPECT_NULL(test, f.work);
	KUNIT_EXPECT_TRUE(test, hlist_empty(&dlm->pending));
	if (slot) {
		KUNIT_EXPECT_FALSE(test, llist_empty(&dlm->retired));
		if (llist_empty(&dlm->retired))
			f.waiter = NULL;
		KUNIT_EXPECT_PTR_NE(test, f.waiter, &dlm->data_lksb);
	} else {
		KUNIT_EXPECT_PTR_EQ(test, f.waiter, &dlm->data_lksb);
	}
	KUNIT_EXPECT_EQ(test, dlm->data_lksb.lksb.sb_lkid, 0U);
	KUNIT_EXPECT_PTR_EQ(test, dlm->data_lksb.lksb.sb_lvbptr, (void *)dlm->lvb);
	KUNIT_EXPECT_EQ(test, dlm->data_ast_pending, !slot);
	/* Only a successful release delivers the delayed cancellation here. */
	scst_dlm_release_waiters(dlm, ls);
	KUNIT_EXPECT_EQ(test, f.released, !fail_release);
	KUNIT_EXPECT_EQ(test, dlm->data_ast_pending, fail_release);
	mutex_destroy(&dlm->request_mutex);
	mutex_destroy(&dlm->ls_mutex);
	mutex_destroy(&dev->dev_pr_mutex);
	test->priv = NULL;
}

static void scst_dlm_vanished_join_data(struct kunit *test)
{
	dlm_waiter_stubs(test);
	kunit_activate_static_stub(test, scst_dlm_remove_lock, dlm_waiter_unlock);
	dlm_assert_stub(test, scst_dlm_remove_lock, dlm_waiter_unlock);
	dlm_vanished_join_data(test, PR_DATA_LOCK, false);
	dlm_vanished_join_data(test, PR_DATA_LOCK, true);
	dlm_vanished_join_data(test, "pr_reg_00", false);
}

static void dlm_missing_retry(struct scst_pr_dlm_data *dlm, unsigned long delay)
{
	struct kunit *test = kunit_get_current_test();
	struct dlm_missing_fixture *f = test->priv;

	KUNIT_EXPECT_TRUE(test, dlm->import_pending);
	KUNIT_EXPECT_GT(test, delay, 0UL);
	f->retries++;
}

static void dlm_missing_sync(struct scst_device *dev)
{
	struct dlm_missing_fixture *f = kunit_get_current_test()->priv;

	f->syncs++;
}

static void scst_dlm_vanished_retry(struct kunit *test)
{
	struct dlm_missing_fixture f = { .vanished = true, .missing_lvb = PR_DATA_LOCK };
	struct scst_pr_dlm_data *dlm;
	struct scst_device *dev;

	dev = kunit_kzalloc(test, sizeof(*dev), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, dev);
	dlm = kunit_kzalloc(test, sizeof(*dlm), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, dlm);
	dlm_waiter_stubs(test);
	kunit_activate_static_stub(test, scst_dlm_remove_lock, dlm_waiter_unlock);
	dlm_assert_stub(test, scst_dlm_remove_lock, dlm_waiter_unlock);
	kunit_activate_static_stub(test, scst_dlm_schedule_import, dlm_missing_retry);
	dlm_assert_stub(test, scst_dlm_schedule_import, dlm_missing_retry);
	kunit_activate_static_stub(test, scst_pr_sync_device_file, dlm_missing_sync);
	dlm_assert_stub(test, scst_pr_sync_device_file, dlm_missing_sync);
	test->priv = &f;
	scst_pr_init(dev);
	spin_lock_init(&dev->dev_lock);
	dev->virt_name = "retry-test";
	dev->pr_dlm = dlm;
	dlm->dev = dev;
	dlm->ls = (void *)&f;
	dlm->local_nodeid = 23;
	dlm->data_lksb.pr_dlm = dlm;
	dlm->data_lksb.lksb.sb_lvbptr = dlm->lvb;
	mutex_init(&dlm->ls_mutex);
	mutex_init(&dlm->request_mutex);
	init_llist_head(&dlm->retired);

	/* The previous import dropped the data lock after a failed downgrade. */
	dlm->import_pending = true;
	scst_lvb_upd_work(&dlm->lvb_upd_work.work);
	KUNIT_EXPECT_EQ(test, f.cancels, 1);
	KUNIT_EXPECT_EQ(test, f.probes, 1);
	KUNIT_EXPECT_EQ(test, f.retries, 1);
	KUNIT_EXPECT_EQ(test, f.syncs, 0);
	KUNIT_EXPECT_EQ(test, f.released_pr, 1);
	KUNIT_EXPECT_FALSE(test, mutex_is_locked(&dlm->ls_mutex));
	KUNIT_EXPECT_TRUE(test, dlm->import_pending);
	KUNIT_EXPECT_EQ(test, dlm->data_lksb.lksb.sb_lkid, 0U);
	KUNIT_EXPECT_TRUE(test, hlist_empty(&dlm->pending));
	KUNIT_EXPECT_FALSE(test, llist_empty(&dlm->retired));
	if (llist_empty(&dlm->retired)) {
		f.waiter = NULL;
		goto out;
	}

	/* Grant the next request before delivering the old cancellation. */
	scst_lvb_upd_work(&dlm->lvb_upd_work.work);
	KUNIT_EXPECT_FALSE(test, dlm->import_pending);
	KUNIT_EXPECT_EQ(test, f.syncs, 1);
	KUNIT_EXPECT_EQ(test, f.retries, 1);
	KUNIT_EXPECT_EQ(test, f.released_pr, 2);
	KUNIT_EXPECT_EQ(test, dev->pr_generation, 9U);
out:
	scst_dlm_release_waiters(dlm, dlm->ls);
	KUNIT_EXPECT_TRUE(test, f.released);
	KUNIT_EXPECT_TRUE(test, llist_empty(&dlm->retired));
	KUNIT_EXPECT_EQ(test, dlm->data_lksb.lksb.sb_lkid, 1U);
	KUNIT_EXPECT_EQ(test, dlm->data_lksb.lksb.sb_status, 0);
	KUNIT_EXPECT_EQ(test, ((struct pr_lvb *)dlm->lvb)->version, 1);
	mutex_destroy(&dlm->request_mutex);
	mutex_destroy(&dlm->ls_mutex);
	mutex_destroy(&dev->dev_pr_mutex);
	test->priv = NULL;
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 10, 0)
static int dlm_revert_pw(dlm_lockspace_t *ls, struct scst_lksb *lksb)
{
	const struct dlm_missing_fixture *f = kunit_get_current_test()->priv;

	/* A late original callback cannot complete the conversion back to CR. */
	lksb->lksb.sb_status = 0;
	scst_dlm_ast(lksb);
	KUNIT_EXPECT_FALSE(kunit_get_current_test(), completion_done(&lksb->drained));
	if (f->fail_cancel)
		return -EBUSY;
	scst_dlm_revert_ast(lksb);
	return 0;
}
#endif

static void scst_dlm_missing_grant(struct kunit *test)
{
	struct dlm_missing_fixture *f = kunit_kzalloc(test, sizeof(*f), GFP_KERNEL);
	struct scst_lksb lksb = {};
	struct scst_pr_dlm_data *dlm;

	KUNIT_ASSERT_NOT_NULL(test, f);
	dlm = kunit_kzalloc(test, sizeof(*dlm), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, dlm);
	mutex_init(&dlm->request_mutex);
	lksb.pr_dlm = dlm;
	dlm_pending_stub(test);
	f->fail_force = true;
	test->priv = f;
	kunit_activate_static_stub(test, scst_dlm_unlock, dlm_missing_unlock);
	dlm_assert_stub(test, scst_dlm_unlock, dlm_missing_unlock);
	kunit_activate_static_stub(test, scst_dlm_drop_grant, dlm_probe_grant);
	dlm_assert_stub(test, scst_dlm_drop_grant, dlm_probe_grant);
	lksb.lksb.sb_lkid = 42;
	KUNIT_EXPECT_EQ(test, scst_dlm_lock_wait_timeout(NULL, DLM_LOCK_EX, &lksb, 0,
							 PR_LOCK, NULL, 0),
			-ETIMEDOUT);
	KUNIT_EXPECT_EQ(test, f->cancels, 1);
	KUNIT_EXPECT_EQ(test, f->probes, 1);
	KUNIT_EXPECT_EQ(test, f->unlock_attempts, 2);
	KUNIT_EXPECT_EQ(test, lksb.lksb.sb_lkid, 0U);
	KUNIT_EXPECT_FALSE(test, completion_done(&lksb.drained));

	/* The same storage is now free. A pending cancellation can win. */
	f->busy = true;
	lksb.lksb.sb_lkid = 42;
	KUNIT_EXPECT_EQ(test, scst_dlm_lock_wait_timeout(NULL, DLM_LOCK_EX, &lksb, 0,
							 PR_LOCK, NULL, 0),
			-DLM_ECANCEL);
	KUNIT_EXPECT_EQ(test, f->cancels, 2);
	KUNIT_EXPECT_EQ(test, f->probes, 2);
	KUNIT_EXPECT_EQ(test, f->unlock_attempts, 2);
	KUNIT_EXPECT_EQ(test, lksb.lksb.sb_lkid, 0U);

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 10, 0)
	/* A lost PW conversion keeps the lock ID and must not force-unlock it. */
	kunit_activate_static_stub(test, scst_dlm_revert_pw, dlm_revert_pw);
	dlm_assert_stub(test, scst_dlm_revert_pw, dlm_revert_pw);
	lksb.lksb.sb_lkid = 42;
	KUNIT_EXPECT_EQ(test, scst_dlm_lock_wait_timeout(NULL, DLM_LOCK_PW, &lksb,
							 DLM_LKF_CONVERT, NULL, NULL, 0),
			-ETIMEDOUT);
	KUNIT_EXPECT_EQ(test, f->cancels, 3);
	KUNIT_EXPECT_EQ(test, f->unlock_attempts, 2);
	KUNIT_EXPECT_EQ(test, lksb.lksb.sb_lkid, 42U);

	/* A failed CANCEL leaves the PW conversion live. Its late grant wins. */
	*f = (struct dlm_missing_fixture) { .fail_cancel = true };
	KUNIT_EXPECT_EQ(test, scst_dlm_lock_wait_timeout(NULL, DLM_LOCK_PW, &lksb,
							 DLM_LKF_CONVERT, NULL, NULL, 0),
			0);
	KUNIT_EXPECT_EQ(test, f->cancels, 1);
	KUNIT_EXPECT_EQ(test, f->unlock_attempts, 0);
	KUNIT_EXPECT_EQ(test, lksb.lksb.sb_lkid, 42U);
#endif
	/* A queued PR_LOCK needs no grant before FORCEUNLOCK after a failed CANCEL. */
	*f = (struct dlm_missing_fixture) { .fail_cancel = true, .busy = true };
	lksb.lksb.sb_lkid = 42;
	KUNIT_EXPECT_EQ(test, scst_dlm_lock_wait_timeout(NULL, DLM_LOCK_EX, &lksb, 0,
							 PR_LOCK, NULL, 0),
			-ETIMEDOUT);
	KUNIT_EXPECT_EQ(test, f->cancels, 1);
	KUNIT_EXPECT_EQ(test, f->probes, 0);
	KUNIT_EXPECT_EQ(test, f->unlock_attempts, 1);
	KUNIT_EXPECT_EQ(test, lksb.lksb.sb_lkid, 0U);
	KUNIT_EXPECT_FALSE(test, completion_done(&lksb.drained));
	mutex_destroy(&dlm->request_mutex);
}

struct dlm_join_fixture {
	struct scst_device dev;
	struct scst_pr_dlm_data dlm;
	struct pr_reg_lvb slots[2];
	struct dlm_ua_lvb published_ua;
	int ua_mode;
	int ua_rx_locks;
	int ua_rx_unlocks;
	u8 holder_mask;
	u32 repaired_owner;
	int data_pw;
	int slot_writes;
	u32 old_slot_id;
	int pre_join_ex;
	int post_join_nl;
	int pre_upd_ex;
	int post_upd_nl;
	void (*pre_join_bast)(void *bastarg, int mode);
	void (*post_join_bast)(void *bastarg, int mode);
	void (*pre_upd_bast)(void *bastarg, int mode);
	void (*post_upd_bast)(void *bastarg, int mode);
	int rereads;
	bool published;
	u8 published_aptpl;
	u32 published_count;
	u32 published_gen;
	u32 peer;
	int toggles;
	int imports;
	int syncs;
	int released_slots;
	struct scst_lksb *first_lock;
	int retries;
	bool peer_updating;
	bool cancel_data_pw;
	bool fail_data_cr;
	bool fail_slot_cr;
	bool empty_repair;
	bool stale_spc2;
	bool invalid_second;
	bool released_first;
	bool released_second;
	bool joining;
	bool pr_locked;
	bool data_locked;
	bool repaired;
	bool no_response;
	bool rolled_back;
};

static void dlm_check_join_locks(struct kunit *test, const struct scst_pr_dlm_data *dlm, bool held)
{
	KUNIT_EXPECT_EQ(test, !!dlm->data_lksb.lksb.sb_lkid, held);
	KUNIT_EXPECT_EQ(test, !!dlm->pre_join_lksb.lksb.sb_lkid, held);
	KUNIT_EXPECT_EQ(test, !!dlm->post_join_lksb.lksb.sb_lkid, held);
	KUNIT_EXPECT_EQ(test, !!dlm->pre_upd_lksb.lksb.sb_lkid, held);
	KUNIT_EXPECT_EQ(test, !!dlm->post_upd_lksb.lksb.sb_lkid, held);
}

static void dlm_check_join_import(struct kunit *test, const struct dlm_join_fixture *f)
{
	const struct scst_device *dev = &f->dev;

	KUNIT_EXPECT_EQ(test, dev->pr_generation, 10U);
	KUNIT_EXPECT_EQ(test, f->dlm.reserved_by_nodeid, f->repaired_owner);
	if (f->empty_repair || f->stale_spc2) {
		KUNIT_EXPECT_TRUE(test, list_empty(&dev->dev_registrants_list));
		KUNIT_EXPECT_NULL(test, dev->pr_holder);
		KUNIT_EXPECT_FALSE(test, dev->pr_is_set);
		KUNIT_EXPECT_EQ(test, dev->pr_type, (u8)TYPE_UNSPECIFIED);
		KUNIT_EXPECT_FALSE(test, dev->pr_aptpl);
		return;
	}

	KUNIT_EXPECT_TRUE(test, dev->pr_aptpl);
	KUNIT_EXPECT_TRUE(test, dev->pr_is_set);
	KUNIT_EXPECT_TRUE(test, list_is_singular(&dev->dev_registrants_list));
	KUNIT_EXPECT_NOT_NULL(test, dev->pr_holder);
	if (dev->pr_holder)
		KUNIT_EXPECT_EQ(test, be64_to_cpu(dev->pr_holder->key), 11ULL);
}

static void dlm_join_unlock(dlm_lockspace_t *ls, struct scst_lksb *lksb, const char *name)
{
	struct kunit *test = kunit_get_current_test();
	struct dlm_join_fixture *f = test->priv;

	if (name && !strcmp(name, PR_LOCK)) {
		KUNIT_EXPECT_TRUE(test, f->pr_locked);
		KUNIT_EXPECT_FALSE(test, f->data_locked);
		if (f->joining && !f->fail_data_cr && !f->fail_slot_cr) {
			KUNIT_EXPECT_PTR_EQ(test, f->dlm.ls, ls);
			KUNIT_EXPECT_EQ(test, f->pre_join_ex, 1);
			KUNIT_EXPECT_EQ(test, f->post_join_nl, 1);
			KUNIT_EXPECT_EQ(test, f->pre_upd_ex, 1);
			KUNIT_EXPECT_EQ(test, f->post_upd_nl, 1);
			KUNIT_EXPECT_PTR_EQ(test, f->pre_join_bast, f->pre_upd_bast);
			KUNIT_EXPECT_PTR_EQ(test, f->post_join_bast, f->post_upd_bast);
			KUNIT_EXPECT_PTR_NE(test, f->pre_join_bast, f->post_join_bast);
			KUNIT_EXPECT_EQ(test, f->repaired, !f->stale_spc2);
			KUNIT_EXPECT_EQ(test, f->toggles, 3);
			KUNIT_EXPECT_EQ(test, f->syncs, 1);
			dlm_check_join_import(test, f);
		} else {
			KUNIT_EXPECT_NOT_NULL(test, f->dev.pr_holder);
			if (f->joining) {
				KUNIT_EXPECT_NULL(test, f->dlm.ls);
				dlm_check_join_locks(test, &f->dlm, false);
			}
		}
		f->pr_locked = false;
		/* The responder detaches now. It never sends its queued notification. */
		if (!f->dlm.import_pending)
			f->dlm.participants = 0;
	} else if (lksb == &f->dlm.data_lksb) {
		KUNIT_EXPECT_TRUE(test, f->pr_locked);
		KUNIT_EXPECT_EQ(test, f->data_locked, f->fail_data_cr);
		f->data_locked = false;
	} else if (!name && lksb->lksb.sb_lkid >= 100) {
		if (lksb->lksb.sb_lkid == 100)
			f->released_first = true;
		if (lksb->lksb.sb_lkid == 101)
			f->released_second = true;
		f->released_slots++;
	}
	dlm_test_unlock(ls, lksb, name);
}

static int dlm_join_lock(dlm_lockspace_t *ls, int mode, struct scst_lksb *lksb, int flags,
			 const char *name, void (*bast)(void *, int))
{
	struct kunit *test = kunit_get_current_test();
	struct dlm_join_fixture *f = test->priv;

	if (!(flags & DLM_LKF_CONVERT))
		lksb->lksb.sb_lkid = 1;
	if (name && !strcmp(name, PR_LOCK)) {
		KUNIT_EXPECT_EQ(test, mode, DLM_LOCK_EX);
		KUNIT_EXPECT_EQ(test, !!mutex_is_locked(&f->dlm.ls_mutex), f->joining);
		KUNIT_EXPECT_FALSE(test, f->pr_locked);
		f->pr_locked = true;
		return 0;
	}
	if (f->joining)
		KUNIT_EXPECT_TRUE(test, f->pr_locked);
	if (f->joining && (lksb == &f->dlm.post_join_lksb || lksb == &f->dlm.post_upd_lksb)) {
		KUNIT_EXPECT_PTR_EQ(test, lksb->pr_dlm, &f->dlm);
		KUNIT_EXPECT_FALSE(test, flags & DLM_LKF_CONVERT);
		KUNIT_EXPECT_EQ(test, mode, DLM_LOCK_NL);
		KUNIT_EXPECT_NOT_NULL(test, bast);
		if (lksb == &f->dlm.post_join_lksb) {
			KUNIT_EXPECT_STREQ(test, name ?: "", "pr_post_join_23");
			f->post_join_bast = bast;
			f->post_join_nl++;
		} else {
			KUNIT_EXPECT_STREQ(test, name ?: "", "pr_post_23");
			f->post_upd_bast = bast;
			f->post_upd_nl++;
		}
		return 0;
	}
	if (f->joining && lksb == &f->dlm.pre_join_lksb) {
		KUNIT_EXPECT_PTR_EQ(test, lksb->pr_dlm, &f->dlm);
		KUNIT_EXPECT_STREQ(test, name ?: "", "pr_pre_join_23");
		KUNIT_EXPECT_FALSE(test, flags & DLM_LKF_CONVERT);
		KUNIT_EXPECT_EQ(test, mode, DLM_LOCK_EX);
		KUNIT_EXPECT_NOT_NULL(test, bast);
		f->pre_join_bast = bast;
		f->pre_join_ex++;
	}
	if ((f->joining || f->peer_updating) && lksb == &f->dlm.pre_upd_lksb) {
		if (f->joining) {
			KUNIT_EXPECT_PTR_EQ(test, lksb->pr_dlm, &f->dlm);
			KUNIT_EXPECT_STREQ(test, name, "pr_pre_23");
			KUNIT_EXPECT_FALSE(test, flags & DLM_LKF_CONVERT);
			f->pre_upd_bast = bast;
		} else {
			KUNIT_EXPECT_PTR_EQ(test, ls, f->dlm.ls);
			KUNIT_EXPECT_TRUE(test, flags & DLM_LKF_CONVERT);
		}
		KUNIT_EXPECT_EQ(test, mode, DLM_LOCK_EX);
		KUNIT_EXPECT_NOT_NULL(test, bast);
		f->pre_upd_ex++;
	}
	if (mode == DLM_LOCK_PR) {
		KUNIT_EXPECT_FALSE(test, f->data_locked);
		if (f->invalid_second && !f->toggles) {
			/* The peer needs both slots to publish the repair. */
			KUNIT_EXPECT_TRUE(test, f->released_first);
			KUNIT_EXPECT_TRUE(test, f->released_second);
			KUNIT_EXPECT_EQ(test, f->imports, 2);
			KUNIT_EXPECT_EQ(test, f->syncs, 0);
		}
		if (f->stale_spc2) {
			KUNIT_EXPECT_TRUE(test, f->published);
			KUNIT_EXPECT_STREQ(test, name, f->toggles == 1 ? "pr_pre_17" :
					   "pr_post_17");
		} else {
			KUNIT_EXPECT_STREQ(test, name, f->toggles == 1 ? "pr_pre_join_17" :
					   "pr_post_join_17");
		}
		f->toggles++;
	} else if (mode == DLM_LOCK_CR && lksb == &f->dlm.data_lksb) {
		KUNIT_EXPECT_TRUE(test, f->data_locked);
		KUNIT_EXPECT_TRUE(test, flags & DLM_LKF_CONVERT);
		if (f->stale_spc2) {
			const struct pr_lvb *lvb = (const void *)lksb->lksb.sb_lvbptr;

			KUNIT_EXPECT_TRUE(test, flags & DLM_LKF_VALBLK);
			KUNIT_EXPECT_EQ(test, be32_to_cpu(lvb->reserved_by_nodeid), 0U);
			f->published = true;
		}
		if (f->fail_data_cr && f->repaired)
			return -ENOBUFS;
		f->data_locked = false;
		if (f->no_response || (lksb->lksb.sb_flags & DLM_SBF_VALNOTVALID))
			KUNIT_EXPECT_FALSE(test, flags & DLM_LKF_VALBLK);
	} else if (mode == DLM_LOCK_CR) {
		KUNIT_EXPECT_TRUE(test, f->data_locked);
		KUNIT_EXPECT_TRUE(test, flags & DLM_LKF_CONVERT);
		if (lksb->lksb.sb_lkid == 100) {
			f->first_lock = lksb;
			if (f->fail_slot_cr)
				return -ENOBUFS;
		}
		/* Commands must still take the PR mutex while the key is replaced. */
		KUNIT_EXPECT_TRUE(test, f->dev.pr_is_set);
	} else if (mode == DLM_LOCK_PW && lksb == &f->dlm.data_lksb) {
		struct pr_lvb *lvb = (void *)f->dlm.lvb;

		KUNIT_EXPECT_FALSE(test, f->data_locked);
		if (f->dlm.ls && !f->peer_updating)
			KUNIT_EXPECT_TRUE(test, f->pr_locked);
		KUNIT_EXPECT_TRUE(test, flags & DLM_LKF_VALBLK);
		f->data_locked = true;
		if (!(flags & DLM_LKF_CONVERT)) {
			KUNIT_EXPECT_TRUE(test, f->joining);
			KUNIT_EXPECT_EQ(test, f->toggles, 0);
			return 0;
		}
		if (f->dlm.ls && !f->toggles)
			return 0;
		KUNIT_EXPECT_EQ(test, f->toggles, 3);
		if (f->joining)
			dlm_check_join_locks(test, &f->dlm, true);
		if (!f->no_response) {
			lvb->version = 1;
			lvb->pr_generation = cpu_to_be32(10);
			if (f->joining) {
				lvb->pr_aptpl = !f->dev.pr_aptpl;
				lvb->reserved_by_nodeid = cpu_to_be32(f->repaired_owner);
			}
			lksb->lksb.sb_flags = 0;
			f->repaired = true;
		}
	} else if (mode == DLM_LOCK_PW) {
		struct pr_reg_lvb *slot = (void *)lksb->lksb.sb_lvbptr;
		const struct pr_lvb *lvb = (const void *)f->dlm.lvb;
		bool second = !strcmp(name, "pr_reg_01");

		KUNIT_EXPECT_TRUE(test, f->data_locked);
		lksb->lksb.sb_lkid = second ? 101 : 100;
		if (second)
			KUNIT_EXPECT_EQ(test, be32_to_cpu(lvb->nr_registrants), 2U);
		else
			KUNIT_EXPECT_STREQ(test, name, "pr_reg_00");
		KUNIT_EXPECT_TRUE(test, flags & DLM_LKF_VALBLK);
		if (!(flags & DLM_LKF_VALBLK))
			return 0;
		f->imports++;
		if (!f->repaired && second == f->invalid_second) {
			lksb->lksb.sb_flags = DLM_SBF_VALNOTVALID;
			if (!second)
				return 0;
			/* Only the flag distinguishes this stale holder from a valid one. */
			slot->key = cpu_to_be64(10);
		} else {
			slot->key = cpu_to_be64(second ? 12 : 11);
		}
		slot->version = 1;
		slot->rel_tgt_id = cpu_to_be16(second ? 3 : 2);
		memcpy(slot->tid, f->slots[second].tid, sizeof(slot->tid));
		slot->is_holder = !!(f->holder_mask & BIT(second));
	}
	return 0;
}

static void dlm_schedule_import(struct scst_pr_dlm_data *pr_dlm, unsigned long delay)
{
	struct kunit *test = kunit_get_current_test();
	struct dlm_join_fixture *f = test->priv;

	KUNIT_EXPECT_TRUE(test, pr_dlm->import_pending);
	KUNIT_EXPECT_GT(test, delay, 0UL);
	f->retries++;
}

static void dlm_join_init(struct kunit *test, u8 type)
{
	struct dlm_join_fixture *f = kunit_kzalloc(test, sizeof(*f), GFP_KERNEL);
	struct scst_device *dev;
	struct pr_lvb *lvb;

	KUNIT_ASSERT_NOT_NULL(test, f);
	test->priv = f;
	kunit_activate_static_stub(test, scst_dlm_lock_wait, dlm_join_lock);
	dlm_assert_stub(test, scst_dlm_lock_wait, dlm_join_lock);
	kunit_activate_static_stub(test, scst_dlm_remove_lock, dlm_join_unlock);
	dlm_assert_stub(test, scst_dlm_remove_lock, dlm_join_unlock);
	kunit_activate_static_stub(test, scst_dlm_schedule_import, dlm_schedule_import);
	dlm_assert_stub(test, scst_dlm_schedule_import, dlm_schedule_import);
	dev = &f->dev;
	scst_pr_init(dev);
	spin_lock_init(&dev->dev_lock);
	INIT_LIST_HEAD(&dev->dev_tgt_dev_list);
	dev->virt_name = "join-test";
	dev->cl_ops = &scst_dlm_cl_ops;
	dev->pr_dlm = &f->dlm;
	f->dlm.dev = dev;
	f->dlm.data_lksb.lksb.sb_lkid = 1;
	f->dlm.data_lksb.lksb.sb_lvbptr = f->dlm.lvb;
	f->dlm.local_nodeid = 23;
	f->dlm.participants = 1;
	f->peer = 17;
	f->dlm.nodeid = &f->peer;
	mutex_init(&f->dlm.ls_mutex);
	lvb = (void *)f->dlm.lvb;
	lvb->version = 1;
	lvb->nr_registrants = cpu_to_be32(1);
	lvb->pr_is_set = 1;
	lvb->pr_type = type;
	if (type == TYPE_EXCLUSIVE_ACCESS)
		f->holder_mask = BIT(0);
}

static void dlm_join_cleanup(struct kunit *test)
{
	struct dlm_join_fixture *f = test->priv;
	struct scst_device *dev = &f->dev;
	struct scst_dev_registrant *reg, *next;

	scst_pr_write_lock(dev);
	list_for_each_entry_safe(reg, next, &dev->dev_registrants_list, dev_registrants_list_entry)
		scst_pr_remove_registrant(dev, reg);
	KUNIT_EXPECT_FALSE(test, dev->pr_is_set);
	scst_pr_write_unlock(dev);
	mutex_destroy(&f->dlm.ls_mutex);
	mutex_destroy(&dev->dev_pr_mutex);
}

/* The caller of scst_dlm_join_data() has already acquired PW. */
static int dlm_join_run(struct dlm_join_fixture *f)
{
	f->data_locked = true;
	return scst_dlm_join_data(&f->dev, NULL);
}

enum dlm_join_fault {
	DLM_INVALID_SLOT,
	DLM_INVALID_MAIN_V1,
	DLM_INVALID_MAIN_V0,
};

static void dlm_join_after_repair(struct kunit *test, enum dlm_join_fault fault, u8 type)
{
	const u8 tid[TID_COMMON_SIZE] = {};
	bool invalid_main = fault != DLM_INVALID_SLOT;
	struct dlm_join_fixture *f;
	struct scst_dev_registrant *reg;
	struct scst_device *dev;
	struct pr_lvb *lvb;
	int res;

	dlm_join_init(test, type);
	f = test->priv;
	dev = &f->dev;
	lvb = (void *)f->dlm.lvb;
	mutex_lock(&f->dlm.ls_mutex);
	if (type != TYPE_EXCLUSIVE_ACCESS) {
		/* The peer replaced the only key for the same nexus while we were away. */
		scst_pr_write_lock(dev);
		reg = scst_pr_add_registrant(dev, tid, 2, cpu_to_be64(10), false);
		if (reg)
			scst_pr_set_holder(dev, reg, SCOPE_LU, type);
		scst_pr_write_unlock(dev);
		KUNIT_EXPECT_NOT_NULL(test, reg);
	}
	if (invalid_main) {
		u8 version = fault == DLM_INVALID_MAIN_V0 ? 0 : 1;

		/* Even version zero must wait for a peer if the block is invalid. */
		lvb->version = version;
		f->dlm.data_lksb.lksb.sb_flags = DLM_SBF_VALNOTVALID;
		f->no_response = true;
		res = dlm_join_run(f);
		KUNIT_EXPECT_EQ(test, res, -EINVAL);
		KUNIT_EXPECT_EQ(test, f->toggles, 3);
		KUNIT_EXPECT_FALSE(test, f->data_locked);
		KUNIT_EXPECT_EQ(test, f->imports, 0);
		KUNIT_EXPECT_FALSE(test, dev->pr_is_set);
		KUNIT_EXPECT_EQ(test, lvb->version, version);
		KUNIT_EXPECT_EQ(test, lvb->pr_is_set, 1);
		f->toggles = 0;
		f->no_response = false;
	}
	res = dlm_join_run(f);
	KUNIT_EXPECT_EQ(test, res, 0);
	KUNIT_EXPECT_EQ(test, f->toggles, 3);
	KUNIT_EXPECT_FALSE(test, f->data_locked);
	KUNIT_EXPECT_EQ(test, dev->pr_generation, 10U);
	KUNIT_EXPECT_EQ(test, f->imports, invalid_main ? 1 : 2);
	scst_pr_write_lock(dev);
	KUNIT_EXPECT_TRUE(test, dev->pr_is_set);
	KUNIT_EXPECT_EQ(test, dev->pr_type, type);
	KUNIT_EXPECT_EQ(test, dev->pr_scope, SCOPE_LU);
	KUNIT_EXPECT_TRUE(test, list_is_singular(&dev->dev_registrants_list));
	reg = scst_pr_find_reg(dev, tid, 2);
	KUNIT_EXPECT_NOT_NULL(test, reg);
	if (reg) {
		KUNIT_EXPECT_EQ(test, be64_to_cpu(reg->key), 11ULL);
		KUNIT_EXPECT_PTR_EQ(test, f->first_lock, &reg->lksb);
		KUNIT_EXPECT_EQ(test, reg->lksb.lksb.sb_lkid, 100U);
	}
	KUNIT_EXPECT_PTR_EQ(test, dev->pr_holder, type == TYPE_EXCLUSIVE_ACCESS ? reg : NULL);
	scst_pr_write_unlock(dev);
	mutex_unlock(&f->dlm.ls_mutex);
	dlm_join_cleanup(test);
}

static void scst_dlm_join_after_repair(struct kunit *test)
{
	dlm_join_after_repair(test, DLM_INVALID_SLOT, TYPE_EXCLUSIVE_ACCESS);
}

static void dlm_count_sync(struct scst_device *dev)
{
	struct kunit *test = kunit_get_current_test();
	struct dlm_join_fixture *f = test->priv;

	f->syncs++;
	if (!f->joining)
		return;

	KUNIT_EXPECT_PTR_EQ(test, dev, &f->dev);
	KUNIT_EXPECT_TRUE(test, f->pr_locked);
	KUNIT_EXPECT_FALSE(test, f->data_locked);
	dlm_check_join_import(test, f);
}

static int dlm_join_lockspace(struct dlm_join_fixture *f)
{
	int res;

	f->joining = true;
	f->dlm.data_lksb.lksb.sb_lkid = 0;
	mutex_lock(&f->dlm.ls_mutex);
	res = scst_dlm_join_lockspace(&f->dev, (void *)&f->dlm);
	mutex_unlock(&f->dlm.ls_mutex);
	return res;
}

static void scst_dlm_join_holds_pr_lock(struct kunit *test)
{
	struct dlm_join_fixture *f;
	int res;

	dlm_join_init(test, TYPE_EXCLUSIVE_ACCESS);
	f = test->priv;
	KUNIT_EXPECT_FALSE(test, f->dev.pr_aptpl);
	kunit_activate_static_stub(test, scst_pr_sync_device_file, dlm_count_sync);
	dlm_assert_stub(test, scst_pr_sync_device_file, dlm_count_sync);
	res = dlm_join_lockspace(f);
	KUNIT_EXPECT_EQ(test, res, 0);
	KUNIT_EXPECT_PTR_EQ(test, f->dlm.ls, (void *)&f->dlm);
	KUNIT_EXPECT_EQ(test, f->imports, 2);
	KUNIT_EXPECT_EQ(test, f->toggles, 3);
	KUNIT_EXPECT_EQ(test, f->syncs, 1);
	KUNIT_EXPECT_FALSE(test, f->pr_locked);
	KUNIT_EXPECT_EQ(test, f->dlm.participants, 0);
	dlm_join_cleanup(test);
}

static void scst_dlm_join_replaced_key(struct kunit *test)
{
	dlm_join_after_repair(test, DLM_INVALID_SLOT, TYPE_WRITE_EXCLUSIVE_ALL_REG);
	dlm_join_after_repair(test, DLM_INVALID_SLOT, TYPE_EXCLUSIVE_ACCESS_ALL_REG);
}

static void scst_dlm_join_invalid_second_slot(struct kunit *test)
{
	const u8 tid[TID_COMMON_SIZE] = {};
	struct scst_dev_registrant *reg;
	struct dlm_join_fixture *f;
	struct scst_device *dev;
	struct pr_lvb *lvb;
	int res;

	dlm_join_init(test, TYPE_EXCLUSIVE_ACCESS);
	f = test->priv;
	dev = &f->dev;
	lvb = (void *)f->dlm.lvb;
	lvb->nr_registrants = cpu_to_be32(2);
	f->holder_mask = BIT(1);
	f->invalid_second = true;
	kunit_activate_static_stub(test, scst_pr_sync_device_file, dlm_count_sync);
	dlm_assert_stub(test, scst_pr_sync_device_file, dlm_count_sync);

	mutex_lock(&f->dlm.ls_mutex);
	res = dlm_join_run(f);
	mutex_unlock(&f->dlm.ls_mutex);
	KUNIT_EXPECT_EQ(test, res, 0);
	KUNIT_EXPECT_EQ(test, f->toggles, 3);
	KUNIT_EXPECT_EQ(test, f->imports, 4);
	KUNIT_EXPECT_EQ(test, f->released_slots, 2);
	KUNIT_EXPECT_FALSE(test, f->data_locked);
	KUNIT_EXPECT_EQ(test, f->syncs, 1);
	scst_pr_read_lock(dev);
	KUNIT_EXPECT_EQ(test, dev->pr_generation, 10U);
	KUNIT_EXPECT_TRUE(test, dev->pr_is_set);
	KUNIT_EXPECT_EQ(test, list_count_nodes(&dev->dev_registrants_list), 2U);
	reg = scst_pr_find_reg(dev, tid, 2);
	KUNIT_EXPECT_NOT_NULL(test, reg);
	if (reg)
		KUNIT_EXPECT_EQ(test, be64_to_cpu(reg->key), 11ULL);
	reg = scst_pr_find_reg(dev, tid, 3);
	KUNIT_EXPECT_NOT_NULL(test, reg);
	if (reg)
		KUNIT_EXPECT_EQ(test, be64_to_cpu(reg->key), 12ULL);
	KUNIT_EXPECT_PTR_EQ(test, dev->pr_holder, reg);
	scst_pr_read_unlock(dev);
	dlm_join_cleanup(test);
}

static void scst_dlm_join_invalid_main(struct kunit *test)
{
	dlm_join_after_repair(test, DLM_INVALID_MAIN_V1, TYPE_EXCLUSIVE_ACCESS);
}

static void scst_dlm_join_invalid_version_zero(struct kunit *test)
{
	dlm_join_after_repair(test, DLM_INVALID_MAIN_V0, TYPE_EXCLUSIVE_ACCESS);
}

static void scst_dlm_live_repair(struct kunit *test)
{
	struct dlm_join_fixture *f;
	struct scst_device *dev;
	struct pr_lvb *lvb;

	dlm_join_init(test, TYPE_EXCLUSIVE_ACCESS);
	f = test->priv;
	dev = &f->dev;
	f->dlm.ls = (void *)&f->dlm;
	lvb = (void *)f->dlm.lvb;
	lvb->pr_generation = cpu_to_be32(9);

	/* A peer update found an invalid slot and queued this worker after dropping PW. */
	f->dlm.import_pending = true;
	scst_lvb_upd_work(&f->dlm.lvb_upd_work.work);
	KUNIT_EXPECT_EQ(test, f->dlm.participants, 0);
	KUNIT_EXPECT_FALSE(test, f->pr_locked);
	KUNIT_EXPECT_EQ(test, f->imports, 2);
	KUNIT_EXPECT_EQ(test, dev->pr_generation, 10U);
	KUNIT_EXPECT_FALSE(test, f->dlm.import_pending);
	KUNIT_EXPECT_TRUE(test, dev->pr_is_set);
	KUNIT_EXPECT_EQ(test, dev->pr_type, TYPE_EXCLUSIVE_ACCESS);
	KUNIT_EXPECT_NOT_NULL(test, dev->pr_holder);
	if (dev->pr_holder)
		KUNIT_EXPECT_EQ(test, be64_to_cpu(dev->pr_holder->key), 11ULL);
	dlm_join_cleanup(test);
}

static struct scst_dev_registrant *dlm_fail_holder(u32 tid_len, u16 rel_tgt_id,
						   __be64 key, gfp_t gfp_flags)
{
	struct kunit *test = kunit_get_current_test();

	KUNIT_EXPECT_EQ(test, rel_tgt_id, 3);
	KUNIT_EXPECT_EQ(test, be64_to_cpu(key), 12ULL);
	return NULL;
}

static void dlm_join_holder_failure(struct kunit *test, u8 holder_mask, int expected)
{
	const u8 tid[TID_COMMON_SIZE] = {};
	struct scst_dev_registrant *first, *holder, *reg;
	struct dlm_join_fixture *f;
	struct scst_device *dev;
	struct pr_lvb *lvb;
	int res;

	dlm_join_init(test, TYPE_EXCLUSIVE_ACCESS);
	f = test->priv;
	dev = &f->dev;
	lvb = (void *)f->dlm.lvb;
	lvb->nr_registrants = cpu_to_be32(2);
	f->holder_mask = holder_mask;
	lvb->pr_aptpl = 1;
	lvb->reserved_by_nodeid = cpu_to_be32(17);
	kunit_activate_static_stub(test, scst_pr_sync_device_file, dlm_count_sync);
	dlm_assert_stub(test, scst_pr_sync_device_file, dlm_count_sync);

	/* The first key survives. The second nexus needs a new holder record. */
	scst_pr_write_lock(dev);
	first = scst_pr_add_registrant(dev, tid, 2, cpu_to_be64(11), false);
	holder = scst_pr_add_registrant(dev, tid, 3, cpu_to_be64(10), false);
	if (holder)
		scst_pr_set_holder(dev, holder, SCOPE_LU, TYPE_WRITE_EXCLUSIVE);
	dev->pr_generation = 7;
	scst_pr_write_unlock(dev);
	KUNIT_EXPECT_NOT_NULL(test, first);
	KUNIT_EXPECT_NOT_NULL(test, holder);
	if (expected == -ENOMEM) {
		kunit_activate_static_stub(test, scst_pr_alloc_registrant, dlm_fail_holder);
		dlm_assert_stub(test, scst_pr_alloc_registrant, dlm_fail_holder);
	}
	mutex_lock(&f->dlm.ls_mutex);
	res = dlm_join_run(f);
	mutex_unlock(&f->dlm.ls_mutex);
	KUNIT_EXPECT_EQ(test, res, expected);
	KUNIT_EXPECT_TRUE(test, f->repaired);
	KUNIT_EXPECT_EQ(test, f->imports, 3);
	KUNIT_EXPECT_EQ(test, f->released_slots, 3);
	KUNIT_EXPECT_FALSE(test, f->data_locked);
	KUNIT_EXPECT_EQ(test, f->syncs, 0);
	KUNIT_EXPECT_EQ(test, f->dlm.reserved_by_nodeid, 0U);
	scst_pr_read_lock(dev);
	KUNIT_EXPECT_EQ(test, list_count_nodes(&dev->dev_registrants_list), 2U);
	reg = scst_pr_find_reg(dev, tid, 2);
	KUNIT_EXPECT_PTR_EQ(test, reg, first);
	if (reg)
		KUNIT_EXPECT_EQ(test, be64_to_cpu(reg->key), 11ULL);
	reg = scst_pr_find_reg(dev, tid, 3);
	KUNIT_EXPECT_PTR_EQ(test, reg, holder);
	if (reg)
		KUNIT_EXPECT_EQ(test, be64_to_cpu(reg->key), 10ULL);
	KUNIT_EXPECT_PTR_EQ(test, dev->pr_holder, holder);
	KUNIT_EXPECT_TRUE(test, dev->pr_is_set);
	KUNIT_EXPECT_FALSE(test, dev->pr_aptpl);
	KUNIT_EXPECT_EQ(test, dev->pr_type, TYPE_WRITE_EXCLUSIVE);
	KUNIT_EXPECT_EQ(test, dev->pr_generation, 7U);
	scst_pr_read_unlock(dev);
	dlm_join_cleanup(test);
}

static void scst_dlm_join_holder_nomem(struct kunit *test)
{
	dlm_join_holder_failure(test, BIT(1), -ENOMEM);
}

static void scst_dlm_join_no_holder(struct kunit *test)
{
	dlm_join_holder_failure(test, 0, -EINVAL);
}

static void scst_dlm_join_two_holders(struct kunit *test)
{
	dlm_join_holder_failure(test, BIT(0) | BIT(1), -EINVAL);
}

static void dlm_join_init_reserved(struct kunit *test, bool empty_repair)
{
	const u8 tid[TID_COMMON_SIZE] = {};
	struct scst_dev_registrant *holder;
	struct dlm_join_fixture *f;
	struct scst_device *dev;

	dlm_join_init(test, TYPE_EXCLUSIVE_ACCESS);
	f = test->priv;
	dev = &f->dev;
	kunit_activate_static_stub(test, scst_pr_sync_device_file, dlm_count_sync);
	dlm_assert_stub(test, scst_pr_sync_device_file, dlm_count_sync);

	scst_pr_write_lock(dev);
	holder = scst_pr_add_registrant(dev, tid, 2, cpu_to_be64(7), false);
	if (holder)
		scst_pr_set_holder(dev, holder, SCOPE_LU, TYPE_EXCLUSIVE_ACCESS);
	dev->pr_aptpl = 1;
	dev->pr_generation = 7;
	scst_pr_write_unlock(dev);
	KUNIT_EXPECT_NOT_NULL(test, holder);
	KUNIT_EXPECT_PTR_EQ(test, dev->pr_holder, holder);
	KUNIT_EXPECT_TRUE(test, dev->pr_is_set);

	f->dlm.data_lksb.lksb.sb_flags = DLM_SBF_VALNOTVALID;
	f->empty_repair = empty_repair;
	if (empty_repair) {
		struct pr_lvb *lvb = (void *)f->dlm.lvb;

		lvb->nr_registrants = 0;
		lvb->pr_is_set = 0;
	}
}

static void dlm_join_failed_downgrade(struct kunit *test, bool fail_slot)
{
	struct scst_dev_registrant *holder;
	struct dlm_join_fixture *f;
	struct scst_device *dev;
	int res;

	dlm_join_init_reserved(test, !fail_slot);
	f = test->priv;
	dev = &f->dev;
	holder = dev->pr_holder;
	f->fail_slot_cr = fail_slot;
	f->fail_data_cr = !fail_slot;
	res = dlm_join_lockspace(f);
	KUNIT_EXPECT_EQ(test, res, -ENOBUFS);
	KUNIT_EXPECT_NULL(test, f->dlm.ls);
	KUNIT_EXPECT_FALSE(test, f->pr_locked);
	KUNIT_EXPECT_FALSE(test, f->data_locked);
	KUNIT_EXPECT_TRUE(test, f->repaired);
	KUNIT_EXPECT_EQ(test, f->toggles, 3);
	KUNIT_EXPECT_EQ(test, f->syncs, 0);
	KUNIT_EXPECT_EQ(test, f->released_slots, fail_slot ? 1 : 0);
	KUNIT_EXPECT_EQ(test, f->released_first, fail_slot);
	KUNIT_EXPECT_TRUE(test, dev->pr_is_set);
	KUNIT_EXPECT_TRUE(test, dev->pr_aptpl);
	KUNIT_EXPECT_EQ(test, dev->pr_generation, 7U);
	KUNIT_EXPECT_PTR_EQ(test, dev->pr_holder, holder);
	KUNIT_EXPECT_TRUE(test, list_is_singular(&dev->dev_registrants_list));
	dlm_join_cleanup(test);
}

static void scst_dlm_join_data_cr_failure(struct kunit *test)
{
	dlm_join_failed_downgrade(test, false);
}

static void scst_dlm_join_slot_cr_failure(struct kunit *test)
{
	dlm_join_failed_downgrade(test, true);
}

struct dlm_write_fixture {
	struct scst_cmd cmd;
	struct scst_tgt_dev tgt_dev;
	struct scst_session sess;
	struct scst_tgt tgt;
};

/* Connect FC initiators A and B to the ports described by dlm_join_lock(). */
static void dlm_connect_port(struct dlm_join_fixture *f, struct dlm_write_fixture *io,
			     unsigned int slot)
{
	u8 *tid = f->slots[slot].tid;

	put_unaligned_be64(0x5000000000000001ULL + slot, tid + 8);
	io->tgt.rel_tgt_id = slot ? 3 : 2;
	io->sess.tgt = &io->tgt;
	io->sess.initiator_name = slot ? "B" : "A";
	io->sess.transport_id = tid;
	io->tgt_dev.sess = &io->sess;
	io->tgt_dev.dev = &f->dev;
	spin_lock_init(&io->tgt_dev.tgt_dev_lock);
	INIT_LIST_HEAD(&io->tgt_dev.UA_list);
	list_add_tail(&io->tgt_dev.dev_tgt_dev_list_entry, &f->dev.dev_tgt_dev_list);

	io->cmd.dev = &f->dev;
	io->cmd.sess = &io->sess;
	io->cmd.tgt_dev = &io->tgt_dev;
	io->cmd.tgt = &io->tgt;
	io->cmd.cdb = io->cmd.cdb_buf;
	io->cmd.cdb_len = 10;
}

static void dlm_join_empty(struct kunit *test, u32 owner)
{
	struct dlm_write_fixture *io;
	struct dlm_join_fixture *f;
	int res;

	io = kunit_kzalloc(test, sizeof(*io), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, io);
	dlm_join_init_reserved(test, true);
	f = test->priv;
	f->repaired_owner = owner;
	res = dlm_join_lockspace(f);
	KUNIT_EXPECT_EQ(test, res, 0);
	KUNIT_EXPECT_PTR_EQ(test, f->dlm.ls, (void *)&f->dlm);
	KUNIT_EXPECT_EQ(test, f->imports, 0);
	KUNIT_EXPECT_EQ(test, f->toggles, 3);
	KUNIT_EXPECT_EQ(test, f->syncs, 1);
	KUNIT_EXPECT_FALSE(test, f->pr_locked);

	/* With no PR left, only a remote SPC-2 reservation can block this write. */
	dlm_connect_port(f, io, 0);
	io->cmd.cdb[0] = WRITE_10;
	io->cmd.cdb[8] = 1;
	KUNIT_EXPECT_EQ(test, scst_get_cdb_info(&io->cmd), 0);
	KUNIT_EXPECT_EQ(test, __scst_check_local_events(&io->cmd, false), owner != 0);
	KUNIT_EXPECT_EQ(test, io->cmd.status,
			owner ? SAM_STAT_RESERVATION_CONFLICT : SAM_STAT_GOOD);
	list_del(&io->tgt_dev.dev_tgt_dev_list_entry);
	dlm_join_cleanup(test);
}

static void scst_dlm_join_clears_reservation(struct kunit *test)
{
	dlm_join_empty(test, 0);
}

static void scst_dlm_join_spc2_owner(struct kunit *test)
{
	dlm_join_empty(test, 17);
}

static void scst_dlm_join_stale_spc2(struct kunit *test)
{
	struct dlm_join_fixture *f;
	struct pr_lvb *lvb;
	int res;

	dlm_join_init(test, TYPE_UNSPECIFIED);
	f = test->priv;
	kunit_activate_static_stub(test, scst_pr_sync_device_file, dlm_count_sync);
	dlm_assert_stub(test, scst_pr_sync_device_file, dlm_count_sync);

	/* Node 23 rejoins without its old session. Node 17 still caches the owner. */
	f->stale_spc2 = true;
	lvb = (void *)f->dlm.lvb;
	*lvb = (struct pr_lvb) {
		.version = 1,
		.pr_generation = cpu_to_be32(10),
		.reserved_by_nodeid = cpu_to_be32(f->dlm.local_nodeid),
	};
	res = dlm_join_lockspace(f);
	KUNIT_EXPECT_EQ(test, res, 0);
	KUNIT_EXPECT_TRUE(test, f->published);
	KUNIT_EXPECT_EQ(test, f->imports, 0);
	KUNIT_EXPECT_EQ(test, f->toggles, 3);
	KUNIT_EXPECT_FALSE(test, f->pr_locked);
	dlm_join_cleanup(test);
}

/* Retain registration blocks across export and a fresh import. */
static int dlm_tid_lock(dlm_lockspace_t *ls, int mode, struct scst_lksb *lksb, int flags,
			const char *name, void (*bast)(void *, int))
{
	struct kunit *test = kunit_get_current_test();
	struct dlm_join_fixture *f = test->priv;
	u32 first_id = f->old_slot_id ? 102 : 100;
	bool second;

	if (lksb == &f->dlm.pre_join_lksb) {
		KUNIT_EXPECT_PTR_EQ(test, ls, f->dlm.ls);
		KUNIT_EXPECT_EQ(test, mode, DLM_LOCK_EX);
		KUNIT_EXPECT_TRUE(test, flags & DLM_LKF_CONVERT);
		KUNIT_EXPECT_NOT_NULL(test, bast);
		f->pre_join_ex++;
	}
	if (mode == DLM_LOCK_EX)
		return dlm_join_lock(ls, mode, lksb, flags, name, bast);
	if (mode == DLM_LOCK_PR) {
		KUNIT_EXPECT_FALSE(test, flags & DLM_LKF_CONVERT);
		lksb->lksb.sb_lkid = 2;
		return 0;
	}

	if (mode == DLM_LOCK_PW)
		KUNIT_EXPECT_EQ(test, !!(flags & DLM_LKF_CONVERT), !!lksb->lksb.sb_lkid);

	/* Only the initial grant selects a resource. Conversions ignore the name. */
	if (!(flags & DLM_LKF_CONVERT)) {
		if (mode == DLM_LOCK_NL)
			KUNIT_EXPECT_PTR_EQ(test, lksb->pr_dlm, &f->dlm);
		if (name && !strcmp(name, PR_DATA_LOCK)) {
			lksb->lksb.sb_lkid = 1;
		} else if (name && !strcmp(name, "pr_reg_01")) {
			lksb->lksb.sb_lkid = 101;
		} else {
			KUNIT_EXPECT_STREQ(test, name ?: "", "pr_reg_00");
			/* A fresh PW can overlap the previous CR on the same slot. */
			if (f->old_slot_id) {
				KUNIT_EXPECT_EQ(test, mode, DLM_LOCK_PW);
				KUNIT_EXPECT_EQ(test, f->released_slots, 0);
			}
			lksb->lksb.sb_lkid = first_id;
		}
	}
	if (lksb->lksb.sb_lkid == 1) {
		if (!(flags & DLM_LKF_CONVERT)) {
			KUNIT_EXPECT_EQ(test, mode, DLM_LOCK_PW);
			KUNIT_EXPECT_TRUE(test, flags & DLM_LKF_VALBLK);
			memcpy(lksb->lksb.sb_lvbptr, f->dlm.lvb, sizeof(f->dlm.lvb));
		}
		f->data_locked = mode == DLM_LOCK_PW;
		if (f->data_locked)
			f->data_pw++;
		if (mode == DLM_LOCK_CR) {
			const struct pr_lvb *lvb = (const void *)lksb->lksb.sb_lvbptr;

			KUNIT_EXPECT_TRUE(test, flags & DLM_LKF_CONVERT);
			f->published = flags & DLM_LKF_VALBLK;
			f->published_aptpl = f->published ? lvb->pr_aptpl : 0;
			f->published_count = f->published ? be32_to_cpu(lvb->nr_registrants) : 0;
			f->published_gen = f->published ? be32_to_cpu(lvb->pr_generation) : 0;
		}
		return 0;
	}

	second = lksb->lksb.sb_lkid == 101;
	if (!second)
		KUNIT_EXPECT_EQ(test, lksb->lksb.sb_lkid, first_id);
	if (mode == DLM_LOCK_PW) {
		KUNIT_EXPECT_TRUE(test, f->data_locked);
		KUNIT_EXPECT_TRUE(test, flags & DLM_LKF_VALBLK);
		if (flags & DLM_LKF_VALBLK)
			memcpy(lksb->lksb.sb_lvbptr, &f->slots[second], sizeof(f->slots[0]));
	} else if (mode == DLM_LOCK_CR) {
		KUNIT_EXPECT_TRUE(test, flags & DLM_LKF_CONVERT);
		KUNIT_EXPECT_TRUE(test, flags & DLM_LKF_VALBLK);
		if (f->old_slot_id)
			KUNIT_EXPECT_EQ(test, f->released_slots, 1);
		f->slot_writes++;
		memcpy(&f->slots[second], lksb->lksb.sb_lvbptr, sizeof(f->slots[0]));
	}
	return 0;
}

static int dlm_update_lock(dlm_lockspace_t *ls, int mode, struct scst_lksb *lksb, int flags,
			   const char *name, void (*bast)(void *, int))
{
	struct kunit *test = kunit_get_current_test();
	struct dlm_join_fixture *f = test->priv;

	if (mode == DLM_LOCK_PR) {
		KUNIT_EXPECT_TRUE(test, f->pr_locked);
		KUNIT_EXPECT_FALSE(test, f->data_locked);
		KUNIT_EXPECT_STREQ(test, name, f->toggles == 1 ? "pr_pre_17" : "pr_post_17");
		f->toggles++;
		lksb->lksb.sb_lkid = 1;
		return 0;
	}
	if (lksb == &f->dlm.data_lksb && mode == DLM_LOCK_PW && f->cancel_data_pw) {
		KUNIT_EXPECT_TRUE(test, f->pr_locked);
		KUNIT_EXPECT_EQ(test, f->toggles, 2);
		KUNIT_EXPECT_TRUE(test, flags & DLM_LKF_CONVERT);
		KUNIT_EXPECT_TRUE(test, flags & DLM_LKF_VALBLK);
		f->data_pw++;
		return -DLM_ECANCEL;
	}
	/* Only the sender converts its NL grant to PW and publishes on downgrade. */
	if ((flags & DLM_LKF_CONVERT) && lksb->lksb.sb_lkid == 200) {
		if (!(flags & DLM_LKF_VALBLK)) {
			KUNIT_FAIL(test, "UA conversion to %d without VALBLK", mode);
		} else if (mode == DLM_LOCK_PW && f->ua_mode == DLM_LOCK_NL) {
			f->ua_mode = DLM_LOCK_PW;
		} else if (mode == DLM_LOCK_CR && f->ua_mode == DLM_LOCK_PW) {
			memcpy(&f->published_ua, lksb->lksb.sb_lvbptr, sizeof(f->published_ua));
			f->ua_mode = DLM_LOCK_CR;
		} else {
			KUNIT_FAIL(test, "Unexpected UA conversion from %d to %d",
				   f->ua_mode, mode);
		}
		return 0;
	}
	if (!(flags & DLM_LKF_CONVERT) && name && !strcmp(name, "pr_reg_00_ua_00")) {
		struct dlm_ua_lvb *ua = (void *)lksb->lksb.sb_lvbptr;

		KUNIT_EXPECT_EQ(test, lksb->lksb.sb_lkid, 0U);
		if (mode == DLM_LOCK_NL) {
			KUNIT_EXPECT_PTR_EQ(test, lksb->pr_dlm, &f->dlm);
			KUNIT_EXPECT_EQ(test, f->ua_mode, DLM_LOCK_IV);
			lksb->lksb.sb_lkid = 200;
			f->ua_mode = DLM_LOCK_NL;
		} else if (mode == DLM_LOCK_PW) {
			KUNIT_EXPECT_TRUE(test, flags & DLM_LKF_VALBLK);
			lksb->lksb.sb_lkid = 201;
			f->ua_rx_locks++;
			*ua = (struct dlm_ua_lvb) {
				1, SCST_LOAD_SENSE(scst_sense_reservation_released)
			};
		} else {
			KUNIT_FAIL(test, "Unexpected initial UA mode %d", mode);
		}
		return 0;
	}
	if (lksb == &f->dlm.data_lksb && mode == DLM_LOCK_CR && f->fail_data_cr)
		return -ENOBUFS;
	return dlm_tid_lock(ls, mode, lksb, flags, name, bast);
}

static void dlm_update_unlock(dlm_lockspace_t *ls, struct scst_lksb *lksb, const char *name)
{
	struct kunit *test = kunit_get_current_test();
	struct dlm_join_fixture *f = test->priv;

	if (lksb == &f->dlm.data_lksb)
		f->data_locked = false;
	if (lksb->lksb.sb_lkid == 200) {
		KUNIT_EXPECT_EQ(test, f->ua_mode, DLM_LOCK_CR);
		f->ua_mode = DLM_LOCK_IV;
	} else if (lksb->lksb.sb_lkid == 201) {
		f->ua_rx_unlocks++;
	}
	if (f->old_slot_id && lksb->lksb.sb_lkid == f->old_slot_id)
		f->released_slots++;
	if (name && !strcmp(name, PR_LOCK)) {
		KUNIT_EXPECT_TRUE(test, f->pr_locked);
		KUNIT_EXPECT_FALSE(test, f->data_locked);
		if (f->cancel_data_pw)
			KUNIT_EXPECT_EQ(test, f->toggles, 3);
		f->pr_locked = false;
	}
	dlm_test_unlock(ls, lksb, name);
}

static void dlm_update_init(struct kunit *test)
{
	struct dlm_join_fixture *f;
	struct pr_lvb *lvb;

	dlm_join_init(test, TYPE_UNSPECIFIED);
	f = test->priv;
	f->ua_mode = DLM_LOCK_IV;
	f->dlm.ls = (void *)&f->dlm;
	lvb = (void *)f->dlm.lvb;
	lvb->pr_is_set = 0;
	f->slots[0].version = 1;
	f->slots[0].key = cpu_to_be64(11);
	f->slots[0].rel_tgt_id = cpu_to_be16(2);
	kunit_activate_static_stub(test, scst_dlm_lock_wait, dlm_update_lock);
	dlm_assert_stub(test, scst_dlm_lock_wait, dlm_update_lock);
	kunit_activate_static_stub(test, scst_dlm_remove_lock, dlm_update_unlock);
	dlm_assert_stub(test, scst_dlm_remove_lock, dlm_update_unlock);
	kunit_activate_static_stub(test, scst_pr_sync_device_file, dlm_count_sync);
	dlm_assert_stub(test, scst_pr_sync_device_file, dlm_count_sync);
}

static void dlm_ua_reread(struct scst_pr_dlm_data *dlm)
{
	struct kunit *test = kunit_get_current_test();
	struct dlm_join_fixture *f = test->priv;

	KUNIT_EXPECT_TRUE(test, dlm->ua_ack_pending);
	f->rereads++;
}

static void dlm_ua_ack(struct kunit *test, bool rollback)
{
	struct scst_dev_registrant *reg;
	struct dlm_write_fixture *io;
	struct dlm_join_fixture *f;
	struct scst_tgt_dev_UA *ua, *next;
	u8 sense[SCST_STANDARD_SENSE_LEN] = {};
	int len = sizeof(sense);

	io = kunit_kzalloc(test, sizeof(*io), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, io);
	dlm_update_init(test);
	f = test->priv;
	kunit_activate_static_stub(test, scst_dlm_schedule_reread, dlm_ua_reread);
	dlm_assert_stub(test, scst_dlm_schedule_reread, dlm_ua_reread);
	f->slots[0].registered_by_nodeid = cpu_to_be32(f->dlm.local_nodeid);
	f->slots[0].next_rem_ua_idx = cpu_to_be16(1);
	io->sess.transport_id = f->slots[0].tid;
	io->sess.initiator_name = "B";
	io->sess.tgt = &io->tgt;
	io->tgt.rel_tgt_id = 2;
	io->tgt_dev.sess = &io->sess;
	io->tgt_dev.dev = &f->dev;
	spin_lock_init(&io->tgt_dev.tgt_dev_lock);
	INIT_LIST_HEAD(&io->tgt_dev.UA_list);
	list_add(&io->tgt_dev.dev_tgt_dev_list_entry, &f->dev.dev_tgt_dev_list);
	io->cmd.dev = &f->dev;
	io->cmd.tgt_dev = &io->tgt_dev;
	io->cmd.sess = &io->sess;
	scst_pr_write_lock(&f->dev);
	reg = scst_pr_add_registrant(&f->dev, io->sess.transport_id, 2, f->slots[0].key, false);
	scst_pr_write_unlock(&f->dev);
	KUNIT_EXPECT_NOT_NULL(test, reg);
	if (!reg)
		goto out;

	/* Both commit and rollback must deliver the UA whose shared count was cleared. */
	f->fail_data_cr = rollback;
	mutex_lock(&f->dlm.ls_mutex);
	scst_dlm_import_update(&f->dlm, f->dlm.ls);
	mutex_unlock(&f->dlm.ls_mutex);
	KUNIT_EXPECT_EQ(test, f->retries, rollback ? 1 : 0);
	KUNIT_EXPECT_EQ(test, f->rereads, rollback ? 0 : 1);
	KUNIT_EXPECT_EQ(test, f->toggles, 0);
	KUNIT_EXPECT_EQ(test, f->dlm.import_pending, rollback);
	KUNIT_EXPECT_EQ(test, f->syncs, rollback ? 0 : 1);
	KUNIT_EXPECT_EQ(test, be16_to_cpu(f->slots[0].next_rem_ua_idx), 0);
	KUNIT_EXPECT_EQ(test, f->ua_rx_locks, 1);
	KUNIT_EXPECT_EQ(test, f->ua_rx_unlocks, 1);
	KUNIT_EXPECT_EQ(test, scst_set_pending_UA(&io->cmd, sense, &len), 0);
	KUNIT_EXPECT_EQ(test, sense[12], 0x2a);
	KUNIT_EXPECT_EQ(test, sense[13], 0x04);

	if (rollback) {
		/* The retry sees zero but must still notify the sender. */
		f->fail_data_cr = false;
		scst_lvb_upd_work(&f->dlm.lvb_upd_work.work);
	} else {
		scst_reread_lvb_work(&f->dlm.reread_lvb_work);
	}
	KUNIT_EXPECT_FALSE(test, f->dlm.import_pending);
	KUNIT_EXPECT_FALSE(test, f->pr_locked);
	KUNIT_EXPECT_EQ(test, f->syncs, 1);
	KUNIT_EXPECT_EQ(test, f->toggles, 3);
	KUNIT_EXPECT_TRUE(test, list_empty(&io->tgt_dev.UA_list));

	/* An unchanged import must not deliver the UA or notify the sender again. */
	reg = io->tgt_dev.registrant;
	KUNIT_EXPECT_NOT_NULL(test, reg);
	if (!reg)
		goto out;
	f->old_slot_id = reg->lksb.lksb.sb_lkid;
	KUNIT_EXPECT_EQ(test, f->old_slot_id, 100U);
	f->dlm.import_pending = true;
	scst_lvb_upd_work(&f->dlm.lvb_upd_work.work);
	KUNIT_EXPECT_EQ(test, f->released_slots, 1);
	KUNIT_EXPECT_EQ(test, f->slot_writes, rollback ? 3 : 2);
	KUNIT_EXPECT_PTR_EQ(test, io->tgt_dev.registrant, reg);
	if (io->tgt_dev.registrant)
		KUNIT_EXPECT_EQ(test, io->tgt_dev.registrant->lksb.lksb.sb_lkid, 102U);
	KUNIT_EXPECT_EQ(test, f->syncs, 2);
	KUNIT_EXPECT_EQ(test, f->rereads, rollback ? 0 : 1);
	KUNIT_EXPECT_EQ(test, f->toggles, 3);
	KUNIT_EXPECT_EQ(test, f->ua_rx_locks, 1);
	KUNIT_EXPECT_EQ(test, f->ua_rx_unlocks, 1);
	KUNIT_EXPECT_TRUE(test, list_empty(&io->tgt_dev.UA_list));
out:
	spin_lock_bh(&io->tgt_dev.tgt_dev_lock);
	list_for_each_entry_safe(ua, next, &io->tgt_dev.UA_list, UA_list_entry)
		scst_tgt_dev_del_free_UA(&io->tgt_dev, ua);
	spin_unlock_bh(&io->tgt_dev.tgt_dev_lock);
	list_del(&io->tgt_dev.dev_tgt_dev_list_entry);
	dlm_join_cleanup(test);
}

static void scst_dlm_ua_ack_retry(struct kunit *test)
{
	dlm_ua_ack(test, true);
}

static void scst_dlm_ua_ack_success(struct kunit *test)
{
	dlm_ua_ack(test, false);
}

static void scst_dlm_ua_ack_before_reread(struct kunit *test)
{
	struct scst_dev_registrant *reg, *holder;
	struct dlm_join_fixture *f;
	struct scst_device *dev;
	struct scst_lksb lksb;

	dlm_update_init(test);
	f = test->priv;
	dev = &f->dev;
	f->dlm.participants = 0;
	f->slots[0].registered_by_nodeid = cpu_to_be32(f->peer);
	mutex_lock(&f->dlm.ls_mutex);
	scst_dlm_import_update(&f->dlm, f->dlm.ls);
	mutex_unlock(&f->dlm.ls_mutex);
	dev->cl_ops->pr_write_lock(dev, &lksb);
	reg = scst_pr_find_reg(dev, f->slots[0].tid, 2);
	holder = scst_pr_add_registrant(dev, f->slots[0].tid, 3, cpu_to_be64(12), false);
	if (reg)
		scst_pr_send_ua_reg(dev, reg, SCST_LOAD_SENSE(scst_sense_reservation_released));
	dev->cl_ops->pr_write_unlock(dev, &lksb);
	KUNIT_EXPECT_NOT_NULL(test, reg);
	KUNIT_EXPECT_NOT_NULL(test, holder);
	if (!reg || !holder)
		goto out;
	KUNIT_EXPECT_EQ(test, be32_to_cpu(f->slots[0].registered_by_nodeid), f->peer);
	KUNIT_EXPECT_EQ(test, be32_to_cpu(f->slots[1].registered_by_nodeid), f->dlm.local_nodeid);
	KUNIT_EXPECT_EQ(test, be16_to_cpu(f->slots[0].next_rem_ua_idx), 1);
	KUNIT_EXPECT_TRUE(test, list_is_singular(&reg->sent_rem_ua_list));
	KUNIT_EXPECT_EQ(test, f->ua_mode, DLM_LOCK_CR);
	KUNIT_EXPECT_EQ(test, f->published_ua.version, 1);
	KUNIT_EXPECT_EQ(test, f->published_ua.key, UNIT_ATTENTION);
	KUNIT_EXPECT_EQ(test, f->published_ua.asc, 0x2a);
	KUNIT_EXPECT_EQ(test, f->published_ua.ascq, 0x04);

	/* Another PR OUT can publish both slots before the peer reads the UA. */
	f->slot_writes = 0;
	dev->cl_ops->pr_write_lock(dev, &lksb);
	dev->cl_ops->pr_write_unlock(dev, &lksb);
	KUNIT_EXPECT_EQ(test, f->slot_writes, 2);
	KUNIT_EXPECT_EQ(test, be16_to_cpu(f->slots[0].next_rem_ua_idx), 1);
	KUNIT_EXPECT_TRUE(test, list_is_singular(&reg->sent_rem_ua_list));
	KUNIT_EXPECT_EQ(test, f->ua_mode, DLM_LOCK_CR);

	/* The peer has acknowledged the release but has not yet asked us to reread. */
	f->slots[0].next_rem_ua_idx = 0;
	dev->cl_ops->pr_write_lock(dev, &lksb);
	scst_pr_set_holder(dev, holder, SCOPE_LU, TYPE_EXCLUSIVE_ACCESS_REGONLY);
	dev->cl_ops->pr_write_unlock(dev, &lksb);
	KUNIT_EXPECT_EQ(test, be64_to_cpu(f->slots[0].key), 11ULL);
	KUNIT_EXPECT_FALSE(test, f->slots[0].is_holder);
	KUNIT_EXPECT_EQ(test, be64_to_cpu(f->slots[1].key), 12ULL);
	KUNIT_EXPECT_TRUE(test, f->slots[1].is_holder);
	KUNIT_EXPECT_EQ(test, be16_to_cpu(f->slots[0].next_rem_ua_idx), 0);
	KUNIT_EXPECT_TRUE(test, list_empty(&reg->sent_rem_ua_list));
	KUNIT_EXPECT_EQ(test, f->ua_mode, DLM_LOCK_IV);
out:
	dlm_join_cleanup(test);
}

static void dlm_tid_sync(struct scst_device *dev)
{
	struct kunit *test = kunit_get_current_test();
	struct dlm_join_fixture *f = test->priv;
	struct scst_dev_registrant *reg;

	f->syncs++;
	KUNIT_EXPECT_PTR_EQ(test, dev, &f->dev);
	KUNIT_EXPECT_FALSE(test, f->data_locked);
	KUNIT_EXPECT_TRUE(test, dev->pr_aptpl);
	KUNIT_EXPECT_EQ(test, dev->pr_generation, 7U);
	reg = scst_pr_find_reg(dev, f->slots[0].tid, 2);
	KUNIT_EXPECT_NOT_NULL(test, reg);
	if (reg)
		KUNIT_EXPECT_EQ(test, be64_to_cpu(reg->key), 11ULL);
}

static void scst_dlm_tid_boundary(struct kunit *test)
{
	u8 tid[228] = { SCSI_TRANSPORTID_PROTOCOLID_ISCSI };
	struct scst_dev_registrant *reg;
	struct dlm_join_fixture *f;
	struct pr_lvb *lvb;
	int res;

	dlm_join_init(test, TYPE_EXCLUSIVE_ACCESS);
	f = test->priv;
	f->dlm.participants = 0;
	kunit_activate_static_stub(test, scst_dlm_lock_wait, dlm_tid_lock);
	dlm_assert_stub(test, scst_dlm_lock_wait, dlm_tid_lock);
	kunit_activate_static_stub(test, scst_pr_sync_device_file, dlm_tid_sync);
	dlm_assert_stub(test, scst_pr_sync_device_file, dlm_tid_sync);
	lvb = (void *)f->dlm.lvb;
	memset(f->dlm.lvb, 0, sizeof(f->dlm.lvb));
	put_unaligned_be16(sizeof(tid) - 4, tid + 2);
	memset(tid + 4, 'a', sizeof(tid) - 5);
	mutex_lock(&f->dlm.ls_mutex);
	scst_pr_write_lock(&f->dev);
	f->dev.pr_aptpl = 1;
	f->dev.pr_generation = 7;
	reg = scst_pr_add_registrant(&f->dev, tid, 2, cpu_to_be64(11), false);
	scst_pr_write_unlock(&f->dev);
	KUNIT_EXPECT_NOT_NULL(test, reg);
	if (!reg)
		goto out;
	res = dlm_join_run(f);
	KUNIT_EXPECT_EQ(test, res, 0);
	KUNIT_EXPECT_TRUE(test, f->published);
	KUNIT_EXPECT_EQ(test, f->published_aptpl, 1);
	KUNIT_EXPECT_EQ(test, f->published_count, 1U);
	KUNIT_EXPECT_EQ(test, f->published_gen, 7U);
	KUNIT_EXPECT_EQ(test, f->syncs, 0);
	KUNIT_EXPECT_MEMEQ(test, f->slots[0].tid, tid, sizeof(tid));

	/* A joining node must recover the key, APTPL and generation before syncing. */
	scst_pr_write_lock(&f->dev);
	scst_pr_remove_registrant(&f->dev, reg);
	f->dev.pr_aptpl = 0;
	f->dev.pr_generation = 0;
	scst_pr_write_unlock(&f->dev);
	res = dlm_join_run(f);
	KUNIT_EXPECT_EQ(test, res, 0);
	KUNIT_EXPECT_EQ(test, f->syncs, 1);
	scst_pr_read_lock(&f->dev);
	KUNIT_EXPECT_TRUE(test, f->dev.pr_aptpl);
	KUNIT_EXPECT_EQ(test, f->dev.pr_generation, 7U);
	reg = scst_pr_find_reg(&f->dev, tid, 2);
	KUNIT_EXPECT_NOT_NULL(test, reg);
	scst_pr_read_unlock(&f->dev);

	/* A truncated peer record still advertises 232 bytes in its header. */
	put_unaligned_be16(sizeof(tid), f->slots[0].tid + 2);
	lvb->pr_generation = cpu_to_be32(12);
	res = dlm_join_run(f);
	KUNIT_EXPECT_EQ(test, res, -EINVAL);
	KUNIT_EXPECT_FALSE(test, f->published);
	KUNIT_EXPECT_FALSE(test, f->data_locked);
	KUNIT_EXPECT_EQ(test, f->syncs, 1);
	scst_pr_read_lock(&f->dev);
	KUNIT_EXPECT_TRUE(test, f->dev.pr_aptpl);
	KUNIT_EXPECT_EQ(test, f->dev.pr_generation, 7U);
	KUNIT_EXPECT_PTR_EQ(test, scst_pr_find_reg(&f->dev, tid, 2), reg);
	scst_pr_read_unlock(&f->dev);
out:
	mutex_unlock(&f->dlm.ls_mutex);
	dlm_join_cleanup(test);
}

static void scst_dlm_oversized_tid(struct kunit *test)
{
	u8 tid[232] = { 0x40 | SCSI_TRANSPORTID_PROTOCOLID_ISCSI };
	u8 sense[SCST_SENSE_BUFFERSIZE] = {};
	u8 params[24] = { [15] = 11 };
	struct scst_dev_registrant *reg;
	struct dlm_write_fixture *io;
	struct dlm_join_fixture *f;
	struct scst_device *dev;
	struct pr_lvb *lvb;
	int res;

	io = kunit_kzalloc(test, sizeof(*io), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, io);
	dlm_join_init(test, TYPE_EXCLUSIVE_ACCESS);
	f = test->priv;
	dev = &f->dev;
	kunit_activate_static_stub(test, scst_dlm_lock_wait, dlm_tid_lock);
	dlm_assert_stub(test, scst_dlm_lock_wait, dlm_tid_lock);
	put_unaligned_be16(sizeof(tid) - 4, tid + 2);
	memset(tid + 4, 'a', sizeof(tid) - 4 - sizeof(",i,0x1"));
	memcpy(tid + sizeof(tid) - sizeof(",i,0x1"), ",i,0x1", sizeof(",i,0x1"));
	io->cmd.dev = dev;
	io->cmd.sess = &io->sess;
	io->cmd.tgt_dev = &io->tgt_dev;
	io->cmd.tgt = &io->tgt;
	io->cmd.sense = sense;
	io->cmd.sense_buflen = sizeof(sense);
	io->sess.tgt = &io->tgt;
	io->sess.transport_id = tid;
	io->tgt.rel_tgt_id = 2;
	scst_pr_write_lock(dev);
	scst_pr_register(&io->cmd, params, sizeof(params));
	KUNIT_EXPECT_EQ(test, io->cmd.status, SAM_STAT_CHECK_CONDITION);
	KUNIT_EXPECT_TRUE(test, scst_analyze_sense(sense, io->cmd.sense_valid_len,
						   SCST_SENSE_ALL_VALID, ILLEGAL_REQUEST,
						   0x55, 0x04));
	KUNIT_EXPECT_TRUE(test, list_empty(&dev->dev_registrants_list));
	KUNIT_EXPECT_EQ(test, dev->pr_generation, 0U);

	/* An existing local registration must survive a failed attempt to seed DLM. */
	dev->pr_dlm = NULL;
	dev->cl_ops = &scst_no_dlm_cl_ops;
	reg = scst_pr_add_registrant(dev, tid, 2, cpu_to_be64(11), false);
	dev->cl_ops = &scst_dlm_cl_ops;
	dev->pr_dlm = &f->dlm;
	if (reg)
		dev->cl_ops->pr_init_reg(dev, reg);
	scst_pr_write_unlock(dev);
	KUNIT_EXPECT_NOT_NULL(test, reg);
	lvb = (void *)f->dlm.lvb;
	lvb->version = 0;
	mutex_lock(&f->dlm.ls_mutex);
	res = dlm_join_run(f);
	mutex_unlock(&f->dlm.ls_mutex);
	KUNIT_EXPECT_EQ(test, res, -E2BIG);
	KUNIT_EXPECT_FALSE(test, f->published);
	KUNIT_EXPECT_FALSE(test, f->data_locked);
	KUNIT_EXPECT_EQ(test, lvb->version, 0);
	KUNIT_EXPECT_EQ(test, f->slots[0].version, 0);
	KUNIT_EXPECT_TRUE(test, list_is_singular(&dev->dev_registrants_list));
	dlm_join_cleanup(test);
}

static void scst_dlm_move_oversized_tid(struct kunit *test)
{
	static const char prefix[] = "iqn.2026-01.com.example:";
	static const char isid[] = ",i,0x000000000001";
	u8 params[24 + 232] = { [17] = BIT(1) }; /* UNREG, clear APTPL */
	u8 sense[SCST_SENSE_BUFFERSIZE] = {};
	struct scst_dev_registrant *holder, *reg;
	struct dlm_write_fixture *io;
	struct dlm_join_fixture *f;
	struct scst_device *dev;
	u8 *tid = params + 24;

	io = kunit_kzalloc(test, sizeof(*io), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, io);
	dlm_join_init(test, TYPE_EXCLUSIVE_ACCESS);
	f = test->priv;
	dev = &f->dev;
	dlm_connect_port(f, io, 0);
	io->cmd.cdb[0] = PERSISTENT_RESERVE_OUT;
	io->cmd.cdb[1] = PR_REGISTER_AND_MOVE;
	put_unaligned_be32(sizeof(params), io->cmd.cdb + 5);
	io->cmd.sense = sense;
	io->cmd.sense_buflen = sizeof(sense);

	/* The source fits. Only the new iSCSI destination exceeds the 228-byte slot. */
	put_unaligned_be64(11, params);
	put_unaligned_be64(12, params + 8);
	put_unaligned_be16(3, params + 18);
	put_unaligned_be32(sizeof(params) - 24, params + 20);
	tid[0] = 0x40 | SCSI_TRANSPORTID_PROTOCOLID_ISCSI;
	put_unaligned_be16(sizeof(params) - 28, tid + 2);
	memset(tid + 4, 'a', sizeof(params) - 28 - sizeof(isid));
	memcpy(tid + 4, prefix, sizeof(prefix) - 1);
	memcpy(params + sizeof(params) - sizeof(isid), isid, sizeof(isid));

	scst_pr_write_lock(dev);
	holder = scst_pr_add_registrant(dev, io->sess.transport_id, 2, cpu_to_be64(11), false);
	KUNIT_EXPECT_NOT_NULL(test, holder);
	KUNIT_EXPECT_PTR_EQ(test, io->tgt_dev.registrant, holder);
	if (!holder || io->tgt_dev.registrant != holder)
		goto out;
	scst_pr_set_holder(dev, holder, SCOPE_LU, TYPE_EXCLUSIVE_ACCESS);
	dev->pr_generation = 7;
	dev->pr_aptpl = 1;

	scst_pr_register_and_move(&io->cmd, params, sizeof(params));
	KUNIT_EXPECT_EQ(test, io->cmd.status, SAM_STAT_CHECK_CONDITION);
	KUNIT_EXPECT_TRUE(test, scst_analyze_sense(sense, io->cmd.sense_valid_len,
						   SCST_SENSE_ALL_VALID, ILLEGAL_REQUEST,
						   0x55, 0x04));
	KUNIT_EXPECT_TRUE(test, dev->pr_is_set);
	KUNIT_EXPECT_EQ(test, dev->pr_type, TYPE_EXCLUSIVE_ACCESS);
	KUNIT_EXPECT_EQ(test, dev->pr_scope, SCOPE_LU);
	KUNIT_EXPECT_PTR_EQ(test, dev->pr_holder, holder);
	KUNIT_EXPECT_PTR_EQ(test, io->tgt_dev.registrant, holder);
	KUNIT_EXPECT_TRUE(test, list_is_singular(&dev->dev_registrants_list));
	KUNIT_EXPECT_NULL(test, scst_pr_find_reg(dev, tid, 3));
	reg = scst_pr_find_reg(dev, io->sess.transport_id, 2);
	KUNIT_EXPECT_PTR_EQ(test, reg, holder);
	if (reg)
		KUNIT_EXPECT_EQ(test, be64_to_cpu(reg->key), 11ULL);
	KUNIT_EXPECT_EQ(test, dev->pr_generation, 7U);
	KUNIT_EXPECT_TRUE(test, dev->pr_aptpl);
out:
	scst_pr_write_unlock(dev);
	list_del(&io->tgt_dev.dev_tgt_dev_list_entry);
	dlm_join_cleanup(test);
}

static void dlm_record_rollback(struct scst_device *dev, struct scst_dev_registrant *reg)
{
	struct kunit *test = kunit_get_current_test();
	struct dlm_join_fixture *f = test->priv;

	KUNIT_EXPECT_FALSE(test, f->rolled_back);
	KUNIT_EXPECT_EQ(test, get_unaligned_be64(reg->transport_id + 8), 0x5000000000000002ULL);
	f->rolled_back = true;
	scst_dlm_cl_ops.pr_rm_reg(dev, reg);
}

static void scst_dlm_spec_i_pt_oversized_tid(struct kunit *test)
{
	u8 params[28 + TID_COMMON_SIZE + 228] = { [15] = 11, [20] = BIT(3) };
	u8 tid[248] = { 0x40 | SCSI_TRANSPORTID_PROTOCOLID_ISCSI };
	u8 sender[TID_COMMON_SIZE] = { [8] = 0x50, [15] = 1 };
	u8 sense[SCST_SENSE_BUFFERSIZE] = {};
	u8 *name = params + 28 + TID_COMMON_SIZE;
	struct scst_cl_ops ops = scst_dlm_cl_ops;
	struct dlm_write_fixture *io, *peer;
	struct dlm_join_fixture *f;
	struct scst_device *dev;

	io = kunit_kzalloc(test, sizeof(*io), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, io);
	peer = kunit_kzalloc(test, sizeof(*peer), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, peer);
	dlm_join_init(test, TYPE_UNSPECIFIED);
	f = test->priv;
	dev = &f->dev;
	ops.pr_rm_reg = dlm_record_rollback;
	dev->cl_ops = &ops;
	dev->pr_generation = 7;

	/* Register an FC port first, then match a 223-byte iSCSI name without its ISID. */
	put_unaligned_be32(sizeof(params) - 28, params + 24);
	put_unaligned_be64(0x5000000000000002ULL, params + 28 + 8);
	name[0] = SCSI_TRANSPORTID_PROTOCOLID_ISCSI;
	put_unaligned_be16(224, name + 2);
	memset(name + 4, 'a', 223);
	memcpy(name + 4, "iqn.2026-01.com.example:", sizeof("iqn.2026-01.com.example:") - 1);
	put_unaligned_be16(sizeof(tid) - 4, tid + 2);
	memcpy(tid + 4, name + 4, 223);
	memcpy(tid + 4 + 223, ",i,0x000000000001", sizeof(",i,0x000000000001"));

	io->cmd.dev = dev;
	io->cmd.sess = &io->sess;
	io->cmd.tgt_dev = &io->tgt_dev;
	io->cmd.tgt = &io->tgt;
	io->cmd.sense = sense;
	io->cmd.sense_buflen = sizeof(sense);
	io->sess.tgt = &io->tgt;
	io->sess.transport_id = sender;
	io->tgt.rel_tgt_id = 2;
	io->tgt_dev.dev = dev;
	io->tgt_dev.sess = &io->sess;
	peer->sess.tgt = &io->tgt;
	peer->sess.transport_id = tid;
	peer->tgt_dev.dev = dev;
	peer->tgt_dev.sess = &peer->sess;
	list_add(&io->tgt_dev.dev_tgt_dev_list_entry, &dev->dev_tgt_dev_list);
	list_add(&peer->tgt_dev.dev_tgt_dev_list_entry, &dev->dev_tgt_dev_list);

	scst_pr_write_lock(dev);
	scst_pr_register(&io->cmd, params, sizeof(params));
	scst_pr_write_unlock(dev);
	KUNIT_EXPECT_EQ(test, io->cmd.status, SAM_STAT_CHECK_CONDITION);
	KUNIT_EXPECT_TRUE(test, scst_analyze_sense(sense, io->cmd.sense_valid_len,
						   SCST_SENSE_ALL_VALID, ILLEGAL_REQUEST,
						   0x55, 0x04));
	KUNIT_EXPECT_TRUE(test, f->rolled_back);
	KUNIT_EXPECT_TRUE(test, list_empty(&dev->dev_registrants_list));
	KUNIT_EXPECT_NULL(test, io->tgt_dev.registrant);
	KUNIT_EXPECT_NULL(test, peer->tgt_dev.registrant);
	KUNIT_EXPECT_EQ(test, dev->pr_generation, 7U);

	dev->cl_ops = &scst_dlm_cl_ops;
	list_del(&peer->tgt_dev.dev_tgt_dev_list_entry);
	list_del(&io->tgt_dev.dev_tgt_dev_list_entry);
	dlm_join_cleanup(test);
}

static void scst_dlm_join_long_local_tid(struct kunit *test)
{
	u8 tid[236] = { 0x40 | SCSI_TRANSPORTID_PROTOCOLID_ISCSI };
	u8 params[24] = { [7] = 11 };
	struct scst_dev_registrant *reg;
	struct dlm_write_fixture *io;
	struct dlm_join_fixture *f;
	struct scst_device *dev;
	struct scst_lksb lksb;
	struct pr_lvb *lvb;
	int res;

	io = kunit_kzalloc(test, sizeof(*io), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, io);
	dlm_join_init(test, TYPE_UNSPECIFIED);
	f = test->priv;
	dev = &f->dev;
	kunit_activate_static_stub(test, scst_dlm_lock_wait, dlm_tid_lock);
	dlm_assert_stub(test, scst_dlm_lock_wait, dlm_tid_lock);

	/* Only the local copy of the same 223-byte name includes an ISID. */
	put_unaligned_be16(sizeof(tid) - 4, tid + 2);
	memset(tid + 4, 'a', 223);
	memcpy(tid + 4 + 223, ",i,0x1", sizeof(",i,0x1"));
	lvb = (void *)f->dlm.lvb;
	lvb->pr_is_set = 0;
	f->slots[0].version = 1;
	f->slots[0].key = cpu_to_be64(11);
	f->slots[0].rel_tgt_id = cpu_to_be16(2);
	f->slots[0].tid[0] = SCSI_TRANSPORTID_PROTOCOLID_ISCSI;
	put_unaligned_be16(sizeof(f->slots[0].tid) - 4, f->slots[0].tid + 2);
	memcpy(f->slots[0].tid + 4, tid + 4, 223);

	io->sess.transport_id = tid;
	io->sess.tgt = &io->tgt;
	io->tgt.rel_tgt_id = 2;
	io->tgt_dev.sess = &io->sess;
	io->tgt_dev.dev = dev;
	list_add(&io->tgt_dev.dev_tgt_dev_list_entry, &dev->dev_tgt_dev_list);
	reg = scst_pr_prepare_registrant(tid, 2, f->slots[0].key, GFP_KERNEL);
	KUNIT_EXPECT_NOT_NULL(test, reg);
	if (!reg)
		goto out;
	scst_pr_write_lock(dev);
	scst_pr_link_registrant(dev, reg, false);
	scst_pr_write_unlock(dev);
	mutex_lock(&f->dlm.ls_mutex);
	res = dlm_join_run(f);
	mutex_unlock(&f->dlm.ls_mutex);
	KUNIT_EXPECT_EQ(test, res, 0);
	reg = io->tgt_dev.registrant;
	KUNIT_EXPECT_NOT_NULL(test, reg);
	if (res || !reg)
		goto out;
	KUNIT_EXPECT_MEMEQ(test, reg->transport_id, f->slots[0].tid, sizeof(f->slots[0].tid));

	/* The first RESERVE must publish both the reservation and its holder. */
	f->dlm.ls = (void *)&f->dlm;
	f->published = false;
	io->cmd.dev = dev;
	io->cmd.sess = &io->sess;
	io->cmd.tgt_dev = &io->tgt_dev;
	io->cmd.cdb = io->cmd.cdb_buf;
	io->cmd.cdb[2] = TYPE_EXCLUSIVE_ACCESS;
	dev->cl_ops->pr_write_lock(dev, &lksb);
	scst_pr_reserve(&io->cmd, params, sizeof(params));
	dev->cl_ops->pr_write_unlock(dev, &lksb);
	KUNIT_EXPECT_EQ(test, io->cmd.status, SAM_STAT_GOOD);
	KUNIT_EXPECT_TRUE(test, f->published);
	KUNIT_EXPECT_TRUE(test, lvb->pr_is_set);
	KUNIT_EXPECT_EQ(test, lvb->pr_type, TYPE_EXCLUSIVE_ACCESS);
	KUNIT_EXPECT_TRUE(test, f->slots[0].is_holder);
out:
	list_del(&io->tgt_dev.dev_tgt_dev_list_entry);
	dlm_join_cleanup(test);
}

static void dlm_join_isids(struct kunit *test, u64 saved_key)
{
	u8 tid[16] = { SCSI_TRANSPORTID_PROTOCOLID_ISCSI };
	struct scst_dev_registrant *saved, *first, *second;
	struct dlm_write_fixture *io;
	struct dlm_join_fixture *f;
	struct scst_device *dev;
	struct pr_lvb *lvb;
	int res;

	io = kunit_kzalloc(test, sizeof(*io), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, io);
	dlm_join_init(test, TYPE_EXCLUSIVE_ACCESS);
	f = test->priv;
	dev = &f->dev;
	f->dlm.participants = 0;
	kunit_activate_static_stub(test, scst_dlm_lock_wait, dlm_tid_lock);
	dlm_assert_stub(test, scst_dlm_lock_wait, dlm_tid_lock);

	put_unaligned_be16(sizeof(tid) - 4, tid + 2);
	memcpy(tid + 4, "iqn.test", sizeof("iqn.test"));
	lvb = (void *)f->dlm.lvb;
	lvb->nr_registrants = cpu_to_be32(2);
	f->slots[0].version = 1;
	f->slots[0].key = cpu_to_be64(11);
	f->slots[0].rel_tgt_id = cpu_to_be16(2);
	f->slots[0].tid[0] = 0x40 | SCSI_TRANSPORTID_PROTOCOLID_ISCSI;
	put_unaligned_be16(16, f->slots[0].tid + 2);
	memcpy(f->slots[0].tid + 4, "iqn.test,i,0x1", sizeof("iqn.test,i,0x1"));
	f->slots[1] = f->slots[0];
	f->slots[1].key = cpu_to_be64(12);
	f->slots[1].is_holder = 1;

	/* The first session is initially bound to the saved name-only record. */
	io->sess.transport_id = f->slots[0].tid;
	io->sess.tgt = &io->tgt;
	io->tgt.rel_tgt_id = 2;
	io->tgt_dev.sess = &io->sess;
	io->tgt_dev.dev = dev;
	list_add(&io->tgt_dev.dev_tgt_dev_list_entry, &dev->dev_tgt_dev_list);
	mutex_lock(&f->dlm.ls_mutex);
	scst_pr_write_lock(dev);
	saved = scst_pr_add_registrant(dev, tid, 2, cpu_to_be64(saved_key), false);
	scst_pr_write_unlock(dev);
	KUNIT_EXPECT_NOT_NULL(test, saved);
	if (!saved)
		goto out;

	/* Two keys for the same ISID must leave the saved registration intact. */
	res = dlm_join_run(f);
	KUNIT_EXPECT_EQ(test, res, -EINVAL);
	KUNIT_EXPECT_TRUE(test, list_is_singular(&dev->dev_registrants_list));
	KUNIT_EXPECT_PTR_EQ(test, io->tgt_dev.registrant, saved);
	if (!res)
		goto out;

	memcpy(f->slots[1].tid + 4, "iqn.test,i,0x2", sizeof("iqn.test,i,0x2"));
	res = dlm_join_run(f);
	KUNIT_EXPECT_EQ(test, res, 0);
	scst_pr_read_lock(dev);
	KUNIT_EXPECT_EQ(test, list_count_nodes(&dev->dev_registrants_list), 2U);
	first = scst_pr_find_reg(dev, f->slots[0].tid, 2);
	second = scst_pr_find_reg(dev, f->slots[1].tid, 2);
	KUNIT_EXPECT_NOT_NULL(test, first);
	KUNIT_EXPECT_NOT_NULL(test, second);
	KUNIT_EXPECT_PTR_NE(test, first, second);
	KUNIT_EXPECT_PTR_EQ(test, io->tgt_dev.registrant, first);
	KUNIT_EXPECT_PTR_EQ(test, dev->pr_holder, second);
	if (first && second) {
		KUNIT_EXPECT_EQ(test, be64_to_cpu(first->key), 11ULL);
		KUNIT_EXPECT_EQ(test, be64_to_cpu(second->key), 12ULL);
		KUNIT_EXPECT_EQ(test, first->lksb.lksb.sb_lkid, 100U);
		KUNIT_EXPECT_EQ(test, second->lksb.lksb.sb_lkid, 101U);
	}
	scst_pr_read_unlock(dev);
out:
	mutex_unlock(&f->dlm.ls_mutex);
	list_del(&io->tgt_dev.dev_tgt_dev_list_entry);
	dlm_join_cleanup(test);
}

static void scst_dlm_join_isids(struct kunit *test)
{
	dlm_join_isids(test, 10);
	/* Even a matching key must not keep the name-only TransportID. */
	dlm_join_isids(test, 11);
}

static void dlm_check_spc2_busy(struct kunit *test, u8 opcode)
{
	struct dlm_grant_fixture *f = test->priv;
	int cancels = f->cancels;
	struct scst_cmd *cmd;
	enum scst_exec_res res;

	cmd = kunit_kzalloc(test, sizeof(*cmd), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, cmd);
	cmd->dev = &f->dev;
	cmd->sess = &f->sess;
	cmd->cdb = cmd->cdb_buf;
	cmd->cdb[0] = opcode;
	cmd->cdb_len = 6;
	cmd->scst_cmd_done = dlm_cmd_done;
	atomic_set(&f->sess.sess_cmd_count, 1);
	if (opcode == RESERVE_6)
		res = scst_reserve_local(cmd);
	else
		res = scst_release_local(cmd);

	KUNIT_EXPECT_EQ(test, f->cancels, cancels + 1);
	KUNIT_EXPECT_EQ(test, res, SCST_EXEC_COMPLETED);
	KUNIT_EXPECT_EQ(test, atomic_read(&f->sess.sess_cmd_count), 0);
	KUNIT_EXPECT_TRUE(test, !!cmd->completed);
	KUNIT_EXPECT_EQ(test, cmd->status, SAM_STAT_BUSY);
	KUNIT_EXPECT_EQ(test, f->retries, 0);
	KUNIT_EXPECT_EQ(test, f->publishes, 0);
}

static void scst_dlm_cancelled_spc2(struct kunit *test)
{
	struct dlm_grant_fixture *f;
	struct pr_lvb *lvb;

	dlm_grant_init(test);
	f = test->priv;
	f->cancel = true;
	f->sess.init_phase = SCST_SESS_IPH_READY;
	f->shared.version = 1;
	lvb = (void *)f->dlm.lvb;
	*lvb = f->shared;
	dlm_check_spc2_busy(test, RESERVE_6);
	KUNIT_EXPECT_NULL(test, f->dev.reserved_by);
	KUNIT_EXPECT_EQ(test, f->dlm.reserved_by_nodeid, 0U);
	KUNIT_EXPECT_EQ(test, be32_to_cpu(lvb->reserved_by_nodeid), 0U);
	KUNIT_EXPECT_EQ(test, be32_to_cpu(f->shared.reserved_by_nodeid), 0U);

	/* Unlike session teardown, a cancelled RELEASE must keep the holder. */
	f->dev.reserved_by = &f->sess;
	f->dlm.reserved_by_nodeid = f->dlm.local_nodeid;
	f->shared.reserved_by_nodeid = cpu_to_be32(f->dlm.local_nodeid);
	*lvb = f->shared;
	dlm_check_spc2_busy(test, RELEASE_6);
	KUNIT_EXPECT_PTR_EQ(test, f->dev.reserved_by, &f->sess);
	KUNIT_EXPECT_EQ(test, f->dlm.reserved_by_nodeid, f->dlm.local_nodeid);
	KUNIT_EXPECT_EQ(test, be32_to_cpu(lvb->reserved_by_nodeid), f->dlm.local_nodeid);
	KUNIT_EXPECT_EQ(test, be32_to_cpu(f->shared.reserved_by_nodeid), f->dlm.local_nodeid);
	mutex_destroy(&f->dlm.request_mutex);
	mutex_destroy(&f->dlm.ls_mutex);
	mutex_destroy(&f->dev.dev_pr_mutex);
}

static void dlm_check_pr_cmd(struct kunit *test, struct dlm_write_fixture *io, u8 opcode, u8 status)
{
	const int len = 24;
	struct scst_cmd *cmd;
	struct scatterlist sg;
	enum scst_exec_res res;
	u8 *buf;

	cmd = kunit_kzalloc(test, sizeof(*cmd), GFP_KERNEL);
	KUNIT_EXPECT_NOT_NULL(test, cmd);
	if (!cmd)
		return;
	buf = kunit_kzalloc(test, len, GFP_KERNEL);
	KUNIT_EXPECT_NOT_NULL(test, buf);
	if (!buf)
		return;
	sg_init_one(&sg, buf, len);
	cmd->dev = io->cmd.dev;
	cmd->devt = &scst_null_devtype;
	cmd->sess = &io->sess;
	cmd->tgt_dev = &io->tgt_dev;
	cmd->tgt = &io->tgt;
	cmd->cdb = cmd->cdb_buf;
	cmd->cdb[0] = opcode;
	cmd->cdb[8] = len;
	cmd->cdb_len = 10;
	cmd->bufflen = len;
	cmd->sg = &sg;
	cmd->sg_cnt = 1;
	cmd->scst_cmd_done = dlm_cmd_done;
	io->sess.init_phase = SCST_SESS_IPH_READY;
	atomic_set(&io->sess.sess_cmd_count, 1);

	if (opcode == PERSISTENT_RESERVE_IN) {
		cmd->cdb[1] = PR_READ_RESERVATION;
		cmd->data_direction = SCST_DATA_READ;
		res = scst_persistent_reserve_in_local(cmd);
	} else {
		put_unaligned_be64(11, buf);
		cmd->cdb[1] = PR_CLEAR;
		cmd->data_direction = SCST_DATA_WRITE;
		res = scst_persistent_reserve_out_local(cmd);
	}
	KUNIT_EXPECT_EQ(test, res, SCST_EXEC_COMPLETED);
	KUNIT_EXPECT_EQ(test, atomic_read(&io->sess.sess_cmd_count), 0);
	KUNIT_EXPECT_TRUE(test, !!cmd->completed);
	KUNIT_EXPECT_EQ(test, cmd->status, status);
	if (status == SAM_STAT_GOOD) {
		KUNIT_EXPECT_EQ(test, scst_cmd_get_resp_data_len(cmd), len);
		KUNIT_EXPECT_EQ(test, get_unaligned_be64(buf + 8), 12ULL);
	} else {
		KUNIT_EXPECT_EQ(test, scst_cmd_get_resp_data_len(cmd), 0);
	}
}

static void scst_dlm_cancelled_clear(struct kunit *test)
{
	struct scst_dev_registrant *reg, *saved;
	struct dlm_write_fixture *io;
	struct dlm_join_fixture *f;
	struct scst_device *dev;

	io = kunit_kzalloc(test, sizeof(*io), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, io);
	dlm_update_init(test);
	f = test->priv;
	dev = &f->dev;
	dlm_connect_port(f, io, 0);
	scst_pr_write_lock(dev);
	saved = scst_pr_add_registrant(dev, io->sess.transport_id, 2, cpu_to_be64(11), false);
	if (saved)
		scst_pr_set_holder(dev, saved, SCOPE_LU, TYPE_EXCLUSIVE_ACCESS);
	dev->pr_generation = 7;
	scst_pr_write_unlock(dev);
	KUNIT_EXPECT_NOT_NULL(test, saved);
	if (!saved)
		goto out;
	KUNIT_EXPECT_PTR_EQ(test, io->tgt_dev.registrant, saved);

	/* Grant PR_LOCK and cancel only the data conversion after POST and PRE. */
	f->cancel_data_pw = true;
	dlm_check_pr_cmd(test, io, PERSISTENT_RESERVE_OUT, SAM_STAT_BUSY);
	KUNIT_EXPECT_EQ(test, f->data_pw, 1);
	KUNIT_EXPECT_EQ(test, f->toggles, 3);
	KUNIT_EXPECT_FALSE(test, f->pr_locked);
	KUNIT_EXPECT_NULL(test, f->dlm.command);
	KUNIT_EXPECT_EQ(test, f->dlm.data_lksb.lksb.sb_lkid, 1U);
	KUNIT_EXPECT_EQ(test, f->syncs, 0);
	KUNIT_EXPECT_FALSE(test, f->published);
	KUNIT_EXPECT_EQ(test, f->slot_writes, 0);

	scst_pr_read_lock(dev);
	KUNIT_EXPECT_EQ(test, dev->pr_generation, 7U);
	KUNIT_EXPECT_TRUE(test, dev->pr_is_set);
	KUNIT_EXPECT_PTR_EQ(test, dev->pr_holder, saved);
	KUNIT_EXPECT_TRUE(test, list_is_singular(&dev->dev_registrants_list));
	reg = scst_pr_find_reg(dev, io->sess.transport_id, 2);
	KUNIT_EXPECT_PTR_EQ(test, reg, saved);
	KUNIT_EXPECT_PTR_EQ(test, io->tgt_dev.registrant, saved);
	if (reg)
		KUNIT_EXPECT_EQ(test, be64_to_cpu(reg->key), 11ULL);
	scst_pr_read_unlock(dev);
out:
	list_del(&io->tgt_dev.dev_tgt_dev_list_entry);
	dlm_join_cleanup(test);
}

static void dlm_convert_post(dlm_lockspace_t *ls, int mode, struct scst_lksb *post)
{
	struct kunit *test = kunit_get_current_test();
	struct dlm_join_fixture *f = test->priv;

	KUNIT_EXPECT_PTR_EQ(test, ls, f->dlm.ls);
	KUNIT_EXPECT_EQ(test, mode, DLM_LOCK_NL);
	KUNIT_EXPECT_FALSE(test, f->data_locked);
	if (f->peer_updating) {
		/* The sender can complete REGISTER AND MOVE as soon as we acknowledge it. */
		KUNIT_EXPECT_PTR_EQ(test, post, &f->dlm.post_upd_lksb);
		KUNIT_EXPECT_EQ(test, f->pre_upd_ex, 1);
		KUNIT_EXPECT_TRUE(test, f->dlm.import_pending);
		KUNIT_EXPECT_EQ(test, f->retries, 1);
		f->post_upd_nl++;
		return;
	}
	KUNIT_EXPECT_PTR_EQ(test, post, &f->dlm.post_join_lksb);
	KUNIT_EXPECT_EQ(test, f->pre_join_ex, 1);
	f->post_join_nl++;
}

static void dlm_schedule_reread(struct scst_pr_dlm_data *pr_dlm)
{
	struct kunit *test = kunit_get_current_test();
	struct dlm_join_fixture *f = test->priv;

	KUNIT_EXPECT_PTR_EQ(test, pr_dlm, &f->dlm);
	KUNIT_EXPECT_EQ(test, f->post_join_nl, 1);
	f->rereads++;
}

static int dlm_keep_membership(char **entries)
{
	return -EIO;
}

static void dlm_check_join_response(struct kunit *test, bool publish)
{
	struct dlm_join_fixture *f = test->priv;
	const struct pr_lvb *lvb = (const void *)f->dlm.lvb;

	/* Capture the responder's writes instead of supplying a repaired image. */
	kunit_activate_static_stub(test, scst_dlm_lock_wait, dlm_tid_lock);
	dlm_assert_stub(test, scst_dlm_lock_wait, dlm_tid_lock);
	f->pre_join_ex = 0;
	f->post_join_nl = 0;
	scst_copy_to_dlm_work(&f->dlm.copy_to_dlm_work);
	KUNIT_EXPECT_EQ(test, f->post_join_nl, 1);
	KUNIT_EXPECT_EQ(test, f->data_pw, publish ? 1 : 0);
	KUNIT_EXPECT_EQ(test, f->slot_writes, publish ? 2 : 0);
	KUNIT_EXPECT_EQ(test, f->published, publish);
	KUNIT_EXPECT_EQ(test, f->rereads, publish ? 1 : 0);
	if (publish) {
		KUNIT_EXPECT_TRUE(test, lvb->pr_is_set);
		KUNIT_EXPECT_EQ(test, be32_to_cpu(lvb->nr_registrants), 2U);
		KUNIT_EXPECT_EQ(test, be64_to_cpu(f->slots[0].key), 11ULL);
		KUNIT_EXPECT_FALSE(test, f->slots[0].is_holder);
		KUNIT_EXPECT_EQ(test, be64_to_cpu(f->slots[1].key), 12ULL);
		KUNIT_EXPECT_TRUE(test, f->slots[1].is_holder);
	}
	kunit_activate_static_stub(test, scst_dlm_lock_wait, dlm_join_lock);
	dlm_assert_stub(test, scst_dlm_lock_wait, dlm_join_lock);
}

static void scst_dlm_live_holder_nomem(struct kunit *test)
{
	struct scst_dev_registrant *first, *second;
	struct dlm_write_fixture *io, *peer;
	struct dlm_join_fixture *f;
	struct scst_device *dev;
	struct scst_lksb lksb;
	struct pr_lvb *lvb;

	io = kunit_kzalloc(test, sizeof(*io), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, io);
	peer = kunit_kzalloc(test, sizeof(*peer), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, peer);
	dlm_join_init(test, TYPE_EXCLUSIVE_ACCESS);
	f = test->priv;
	dev = &f->dev;
	f->dlm.ls = (void *)&f->dlm;
	f->repaired = true;
	kunit_activate_static_stub(test, scst_pr_sync_device_file, dlm_count_sync);
	dlm_assert_stub(test, scst_pr_sync_device_file, dlm_count_sync);
	kunit_activate_static_stub(test, scst_dlm_convert_post, dlm_convert_post);
	dlm_assert_stub(test, scst_dlm_convert_post, dlm_convert_post);
	kunit_activate_static_stub(test, scst_dlm_schedule_reread, dlm_schedule_reread);
	dlm_assert_stub(test, scst_dlm_schedule_reread, dlm_schedule_reread);
	kunit_activate_static_stub(test, scst_dlm_read_nodeids, dlm_keep_membership);
	dlm_assert_stub(test, scst_dlm_read_nodeids, dlm_keep_membership);
	lvb = (void *)f->dlm.lvb;
	lvb->nr_registrants = cpu_to_be32(2);
	f->holder_mask = BIT(1);
	dlm_connect_port(f, io, 0);
	dlm_connect_port(f, peer, 1);
	io->cmd.cdb[0] = WRITE_10;
	peer->cmd.cdb[0] = WRITE_10;

	scst_pr_write_lock(dev);
	first = scst_pr_add_registrant(dev, io->sess.transport_id, 2, cpu_to_be64(11), false);
	if (first)
		scst_pr_set_holder(dev, first, SCOPE_LU, TYPE_EXCLUSIVE_ACCESS);
	scst_pr_write_unlock(dev);
	KUNIT_EXPECT_NOT_NULL(test, first);
	if (!first)
		goto out;
	KUNIT_EXPECT_PTR_EQ(test, io->tgt_dev.registrant, first);
	KUNIT_EXPECT_NULL(test, peer->tgt_dev.registrant);
	KUNIT_EXPECT_EQ(test, __scst_check_local_events(&io->cmd, false), 0);

	/* REGISTER AND MOVE keeps A registered but transfers ownership to B. */
	kunit_activate_static_stub(test, scst_pr_alloc_registrant, dlm_fail_holder);
	dlm_assert_stub(test, scst_pr_alloc_registrant, dlm_fail_holder);
	f->peer_updating = true;
	scst_copy_from_dlm_work(&f->dlm.copy_from_dlm_work);
	f->peer_updating = false;
	KUNIT_EXPECT_EQ(test, f->post_upd_nl, 1);
	KUNIT_EXPECT_EQ(test, f->retries, 1);
	KUNIT_EXPECT_PTR_EQ(test, dev->pr_holder, first);
	KUNIT_EXPECT_EQ(test, __scst_check_local_events(&io->cmd, false), 1);
	KUNIT_EXPECT_EQ(test, io->cmd.status, SAM_STAT_BUSY);
	/* READ has only the write-exclusive permission. INQUIRY has all three. */
	dlm_check_cmd_events(test, &io->tgt_dev, READ_10, SAM_STAT_BUSY);
	dlm_check_cmd_events(test, &io->tgt_dev, INQUIRY, SAM_STAT_GOOD);
	dlm_check_cmd_events(test, &io->tgt_dev, RELEASE_6, SAM_STAT_GOOD);

	/* PR IN may have passed the event check before the import failed. */
	dlm_check_pr_cmd(test, io, PERSISTENT_RESERVE_IN, SAM_STAT_BUSY);

	/* A waiting PR OUT must not publish the stale holder either. */
	dev->cl_ops->pr_write_lock(dev, &lksb);
	KUNIT_EXPECT_NULL(test, lksb.pr_dlm);
	dev->cl_ops->pr_write_unlock(dev, &lksb);

	/* A's CLEAR has a valid local key but cannot commit the stale state. */
	dlm_check_pr_cmd(test, io, PERSISTENT_RESERVE_OUT, SAM_STAT_BUSY);
	KUNIT_EXPECT_EQ(test, f->syncs, 0);
	KUNIT_EXPECT_TRUE(test, dev->pr_is_set);
	KUNIT_EXPECT_PTR_EQ(test, dev->pr_holder, first);
	KUNIT_EXPECT_PTR_EQ(test, io->tgt_dev.registrant, first);
	KUNIT_EXPECT_NULL(test, peer->tgt_dev.registrant);
	KUNIT_EXPECT_TRUE(test, list_is_singular(&dev->dev_registrants_list));
	scst_pr_read_lock(dev);
	KUNIT_EXPECT_PTR_EQ(test, scst_pr_find_reg(dev, io->sess.transport_id, 2), first);
	scst_pr_read_unlock(dev);
	if (dev->pr_holder != first)
		goto out;

	scst_lvb_upd_work(&f->dlm.lvb_upd_work.work);
	KUNIT_EXPECT_EQ(test, f->retries, 2);
	KUNIT_EXPECT_TRUE(test, f->dlm.import_pending);
	/* A joining peer must not get the stale reservation held by A. */
	dlm_check_join_response(test, false);

	kunit_deactivate_static_stub(test, scst_pr_alloc_registrant);
	scst_lvb_upd_work(&f->dlm.lvb_upd_work.work);
	KUNIT_EXPECT_FALSE(test, f->dlm.import_pending);
	KUNIT_EXPECT_EQ(test, f->syncs, 1);
	KUNIT_EXPECT_FALSE(test, f->pr_locked);
	KUNIT_EXPECT_EQ(test, f->toggles, 0);
	scst_pr_read_lock(dev);
	second = scst_pr_find_reg(dev, peer->sess.transport_id, 3);
	KUNIT_EXPECT_NOT_NULL(test, second);
	KUNIT_EXPECT_PTR_EQ(test, dev->pr_holder, second);
	KUNIT_EXPECT_PTR_EQ(test, io->tgt_dev.registrant, first);
	KUNIT_EXPECT_PTR_EQ(test, peer->tgt_dev.registrant, second);
	if (second)
		KUNIT_EXPECT_PTR_EQ(test, second->tgt_dev, &peer->tgt_dev);
	KUNIT_EXPECT_PTR_EQ(test, scst_pr_find_reg(dev, io->sess.transport_id, 2), first);
	KUNIT_EXPECT_PTR_EQ(test, f->first_lock, &first->lksb);
	scst_pr_read_unlock(dev);

	/* The same request can now publish B as the sole holder. */
	dlm_check_join_response(test, true);

	/* A fresh READ RESERVATION must report B's key to A. */
	dlm_check_pr_cmd(test, io, PERSISTENT_RESERVE_IN, SAM_STAT_GOOD);
	io->cmd.status = 0;
	io->cmd.completed = 0;
	KUNIT_EXPECT_EQ(test, __scst_check_local_events(&io->cmd, false), 1);
	KUNIT_EXPECT_EQ(test, io->cmd.status, SAM_STAT_RESERVATION_CONFLICT);
	KUNIT_EXPECT_EQ(test, __scst_check_local_events(&peer->cmd, false), 0);
out:
	list_del(&peer->tgt_dev.dev_tgt_dev_list_entry);
	list_del(&io->tgt_dev.dev_tgt_dev_list_entry);
	dlm_join_cleanup(test);
}

static struct workqueue_struct *dlm_fail_workqueue(const char *name, const char *suffix)
{
	int *remaining = kunit_get_current_test()->priv;

	(*remaining)--;
	if (!*remaining)
		return NULL;
	return alloc_ordered_workqueue("%s_%s", 0, name, suffix);
}

static int dlm_unexpected_join(char **entries)
{
	KUNIT_FAIL(kunit_get_current_test(), "lockspace setup with a missing workqueue");
	return -EIO;
}

static void scst_dlm_workqueue_failures(struct kunit *test)
{
	struct scst_device *dev;
	int i, remaining;

	dev = kunit_kzalloc(test, sizeof(*dev), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, dev);
	scst_pr_init(dev);
	dev->virt_name = "wq-test";
	dev->cl_ops = &scst_dlm_cl_ops;
	test->priv = &remaining;
	kunit_activate_static_stub(test, scst_dlm_create_wq, dlm_fail_workqueue);
	dlm_assert_stub(test, scst_dlm_create_wq, dlm_fail_workqueue);
	kunit_activate_static_stub(test, scst_dlm_read_nodeids, dlm_unexpected_join);
	dlm_assert_stub(test, scst_dlm_read_nodeids, dlm_unexpected_join);
	for (i = 1; i <= 3; i++) {
		remaining = i;
		KUNIT_EXPECT_EQ(test, dev->cl_ops->pr_init(dev, "test"), -ENOMEM);
		KUNIT_EXPECT_EQ(test, remaining, 0);
		KUNIT_EXPECT_NULL(test, dev->pr_dlm);
		if (dev->pr_dlm)
			dev->cl_ops->pr_cleanup(dev);
	}
	test->priv = NULL;
}

static int scst_dlm_read_nodeids_error(char **entries)
{
	struct kunit *test = kunit_get_current_test();
	const int *error = test->priv;

	/* An empty partial result must not replace an established membership. */
	*entries = *error == -ENOMEM ? NULL : kzalloc(1, GFP_KERNEL);
	KUNIT_EXPECT_TRUE(test, *error == -ENOMEM || *entries);
	return *error;
}

static int dlm_fail_join_with_pending_uas(char **entries)
{
	struct kunit *test = kunit_get_current_test();
	struct scst_device *dev = test->priv;
	struct scst_dev_registrant *reg;

	/* Activation now unwinds the failed join before returning to the caller. */
	KUNIT_EXPECT_NULL(test, dev->pr_dlm->ls);
	KUNIT_EXPECT_PTR_EQ(test, dev->pr_dlm->data_lksb.pr_dlm, dev->pr_dlm);
	scst_pr_write_lock(dev);
	list_for_each_entry(reg, &dev->dev_registrants_list, dev_registrants_list_entry) {
		dev->cl_ops->pr_reg_queue_rem_ua(dev, reg,
						 SCST_LOAD_SENSE(scst_sense_reservation_released));
		KUNIT_EXPECT_FALSE(test, list_empty(&reg->pending_rem_ua_list));
	}
	scst_pr_write_unlock(dev);
	*entries = NULL;
	return -EIO;
}

static void scst_dlm_cleanup_without_lockspace(struct kunit *test)
{
	struct scst_dev_registrant *regs;
	struct scst_device *dev;
	int i;

	dev = kunit_kzalloc(test, sizeof(*dev), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, dev);
	regs = kunit_kcalloc(test, 2, sizeof(*regs), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, regs);
	scst_pr_init(dev);
	dev->virt_name = "ua-cleanup-test";
	for (i = 0; i < 2; i++)
		list_add_tail(&regs[i].dev_registrants_list_entry, &dev->dev_registrants_list);

	test->priv = dev;
	kunit_activate_static_stub(test, scst_dlm_read_nodeids, dlm_fail_join_with_pending_uas);
	dlm_assert_stub(test, scst_dlm_read_nodeids, dlm_fail_join_with_pending_uas);
	KUNIT_EXPECT_EQ(test, scst_pr_set_cluster_mode(dev, true, "test"), -EIO);
	KUNIT_EXPECT_PTR_EQ(test, dev->cl_ops, &scst_no_dlm_cl_ops);
	KUNIT_EXPECT_NULL(test, dev->pr_dlm);
	if (dev->pr_dlm)
		scst_dlm_cl_ops.pr_cleanup(dev);
	scst_pr_write_lock(dev);
	for (i = 0; i < 2; i++) {
		KUNIT_EXPECT_TRUE(test, list_empty(&regs[i].pending_rem_ua_list));
		/* Release any entries left behind on a regression. */
		scst_dlm_clear_pending_uas(&regs[i]);
	}
	scst_pr_write_unlock(dev);
	test->priv = NULL;
	mutex_destroy(&dev->dev_pr_mutex);
}

static void scst_dlm_directory_error_preserves_membership(struct kunit *test)
{
	static const int errors[] = { -EIO, -EACCES, -ENOMEM };
	struct scst_pr_dlm_data *dlm;
	u32 *nodeids;
	unsigned int i;
	int error;

	dlm = kunit_kzalloc(test, sizeof(*dlm), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, dlm);
	mutex_init(&dlm->ls_mutex);
	kunit_activate_static_stub(test, scst_dlm_read_nodeids, scst_dlm_read_nodeids_error);
	dlm_assert_stub(test, scst_dlm_read_nodeids, scst_dlm_read_nodeids_error);
	for (i = 0; i < ARRAY_SIZE(errors); i++) {
		int ret;

		/* The production update owns and may reallocate this array. */
		nodeids = kmalloc_array(2, sizeof(*nodeids), GFP_KERNEL);
		KUNIT_ASSERT_NOT_NULL(test, nodeids);
		nodeids[0] = 17;
		nodeids[1] = 23;
		dlm->nodeid = nodeids;
		dlm->participants = 2;
		dlm->local_nodeid = 17;
		error = errors[i];
		test->priv = &error;

		mutex_lock(&dlm->ls_mutex);
		ret = scst_dlm_update_nodeids(dlm);
		mutex_unlock(&dlm->ls_mutex);
		KUNIT_EXPECT_EQ(test, ret, errors[i]);
		KUNIT_EXPECT_PTR_EQ(test, dlm->nodeid, nodeids);
		KUNIT_EXPECT_EQ(test, dlm->participants, 2);
		KUNIT_EXPECT_EQ(test, dlm->local_nodeid, 17U);
		if (dlm->nodeid == nodeids) {
			KUNIT_EXPECT_EQ(test, nodeids[0], 17U);
			KUNIT_EXPECT_EQ(test, nodeids[1], 23U);
		}
		/* Also tolerate the old bug freeing/replacing nodeids. */
		kfree(dlm->nodeid);
		dlm->nodeid = NULL;
	}
	kunit_deactivate_static_stub(test, scst_dlm_read_nodeids);
	test->priv = NULL;
	mutex_destroy(&dlm->ls_mutex);
}
#endif

static void scst_cdb_trace_bounds(struct kunit *test)
{
	static const struct {
		unsigned int cdb_len;
		size_t capacity;
		const char *expected;
	} cases[] = {
		{ 0, 16, "" },
		{ 3, 16, "00 ab ff" },
		{ 3, 5, "00 a" },
		{ 3, 1, "" },
	};
	u8 cdb[] = { 0x00, 0xab, 0xff };
	struct scst_cmd *cmd;
	char buf[18];
	unsigned int i;

	cmd = kunit_kzalloc(test, sizeof(*cmd), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, cmd);
	cmd->cdb = cdb;
	for (i = 0; i < ARRAY_SIZE(cases); i++) {
		memset(buf, 'x', sizeof(buf));
		cmd->cdb_len = cases[i].cdb_len;
		KUNIT_EXPECT_PTR_EQ(test, scst_dump_cdb(buf + 1, cases[i].capacity, cmd),
				    buf + 1);
		KUNIT_EXPECT_EQ(test, buf[0], 'x');
		KUNIT_EXPECT_EQ(test, buf[cases[i].capacity + 1], 'x');
		/* memcmp bounds the check even if the formatter misses the NUL. */
		KUNIT_EXPECT_EQ(test, memcmp(buf + 1, cases[i].expected,
					     strlen(cases[i].expected) + 1), 0);
	}

	memset(buf, 'x', sizeof(buf));
	KUNIT_EXPECT_PTR_EQ(test, scst_dump_cdb(buf + 1, 0, cmd), buf + 1);
	KUNIT_EXPECT_EQ(test, buf[1], 'x');
}

static void scst_lun_unaligned_encoding(struct kunit *test)
{
	u8 data[16] __aligned(8);
	unsigned int offset, len, tail;

	for (offset = 0; offset < 8; offset++) {
		for (len = 2; len <= 8; len += 2) {
			u8 *lun = data + offset;

			/* Nonzero bytes outside len must not affect decoding. */
			memset(data, 0x5a, sizeof(data));
			memset(lun, 0, len);
			lun[0] = 0x52;
			lun[1] = 0x34;
			KUNIT_EXPECT_EQ_MSG(test, scst_unpack_lun(lun, len), (u64)0x1234,
					    "offset=%u len=%u", offset, len);
			for (tail = 2; tail < len; tail++) {
				lun[tail] = 1;
				KUNIT_EXPECT_EQ_MSG(test, scst_unpack_lun(lun, len),
						    (u64)NO_SUCH_LUN, "offset=%u len=%u tail=%u",
						    offset, len, tail);
				lun[tail] = 0;
			}
		}
	}
}

/* Mapping-order diagnostics require CONFIG_DEBUG_KMAP_LOCAL_FORCE_MAP. */
static void scst_sg_copy_and_compare(struct kunit *test)
{
	static const struct {
		unsigned int offset;
		unsigned int length;
		int mismatch;
	} cases[] = {
		{ 0, PAGE_SIZE, -1 },
		{ 7, 32, -1 },
		{ 0, PAGE_SIZE, 0 },
		{ 0, PAGE_SIZE, 17 },
		{ 0, PAGE_SIZE, PAGE_SIZE - 1 },
		{ 7, 32, 0 },
		{ 7, 32, 31 },
		{ 0, 15, 14 },
	};
	u8 *source, *destination;
	unsigned int i;

	source = kunit_kmalloc(test, PAGE_SIZE, GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, source);
	destination = kunit_kmalloc(test, PAGE_SIZE, GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, destination);

	for (i = 0; i < ARRAY_SIZE(cases); i++) {
		struct scatterlist src, dst, *cursor = &dst;
		size_t length, offset;
		int mismatch = -1;
		bool equal;

		memset(source, 0x5a, PAGE_SIZE);
		memset(destination, 0, PAGE_SIZE);
		sg_init_one(&src, source + cases[i].offset, cases[i].length);
		sg_init_one(&dst, destination + cases[i].offset, cases[i].length);
		length = dst.length;
		offset = dst.offset;
		KUNIT_EXPECT_EQ(test, sg_copy_elem(&cursor, &length, &offset, &src,
						   cases[i].length), (int)cases[i].length);
		KUNIT_EXPECT_EQ(test, memcmp(source + cases[i].offset,
					     destination + cases[i].offset, cases[i].length), 0);

		if (cases[i].mismatch >= 0)
			destination[cases[i].offset + cases[i].mismatch] ^= 1;
		cursor = &dst;
		length = dst.length;
		offset = dst.offset;
		sg_cmp_elem(&cursor, &length, &offset, &src, cases[i].length,
			    &mismatch, &equal);
		KUNIT_EXPECT_EQ(test, equal, cases[i].mismatch < 0);
		KUNIT_EXPECT_EQ(test, mismatch, cases[i].mismatch);
	}
}

static int scst_wake_waiter(wait_queue_entry_t *wait, unsigned int mode, int flags, void *key)
{
	list_del_init(&wait->entry);
	return 1;
}

static void scst_exclusive_waiters_lifo(struct kunit *test)
{
	DECLARE_WAIT_QUEUE_HEAD_ONSTACK(queue);
	DEFINE_WAIT_FUNC(older, scst_wake_waiter);
	DEFINE_WAIT_FUNC(newer, scst_wake_waiter);

	/* The callbacks consume wakeups without putting the test task to sleep. */
	prepare_to_wait_exclusive_head(&queue, &older, TASK_RUNNING);
	prepare_to_wait_exclusive_head(&queue, &newer, TASK_RUNNING);

	wake_up(&queue);
	KUNIT_EXPECT_TRUE(test, list_empty(&newer.entry));
	KUNIT_EXPECT_FALSE(test, list_empty(&older.entry));

	wake_up(&queue);
	KUNIT_EXPECT_TRUE(test, list_empty(&older.entry));

	finish_wait(&queue, &newer);
	finish_wait(&queue, &older);
}

static struct kunit_case scst_lib_cases[] = {
	KUNIT_CASE(scst_exclusive_waiters_lifo),
	KUNIT_CASE(scst_sg_copy_and_compare),
	KUNIT_CASE(scst_lun_unaligned_encoding),
	KUNIT_CASE(scst_cdb_trace_bounds),
	KUNIT_CASE(scst_pr_cleanup_late_update),
#if (defined(CONFIG_DLM) || defined(CONFIG_DLM_MODULE)) && !defined(CONFIG_SCST_NO_DLM)
	KUNIT_CASE(scst_dlm_cancelled_command),
	KUNIT_CASE(scst_dlm_cancelled_spc2),
	KUNIT_CASE(scst_dlm_cancelled_clear),
	KUNIT_CASE(scst_dlm_late_grants),
	KUNIT_CASE(scst_dlm_release_invalid_lvb),
	KUNIT_CASE(scst_dlm_retry_invalid_lvb),
	KUNIT_CASE(scst_dlm_release_downgrade),
	KUNIT_CASE(scst_dlm_missing_grant),
	KUNIT_CASE(scst_dlm_deferred_cancel),
	KUNIT_CASE(scst_dlm_vanished_post),
	KUNIT_CASE(scst_dlm_vanished_pr_lock),
	KUNIT_CASE(scst_dlm_vanished_join_data),
	KUNIT_CASE(scst_dlm_vanished_retry),
	KUNIT_CASE(scst_dlm_join_after_repair),
	KUNIT_CASE(scst_dlm_join_holds_pr_lock),
	KUNIT_CASE(scst_dlm_join_replaced_key),
	KUNIT_CASE(scst_dlm_join_invalid_second_slot),
	KUNIT_CASE(scst_dlm_join_invalid_main),
	KUNIT_CASE(scst_dlm_join_invalid_version_zero),
	KUNIT_CASE(scst_dlm_live_repair),
	KUNIT_CASE(scst_dlm_join_holder_nomem),
	KUNIT_CASE(scst_dlm_join_no_holder),
	KUNIT_CASE(scst_dlm_join_two_holders),
	KUNIT_CASE(scst_dlm_join_clears_reservation),
	KUNIT_CASE(scst_dlm_join_spc2_owner),
	KUNIT_CASE(scst_dlm_join_stale_spc2),
	KUNIT_CASE(scst_dlm_join_data_cr_failure),
	KUNIT_CASE(scst_dlm_join_slot_cr_failure),
	KUNIT_CASE(scst_dlm_ua_ack_retry),
	KUNIT_CASE(scst_dlm_ua_ack_success),
	KUNIT_CASE(scst_dlm_ua_ack_before_reread),
	KUNIT_CASE(scst_dlm_tid_boundary),
	KUNIT_CASE(scst_dlm_oversized_tid),
	KUNIT_CASE(scst_dlm_move_oversized_tid),
	KUNIT_CASE(scst_dlm_spec_i_pt_oversized_tid),
	KUNIT_CASE(scst_dlm_join_long_local_tid),
	KUNIT_CASE(scst_dlm_join_isids),
	KUNIT_CASE(scst_dlm_live_holder_nomem),
	KUNIT_CASE(scst_dlm_workqueue_failures),
	KUNIT_CASE(scst_dlm_reread_after_peer_update),
	KUNIT_CASE(scst_dlm_cleanup_without_lockspace),
	KUNIT_CASE(scst_dlm_directory_error_preserves_membership),
#endif
	KUNIT_CASE(scst_port_id_boundaries),
	KUNIT_CASE(scst_lun_flat_encoding),
	KUNIT_CASE(scst_explicit_sg_buffers),
	KUNIT_CASE(scst_empty_explicit_sg_buffers),
	{}
};

scst_kunit_suite(scst_lib_suite, "LIB", "",
		 .test_cases = scst_lib_cases,
);
