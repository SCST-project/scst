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

static void dlm_expect_refresh(struct scst_pr_dlm_data *dlm)
{
	KUNIT_EXPECT_TRUE(kunit_get_current_test(), dlm->refresh_pending);
	KUNIT_EXPECT_TRUE(kunit_get_current_test(), mutex_is_locked(&dlm->ls_mutex));
}

static int dlm_keep_membership(struct scst_pr_dlm_data *dlm)
{
	KUNIT_EXPECT_TRUE(kunit_get_current_test(), mutex_is_locked(&dlm->ls_mutex));
	return 0;
}

struct dlm_peer_fixture {
	struct scst_pr_dlm_data dlm;
	struct scst_device dev;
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
	dlm->dev = &f->dev;
	spin_lock_init(&f->dev.dev_lock);
	mutex_init(&dlm->ls_mutex);
	dlm->ls = (void *)dlm;
	f->nodes[0] = 17;
	f->nodes[1] = 23;
	dlm->nodeid = f->nodes;
	dlm->local_nodeid = 23;
	dlm->participants = ARRAY_SIZE(f->nodes);
	kunit_activate_static_stub(test, scst_dlm_lock_wait, dlm_peer_lock);
	dlm_assert_stub(test, scst_dlm_lock_wait, dlm_peer_lock);
	kunit_activate_static_stub(test, scst_dlm_update_nodeids, dlm_keep_membership);
	dlm_assert_stub(test, scst_dlm_update_nodeids, dlm_keep_membership);
	kunit_activate_static_stub(test, scst_dlm_schedule_refresh, dlm_expect_refresh);
	dlm_assert_stub(test, scst_dlm_schedule_refresh, dlm_expect_refresh);
	kunit_activate_static_stub(test, scst_dlm_remove_lock, dlm_test_unlock);
	dlm_assert_stub(test, scst_dlm_remove_lock, dlm_test_unlock);

	dlm->reread_pending = true;
	scst_dlm_release_work(&dlm->release_work.work);
	KUNIT_EXPECT_EQ(test, f->toggles, 3);

	/* Teardown won PR_LOCK. Do not notify peers after detachment. */
	f->detach = true;
	f->downgraded = false;
	f->toggles = 0;
	dlm->reread_pending = true;
	scst_dlm_release_work(&dlm->release_work.work);
	KUNIT_EXPECT_EQ(test, f->toggles, 0);
	KUNIT_EXPECT_TRUE(test, f->downgraded);
	mutex_destroy(&dlm->ls_mutex);
}

static int dlm_cancel_lock(dlm_lockspace_t *ls, int mode, struct scst_lksb *lksb, int flags,
			   const char *name, void (*bast)(void *, int))
{
	struct scst_pr_dlm_data *dlm = (void *)ls;
	struct kunit *test = kunit_get_current_test();

	KUNIT_EXPECT_FALSE(test, mutex_is_locked(&dlm->ls_mutex));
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
	KUNIT_EXPECT_EQ(test, lksb.lksb.sb_lkid, 42U);

	dev->cl_ops->pr_write_lock(dev, &lksb);
	KUNIT_EXPECT_FALSE(test, mutex_is_locked(&dlm->ls_mutex));
	dev->cl_ops->pr_write_unlock(dev, &lksb);
	KUNIT_EXPECT_NULL(test, lksb.pr_dlm);
	KUNIT_EXPECT_EQ(test, lksb.lksb.sb_lkid, 42U);
	mutex_destroy(&dlm->ls_mutex);
}

struct dlm_ua_store {
	struct pr_reg_lvb reg;
	struct dlm_ua_lvb slots[3];
};

struct dlm_grant_fixture {
	struct scst_device dev;
	struct scst_session sess;
	struct scst_pr_dlm_data dlm;
	int cancels;
	int downgrades;
	int publishes;
	int retries;
	int toggles;
	int fail_toggle;
	int unlocks;
	int done;
	int ua_failure;
	int ua_slot;
	unsigned int ua_reads;
	unsigned int ua_pins;
	unsigned int ua_probes;
	unsigned int ua_drops;
	bool detaching;
	unsigned int expected_reads;
	struct dlm_ua_store *store;
	struct scst_dlm_request grants[6];
	struct scst_dlm_request *reg_pw[2];
	unsigned int nr_grants;
	unsigned int released;
	struct scst_dev_registrant *staged;
	unsigned int allocations;
	bool staged_freed;
	unsigned int old_reads;
	bool retry_old;
	bool fail_ua_nl;
	bool fail_ua_cr;
	bool fail_reg_nl;
	bool fail_reg_pw;
	bool refresh_before_grant;
	unsigned int reg_probes;
	unsigned int reg_downgrades;
	bool fail_pr_lock;
	unsigned int reg_publishes;
	int refreshes;
	struct dlm_grant_fixture *receiver;
	const struct pr_lvb *shared_lvb;
	bool fail_import;
	bool post_armed;
	unsigned int import_step;
	u32 peer;
	bool pw;
	bool cancel;
	bool cancel_pw;
	bool reject_cr;
	bool reject_release;
	unsigned int release_attempts;
	struct dlm_grant_fixture *departing;
	bool invalid;
	bool repaired;
	bool replacement;
	bool fail_scan;
	int probes;
	unsigned int nr_peer_locks;
	char peer_locks[3][32];
};

static void dlm_schedule_release(struct scst_pr_dlm_data *pr_dlm, unsigned long delay)
{
	struct dlm_grant_fixture *f = kunit_get_current_test()->priv;

	f->retries++;
}

static void dlm_schedule_refresh(struct scst_pr_dlm_data *pr_dlm)
{
	struct dlm_grant_fixture *f = kunit_get_current_test()->priv;

	KUNIT_EXPECT_PTR_EQ(kunit_get_current_test(), pr_dlm, &f->dlm);
	f->refreshes++;
}

static int dlm_complete_cancel(dlm_lockspace_t *ls, struct scst_dlm_request *req, int flags)
{
	struct dlm_grant_fixture *f = kunit_get_current_test()->priv;

	f->cancels++;
	req->lksb.sb_status = f->cancel ? -DLM_ECANCEL : 0;
	complete(&req->completion);
	return 0;
}

static int dlm_late_lock(dlm_lockspace_t *ls, int mode, struct scst_lksb *lksb, int flags,
			 const char *name, void (*bast)(void *, int))
{
	struct kunit *test = kunit_get_current_test();
	struct dlm_grant_fixture *f = test->priv;
	struct scst_dlm_request req = {};
	int res;

	lksb->lksb.sb_lkid = 42;
	if (bast) {
		bool pre = lksb == &f->dlm.pre_upd_lksb;
		char expected[32];

		KUNIT_EXPECT_FALSE(test, f->pw);
		KUNIT_EXPECT_TRUE(test, flags & DLM_LKF_CONVERT);
		snprintf(expected, sizeof(expected), pre ? PR_PRE_UPDATE_LOCK : PR_POST_UPDATE_LOCK,
			 (int)f->dlm.local_nodeid);
		KUNIT_EXPECT_STREQ(test, name, expected);
		if (!pre)
			f->post_armed = mode == DLM_LOCK_EX;
		if (pre && mode == DLM_LOCK_NL) {
			KUNIT_EXPECT_TRUE(test, f->post_armed);
			KUNIT_EXPECT_TRUE(test, f->dlm.refresh_pending);
		}
		if (f->fail_import) {
			KUNIT_EXPECT_EQ(test, f->import_step, 0U);
			KUNIT_EXPECT_EQ(test, mode, DLM_LOCK_EX);
			KUNIT_EXPECT_PTR_EQ(test, lksb, &f->dlm.pre_upd_lksb);
			f->import_step++;
		} else if (f->import_step == 2) {
			KUNIT_EXPECT_EQ(test, mode, DLM_LOCK_NL);
			KUNIT_EXPECT_PTR_EQ(test, lksb, &f->dlm.post_upd_lksb);
			KUNIT_EXPECT_TRUE(test, f->dlm.refresh_pending);
			f->import_step++;
		}
		return 0;
	}
	if (mode == DLM_LOCK_EX && !(flags & DLM_LKF_CONVERT)) {
		KUNIT_EXPECT_FALSE(test, mutex_is_locked(&f->dlm.ls_mutex));
		KUNIT_EXPECT_STREQ(test, name, PR_LOCK);
		f->nr_peer_locks = 0;
	}
	if (mode == DLM_LOCK_PW && f->dlm.ua_pending && f->receiver)
		KUNIT_EXPECT_TRUE(test, f->receiver->post_armed);
	if (mode == DLM_LOCK_PW && f->shared_lvb) {
		KUNIT_EXPECT_TRUE(test, mutex_is_locked(&f->dlm.ls_mutex));
		KUNIT_EXPECT_EQ(test, flags, DLM_LKF_CONVERT | DLM_LKF_VALBLK);
		KUNIT_EXPECT_STREQ(test, name, PR_DATA_LOCK);
		if (f->fail_import) {
			KUNIT_EXPECT_EQ(test, f->import_step, 1U);
			f->import_step++;
			f->fail_import = false;
			return -ENOBUFS;
		}
		memcpy(f->dlm.lvb, f->shared_lvb, sizeof(*f->shared_lvb));
	}
	if (mode == DLM_LOCK_EX && (flags & DLM_LKF_CONVERT)) {
		KUNIT_EXPECT_PTR_EQ(test, lksb, &f->dlm.data_lksb);
		KUNIT_EXPECT_TRUE(test, flags & DLM_LKF_NOQUEUE);
		KUNIT_EXPECT_FALSE(test, f->pw);
		f->probes++;
		return f->dlm.participants ? -EAGAIN : 0;
	}
	if (mode == DLM_LOCK_PW && f->invalid) {
		struct pr_lvb *lvb = (void *)f->dlm.lvb;

		KUNIT_EXPECT_TRUE(test, mutex_is_locked(&f->dlm.ls_mutex));
		KUNIT_EXPECT_TRUE(test, flags & DLM_LKF_VALBLK);
		if (!f->repaired) {
			lksb->lksb.sb_flags = DLM_SBF_VALNOTVALID;
			lvb->reserved_by_nodeid = 0;
		} else {
			KUNIT_EXPECT_EQ(test, f->toggles, 3);
			lksb->lksb.sb_flags = 0;
			lvb->reserved_by_nodeid = cpu_to_be32(23);
			lvb->res_generation = cpu_to_be32(f->replacement ? 2 : 1);
		}
	}
	if (mode == DLM_LOCK_PR) {
		unsigned int i = f->nr_peer_locks++;

		KUNIT_EXPECT_FALSE(test, f->pw);
		if (i < ARRAY_SIZE(f->peer_locks))
			strscpy(f->peer_locks[i], name ?: "", sizeof(f->peer_locks[i]));
		f->toggles++;
		if (f->toggles == f->fail_toggle) {
			f->fail_toggle = 0;
			lksb->lksb.sb_lkid = 0;
			return -ENOMEM;
		}
		if (f->receiver && f->receiver->store && i == 1) {
			KUNIT_EXPECT_STREQ(test, name, "pr_pre_17");
			test->priv = f->receiver;
			scst_pre_upd_work(&f->receiver->dlm.pre_upd_work);
			test->priv = f;
		} else if (f->receiver && (f->receiver->post_armed ||
					   (!f->receiver->store && i == 2))) {
			struct dlm_grant_fixture *a = f->receiver;

			/* A retry's first post can finish an interrupted handshake. */
			KUNIT_EXPECT_STREQ(test, name, "pr_post_17");
			KUNIT_EXPECT_TRUE(test, mutex_is_locked(&f->dlm.ls_mutex));
			test->priv = a;
			scst_copy_from_dlm_work(&a->dlm.copy_from_dlm_work);
			test->priv = f;
			if (a->store) {
				KUNIT_EXPECT_FALSE(test, a->post_armed);
				KUNIT_EXPECT_EQ(test, !!a->dev.pr_is_set,
						!!a->shared_lvb->pr_is_set);
			} else {
				KUNIT_EXPECT_EQ(test, a->import_step, 3U);
			}
		}
		return 0;
	}
	if (mode == DLM_LOCK_CR) {
		KUNIT_EXPECT_TRUE(test, f->pw);
		if (f->reject_release) {
			KUNIT_EXPECT_PTR_EQ(test, lksb, &f->dlm.data_lksb);
			KUNIT_EXPECT_EQ(test, flags, DLM_LKF_CONVERT | DLM_LKF_VALBLK);
			KUNIT_EXPECT_TRUE(test, scst_is_not_reservation_holder(&f->dev, &f->sess));
			if (++f->release_attempts == 1)
				return -DLM_ECANCEL;
			f->reject_release = false;
		}
		if (f->reject_cr) {
			f->reject_cr = false;
			KUNIT_EXPECT_FALSE(test, flags & DLM_LKF_VALBLK);
			return -DLM_ECANCEL;
		}
		f->pw = false;
		f->downgrades++;
		if (flags & DLM_LKF_VALBLK)
			f->publishes++;
		return 0;
	}

	if (f->cancel_pw) {
		if (mode == DLM_LOCK_EX) {
			KUNIT_EXPECT_STREQ(test, name, PR_LOCK);
			return 0;
		}
		KUNIT_EXPECT_EQ(test, mode, DLM_LOCK_PW);
		KUNIT_EXPECT_PTR_EQ(test, lksb, &f->dlm.data_lksb);
		KUNIT_EXPECT_TRUE(test, mutex_is_locked(&f->dlm.ls_mutex));
		if (f->departing)
			f->cancel_pw = false;
		return -DLM_ECANCEL;
	}

	/* Both the initial grant and the conversion race cancellation. */
	req.lksb = lksb->lksb;
	init_completion(&req.completion);
	res = scst_dlm_wait_for_grant(ls, mode, &req, flags, bast, 0);
	lksb->lksb = req.lksb;
	if (!res && mode == DLM_LOCK_PW)
		f->pw = true;
	return res;
}

/* Use distinct IDs for imported UA locks and registrant grants. */
#define DLM_UA_PIN_BASE 60
#define DLM_REG_GRANT_BASE 100

static bool dlm_peer_holds_reg(const struct dlm_grant_fixture *peer, int index)
{
	const struct scst_dev_registrant *reg;

	list_for_each_entry(reg, &peer->dev.dev_registrants_list, dev_registrants_list_entry)
		if (reg->dlm_idx == index && reg->lksb.lksb.sb_lkid && !peer->reg_pw[index])
			return true;
	return false;
}

static void dlm_repair_on_unlock(struct kunit *test, struct dlm_grant_fixture *f)
{
	/* Bound retries outside ls_mutex if the late peer stays invisible. */
	KUNIT_ASSERT_EQ(test, f->dlm.release_nodeid, 23U);
	KUNIT_ASSERT_EQ(test, f->publishes, 1);
	if (f->dlm.nodeid == &f->dlm.local_nodeid) {
		KUNIT_ASSERT_EQ(test, f->probes, 1);
		KUNIT_EXPECT_EQ(test, f->nr_peer_locks, 0U);
		return;
	}
	KUNIT_ASSERT_EQ(test, f->nr_peer_locks, ARRAY_SIZE(f->peer_locks));
	KUNIT_ASSERT_STREQ(test, f->peer_locks[0], "pr_post_join_17");
	KUNIT_ASSERT_STREQ(test, f->peer_locks[1], "pr_pre_join_17");
	KUNIT_ASSERT_STREQ(test, f->peer_locks[2], "pr_post_join_17");
	f->repaired = true;
}

static void dlm_grant_unlock(dlm_lockspace_t *ls, struct scst_lksb *lksb, const char *name)
{
	struct kunit *test = kunit_get_current_test();
	struct dlm_grant_fixture *f = test->priv;

	if (name && !strcmp(name, PR_LOCK)) {
		KUNIT_EXPECT_FALSE(test, mutex_is_locked(&f->dlm.ls_mutex));
		KUNIT_EXPECT_EQ(test, lksb->lksb.sb_lkid, 42U);
		f->unlocks++;
		if (f->invalid && f->probes && !f->repaired && f->dlm.participants)
			dlm_repair_on_unlock(test, f);
	}
	if (f->detaching && lksb->lksb.sb_lkid == 43) {
		const struct scst_dev_registrant *reg =
			container_of(lksb, struct scst_dev_registrant, lksb);
		int index = reg->dlm_idx;

		KUNIT_ASSERT_GE(test, index, 0);
		KUNIT_ASSERT_LT(test, index, (int)ARRAY_SIZE(f->reg_pw));
		if (!dlm_peer_holds_reg(f->receiver, index))
			memset(&f->store[index].reg, 0, sizeof(f->store[index].reg));
	}
	if (f->detaching && lksb->lksb.sb_lkid >= 44 && lksb->lksb.sb_lkid < DLM_UA_PIN_BASE) {
		struct dlm_ua_store *store = &f->store[f->ua_slot];
		unsigned int slot = lksb->lksb.sb_lkid - 44;

		KUNIT_ASSERT_LT(test, slot, ARRAY_SIZE(store->slots));
		if (slot >= f->receiver->ua_pins) {
			/* DLM discards the LVB when its last lock goes away. */
			KUNIT_EXPECT_EQ(test, be16_to_cpu(store->reg.next_rem_ua_idx), 0);
			memset(&store->slots[slot], 0, sizeof(store->slots[slot]));
		}
		f->ua_drops++;
	}
	if (lksb->lksb.sb_lkid >= DLM_UA_PIN_BASE && lksb->lksb.sb_lkid < DLM_REG_GRANT_BASE) {
		KUNIT_EXPECT_GT(test, f->ua_pins, 0U);
		f->ua_pins--;
	}
	if (lksb->lksb.sb_lkid >= DLM_REG_GRANT_BASE) {
		unsigned int index = lksb->lksb.sb_lkid - DLM_REG_GRANT_BASE;
		unsigned int i;

		KUNIT_ASSERT_LT(test, index, f->nr_grants);
		KUNIT_EXPECT_PTR_EQ(test, lksb->request, &f->grants[index]);
		for (i = 0; i < ARRAY_SIZE(f->reg_pw); i++)
			if (f->reg_pw[i] == lksb->request)
				f->reg_pw[i] = NULL;
		lksb->request = NULL;
		f->released++;
	}
	dlm_test_unlock(ls, lksb, name);
}

static void dlm_grant_init(struct kunit *test, struct dlm_grant_fixture *f, u32 node, u32 peer)
{
	struct scst_device *dev = &f->dev;
	struct pr_lvb *lvb = (void *)f->dlm.lvb;

	test->priv = f;
	kunit_activate_static_stub(test, scst_dlm_unlock, dlm_complete_cancel);
	dlm_assert_stub(test, scst_dlm_unlock, dlm_complete_cancel);
	kunit_activate_static_stub(test, scst_dlm_schedule_release, dlm_schedule_release);
	dlm_assert_stub(test, scst_dlm_schedule_release, dlm_schedule_release);
	kunit_activate_static_stub(test, scst_dlm_schedule_refresh, dlm_schedule_refresh);
	dlm_assert_stub(test, scst_dlm_schedule_refresh, dlm_schedule_refresh);
	kunit_activate_static_stub(test, scst_dlm_lock_wait, dlm_late_lock);
	dlm_assert_stub(test, scst_dlm_lock_wait, dlm_late_lock);
	kunit_activate_static_stub(test, scst_dlm_update_nodeids, dlm_keep_membership);
	dlm_assert_stub(test, scst_dlm_update_nodeids, dlm_keep_membership);
	kunit_activate_static_stub(test, scst_dlm_remove_lock, dlm_grant_unlock);
	dlm_assert_stub(test, scst_dlm_remove_lock, dlm_grant_unlock);
	scst_pr_init(dev);
	INIT_LIST_HEAD(&dev->dev_tgt_dev_list);
	lvb->version = SCST_PR_LVB_VERSION;
	f->peer = peer;
	spin_lock_init(&dev->dev_lock);
	dev->cl_ops = &scst_dlm_cl_ops;
	dev->pr_dlm = &f->dlm;
	f->dlm.dev = dev;
	f->dlm.ls = (void *)&f->dlm;
	f->dlm.local_nodeid = node;
	f->dlm.participants = 1;
	f->dlm.nodeid = &f->peer;
	mutex_init(&f->dlm.ls_mutex);
}

static int dlm_ua_lock(dlm_lockspace_t *ls, int mode, struct scst_lksb *lksb, int flags,
		       const char *name, void (*bast)(void *, int))
{
	struct kunit *test = kunit_get_current_test();
	struct dlm_grant_fixture *f = test->priv;

	if (mode == DLM_LOCK_CR && name &&
	    !strcmp(name, f->ua_slot ? "pr_reg_01" : "pr_reg_00")) {
		const struct pr_reg_lvb *lvb = (void *)lksb->lksb.sb_lvbptr;

		KUNIT_EXPECT_EQ(test, flags, DLM_LKF_CONVERT | DLM_LKF_VALBLK);
		KUNIT_EXPECT_NOT_NULL(test, lvb);
		if (lvb) {
			KUNIT_EXPECT_EQ(test, be32_to_cpu(lvb->registered_by_nodeid), 17U);
			KUNIT_EXPECT_EQ(test, be16_to_cpu(lvb->next_rem_ua_idx), f->publishes);
		}
		f->reg_publishes++;
	}
	if (name && strstr(name, "_ua_")) {
		char expected[32];

		snprintf(expected, sizeof(expected), PR_REG_UA_LOCK, f->ua_slot, f->publishes);
		KUNIT_EXPECT_STREQ(test, name, expected);
		if (mode == DLM_LOCK_NL)
			KUNIT_EXPECT_EQ(test, lksb->lksb.sb_lkid, 0U);
		if (mode == f->ua_failure) {
			f->ua_failure = -1;
			return mode == DLM_LOCK_NL ? -ENOMEM : -DLM_ECANCEL;
		}
		if (mode == DLM_LOCK_CR) {
			const struct dlm_ua_lvb *lvb = (void *)lksb->lksb.sb_lvbptr;

			KUNIT_EXPECT_EQ(test, flags, DLM_LKF_CONVERT | DLM_LKF_VALBLK);
			KUNIT_EXPECT_NOT_NULL(test, lvb);
			if (lvb) {
				KUNIT_EXPECT_EQ(test, lvb->version, 1);
				KUNIT_EXPECT_EQ(test, lvb->key, UNIT_ATTENTION);
				KUNIT_EXPECT_EQ(test, lvb->asc, 0x2a);
				KUNIT_EXPECT_EQ(test, lvb->ascq, f->publishes ? 0x03 : 0x04);
			}
			f->publishes++;
		}
	}
	lksb->lksb.sb_lkid = 42;
	return 0;
}

static void scst_dlm_retry_remote_ua(struct kunit *test)
{
	static const int modes[] = { DLM_LOCK_NL, DLM_LOCK_PW, DLM_LOCK_CR };
	struct dlm_grant_fixture *f = kunit_kzalloc(test, sizeof(*f), GFP_KERNEL);
	struct scst_dev_registrant *reg = kunit_kzalloc(test, sizeof(*reg), GFP_KERNEL);
	struct scst_dev_registrant *local;
	struct list_head *first, *second = NULL;
	u8 tid[TID_COMMON_SIZE] = {};
	struct scst_lksb lock;
	struct pr_reg_lvb *lvb;
	struct scst_device *dev;
	unsigned int i;

	KUNIT_ASSERT_NOT_NULL(test, f);
	KUNIT_ASSERT_NOT_NULL(test, reg);
	dlm_grant_init(test, f, 23, 17);
	kunit_activate_static_stub(test, scst_dlm_lock_wait, dlm_ua_lock);
	dlm_assert_stub(test, scst_dlm_lock_wait, dlm_ua_lock);
	dev = &f->dev;
	dev->virt_name = "ua-retry-test";
	reg->transport_id = tid;
	scst_pr_write_lock(dev);
	local = scst_pr_add_registrant(dev, tid, 1, cpu_to_be64(2), false);
	scst_pr_write_unlock(dev);
	KUNIT_ASSERT_NOT_NULL(test, local);
	scst_pr_write_lock(dev);
	dev->cl_ops->pr_init_reg(dev, reg);
	reg->dlm_idx = 1;
	f->ua_slot = 1;
	reg->registered_by_nodeid = 17;
	reg->lksb.lksb.sb_lkid = 42;
	list_add(&reg->dev_registrants_list_entry, &dev->dev_registrants_list);
	dev->cl_ops->pr_reg_queue_rem_ua(dev, reg,
					 SCST_LOAD_SENSE(scst_sense_reservation_released));
	scst_pr_write_unlock(dev);
	first = reg->pending_rem_ua_list.next;

	/* Retry the same UA through failed submission, upgrade and publication. */
	for (i = 0; i < ARRAY_SIZE(modes); i++) {
		f->ua_failure = modes[i];
		dev->cl_ops->pr_write_lock(dev, &lock);
		dev->cl_ops->pr_write_unlock(dev, &lock);
		KUNIT_EXPECT_EQ(test, f->ua_failure, -1);
		KUNIT_EXPECT_TRUE(test, f->dlm.ua_pending);
		KUNIT_EXPECT_EQ(test, f->retries, i + 1);
		KUNIT_EXPECT_EQ(test, f->reg_publishes, i + 1);
		KUNIT_EXPECT_EQ(test, f->publishes, 0);
		KUNIT_EXPECT_EQ(test, reg->dlm_idx, f->ua_slot);
		KUNIT_EXPECT_EQ(test, reg->registered_by_nodeid, 17U);
		KUNIT_EXPECT_PTR_EQ(test, reg->pending_rem_ua_list.next, first);
		if (!i) {
			KUNIT_EXPECT_TRUE(test, list_is_singular(&reg->pending_rem_ua_list));
			/* Removing the local registration moves the retry to slot 0. */
			KUNIT_EXPECT_EQ(test, local->dlm_idx, 0);
			KUNIT_EXPECT_EQ(test, local->registered_by_nodeid, 23U);
			scst_pr_write_lock(dev);
			scst_pr_remove_registrant(dev, local);
			f->ua_slot = 0;
			dev->cl_ops->pr_reg_queue_rem_ua(dev, reg, UNIT_ATTENTION, 0x2a, 0x03);
			scst_pr_write_unlock(dev);
			second = reg->pending_rem_ua_list.prev;
			KUNIT_EXPECT_PTR_NE(test, first, second);
		}
		KUNIT_EXPECT_PTR_EQ(test, reg->pending_rem_ua_list.prev, second);
		KUNIT_EXPECT_TRUE(test, list_empty(&reg->sent_rem_ua_list));
		KUNIT_EXPECT_EQ(test, reg->next_rem_ua_idx, 0);
	}
	/* No further command is needed to publish either entry. */
	scst_dlm_release_work(&f->dlm.release_work.work);
	KUNIT_EXPECT_FALSE(test, f->dlm.ua_pending);
	KUNIT_EXPECT_FALSE(test, f->dlm.reread_pending);
	KUNIT_EXPECT_EQ(test, f->publishes, 2);
	KUNIT_EXPECT_EQ(test, f->reg_publishes, ARRAY_SIZE(modes) + 1);
	KUNIT_EXPECT_TRUE(test, list_empty(&reg->pending_rem_ua_list));
	KUNIT_EXPECT_PTR_EQ(test, reg->sent_rem_ua_list.next, first);
	KUNIT_EXPECT_PTR_EQ(test, reg->sent_rem_ua_list.prev, second);
	KUNIT_EXPECT_EQ(test, reg->next_rem_ua_idx, 2);

	/* A zero count for another initiator does not acknowledge these slots. */
	lvb = (void *)reg->lvb;
	lvb->next_rem_ua_idx = 0;
	lvb->tid[8] = 1;
	dev->cl_ops->pr_write_lock(dev, &lock);
	dev->cl_ops->pr_write_unlock(dev, &lock);
	KUNIT_EXPECT_EQ(test, f->reg_publishes, ARRAY_SIZE(modes) + 2);
	KUNIT_EXPECT_EQ(test, reg->next_rem_ua_idx, 2);
	KUNIT_EXPECT_PTR_EQ(test, reg->sent_rem_ua_list.next, first);
	KUNIT_EXPECT_PTR_EQ(test, reg->sent_rem_ua_list.prev, second);
	scst_pr_write_lock(dev);
	dev->cl_ops->pr_rm_reg(dev, reg);
	scst_pr_write_unlock(dev);
	mutex_destroy(&f->dlm.ls_mutex);
	mutex_destroy(&dev->dev_pr_mutex);
}

static void scst_dlm_late_grants(struct kunit *test)
{
	struct dlm_grant_fixture *f = kunit_kzalloc(test, sizeof(*f), GFP_KERNEL);
	struct scst_lksb lksb = {};
	struct scst_dlm_request req = {};
	struct scst_device *dev;
	struct pr_lvb *lvb;

	KUNIT_ASSERT_NOT_NULL(test, f);
	dlm_grant_init(test, f, 23, 17);
	dev = &f->dev;
	dev->cl_ops->pr_write_lock(dev, &lksb);
	dev->cl_ops->pr_write_unlock(dev, &lksb);
	KUNIT_EXPECT_EQ(test, f->cancels, 2);
	KUNIT_EXPECT_EQ(test, f->downgrades, 1);
	KUNIT_EXPECT_EQ(test, f->toggles, 3);
	KUNIT_EXPECT_FALSE(test, f->pw);

	/* Session teardown publishes a release even on a late PR_LOCK grant. */
	lvb = (void *)f->dlm.lvb;
	lvb->reserved_by_nodeid = cpu_to_be32(23);
	dev->reserved_by = &f->sess;
	f->dlm.reserved_by_nodeid = 23;
	scst_res_lock(dev, &lksb);
	scst_clear_dev_reservation(dev);
	scst_res_unlock(dev, &lksb);
	KUNIT_EXPECT_EQ(test, f->cancels, 4);
	KUNIT_EXPECT_EQ(test, f->publishes, 2);
	KUNIT_EXPECT_EQ(test, f->toggles, 5);
	KUNIT_EXPECT_EQ(test, be32_to_cpu(lvb->reserved_by_nodeid), 0U);
	KUNIT_EXPECT_EQ(test, f->retries, 0);

	/* A real cancellation detaches the session and requests a retry. */
	f->cancel = true;
	lvb->reserved_by_nodeid = cpu_to_be32(23);
	dev->reserved_by = &f->sess;
	f->dlm.reserved_by_nodeid = 23;
	scst_res_lock(dev, &lksb);
	scst_clear_dev_reservation(dev);
	scst_res_unlock(dev, &lksb);
	KUNIT_EXPECT_NULL(test, dev->reserved_by);
	KUNIT_EXPECT_EQ(test, f->retries, 1);
	KUNIT_EXPECT_EQ(test, be32_to_cpu(lvb->reserved_by_nodeid), 23U);
	f->cancel = false;

	/* A retry must respect both local and remote replacement holders. */
	lvb->reserved_by_nodeid = cpu_to_be32(17);
	scst_dlm_release_work(&f->dlm.release_work.work);
	KUNIT_EXPECT_EQ(test, be32_to_cpu(lvb->reserved_by_nodeid), 17U);
	lvb->reserved_by_nodeid = cpu_to_be32(23);
	f->dlm.reserved_by_nodeid = 23;
	f->dlm.release_nodeid = 23;
	dev->reserved_by = &f->sess;
	scst_dlm_release_work(&f->dlm.release_work.work);
	KUNIT_EXPECT_EQ(test, be32_to_cpu(lvb->reserved_by_nodeid), 23U);
	KUNIT_EXPECT_EQ(test, f->publishes, 2);
	dev->reserved_by = NULL;
	f->dlm.release_nodeid = 23;
	scst_dlm_release_work(&f->dlm.release_work.work);
	KUNIT_EXPECT_EQ(test, be32_to_cpu(lvb->reserved_by_nodeid), 0U);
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
	req.lksb.sb_lkid = 42;
	init_completion(&req.completion);
	KUNIT_EXPECT_EQ(test, scst_dlm_wait_for_grant(NULL, DLM_LOCK_PW, &req,
						      DLM_LKF_CONVERT, NULL, 0), -DLM_ECANCEL);
	KUNIT_EXPECT_EQ(test, req.lksb.sb_lkid, 42U);
	KUNIT_EXPECT_EQ(test, scst_dlm_wait_for_grant(NULL, DLM_LOCK_EX, &req, 0, NULL, 0),
			-DLM_ECANCEL);
	KUNIT_EXPECT_EQ(test, req.lksb.sb_lkid, 0U);
	mutex_destroy(&f->dlm.ls_mutex);
}

static void dlm_cancel_reset(struct dlm_grant_fixture *f)
{
	struct scst_lksb lksb;

	f->cancel = true;
	scst_res_lock(&f->dev, &lksb);
	scst_process_reset(&f->dev, NULL, NULL, NULL, false);
	scst_res_unlock(&f->dev, &lksb);
	f->cancel = false;
}

static void dlm_expect_reread(struct kunit *test, struct dlm_grant_fixture *f)
{
	KUNIT_EXPECT_EQ(test, f->toggles, 3);
	KUNIT_EXPECT_EQ(test, f->nr_peer_locks, ARRAY_SIZE(f->peer_locks));
	KUNIT_EXPECT_STREQ(test, f->peer_locks[0], "pr_post_17");
	KUNIT_EXPECT_STREQ(test, f->peer_locks[1], "pr_pre_17");
	KUNIT_EXPECT_STREQ(test, f->peer_locks[2], "pr_post_17");
}

static void scst_dlm_retry_session_reread(struct kunit *test)
{
	struct dlm_grant_fixture *f = kunit_kzalloc(test, sizeof(*f), GFP_KERNEL);
	struct scst_lksb lksb;
	struct pr_lvb *lvb;

	KUNIT_ASSERT_NOT_NULL(test, f);
	dlm_grant_init(test, f, 23, 17);
	lvb = (void *)f->dlm.lvb;
	scst_res_lock(&f->dev, &lksb);
	scst_reserve_dev(&f->dev, &f->sess);
	scst_res_unlock(&f->dev, &lksb);

	/* Direct teardown publishes the release but fails to submit pr_pre_17. */
	f->fail_toggle = 3;
	scst_res_lock(&f->dev, &lksb);
	scst_clear_dev_reservation(&f->dev);
	scst_res_unlock(&f->dev, &lksb);
	KUNIT_EXPECT_NULL(test, f->dev.reserved_by);
	KUNIT_EXPECT_EQ(test, be32_to_cpu(lvb->reserved_by_nodeid), 0U);
	KUNIT_EXPECT_STREQ(test, f->peer_locks[0], "pr_pre_17");
	KUNIT_EXPECT_STREQ(test, f->peer_locks[1], "pr_post_17");
	KUNIT_EXPECT_EQ(test, f->toggles, 4);
	KUNIT_EXPECT_EQ(test, f->publishes, 2);
	KUNIT_EXPECT_EQ(test, f->retries, 1);
	KUNIT_EXPECT_EQ(test, f->dlm.release_nodeid, 0U);
	KUNIT_EXPECT_TRUE(test, f->dlm.reread_pending);

	f->toggles = 0;
	scst_dlm_release_work(&f->dlm.release_work.work);
	dlm_expect_reread(test, f);
	KUNIT_EXPECT_FALSE(test, f->dlm.reread_pending);
	KUNIT_EXPECT_EQ(test, f->retries, 1);
	KUNIT_EXPECT_EQ(test, f->downgrades, 2);
	KUNIT_EXPECT_EQ(test, f->publishes, 2);
	mutex_destroy(&f->dlm.ls_mutex);
	mutex_destroy(&f->dev.dev_pr_mutex);
}

static int dlm_import_reg_lock(struct kunit *test, struct dlm_grant_fixture *f,
			       unsigned int index, int mode, struct scst_lksb *lksb, int flags)
{
	struct pr_reg_lvb *reg = (void *)lksb->lksb.sb_lvbptr;
	bool sender = !f->shared_lvb;

	if (mode == DLM_LOCK_EX) {
		KUNIT_EXPECT_TRUE(test, f->detaching);
		KUNIT_EXPECT_EQ(test, flags, DLM_LKF_CONVERT | DLM_LKF_NOQUEUE);
		KUNIT_EXPECT_EQ(test, lksb->lksb.sb_lkid,
				f->nr_grants ? DLM_REG_GRANT_BASE : 43U);
		f->reg_probes++;
		return dlm_peer_holds_reg(f->receiver, index) ? -EAGAIN : 0;
	}
	if (mode == DLM_LOCK_NL) {
		KUNIT_EXPECT_TRUE(test, sender);
		KUNIT_EXPECT_EQ(test, lksb->lksb.sb_lkid, 0U);
		KUNIT_EXPECT_EQ(test, flags, 0);
		if (f->fail_reg_nl) {
			KUNIT_EXPECT_EQ(test, index, 0U);
			f->fail_reg_nl = false;
			return -ENOMEM;
		}
		lksb->lksb.sb_lkid = 43;
		return 0;
	}
	if (mode == DLM_LOCK_PW) {
		KUNIT_EXPECT_EQ(test, flags, DLM_LKF_VALBLK | (sender ? DLM_LKF_CONVERT : 0));
		if (!sender) {
			KUNIT_EXPECT_NULL(test, f->reg_pw[index]);
			if (f->fail_reg_pw) {
				f->fail_reg_pw = false;
				return -ENOMEM;
			}
			if (f->nr_grants >= ARRAY_SIZE(f->grants)) {
				KUNIT_FAIL(test, "Too many registrant grants");
				return -ENOMEM;
			}
			lksb->lksb.sb_lkid = DLM_REG_GRANT_BASE + f->nr_grants;
			lksb->request = &f->grants[f->nr_grants++];
			lksb->request->lksb = lksb->lksb;
			f->reg_pw[index] = lksb->request;
		} else if (f->fail_reg_pw) {
			KUNIT_EXPECT_EQ(test, index, 0U);
			KUNIT_EXPECT_EQ(test, lksb->lksb.sb_lkid, 43U);
			f->fail_reg_pw = false;
			return -ENOBUFS;
		} else if (index && !f->ua_slot) {
			f->old_reads++;
			if (f->retry_old) {
				f->retry_old = false;
				return -ENOBUFS;
			}
		}
		*reg = f->store[index].reg;
	} else {
		bool retry = (f->detaching && !f->pw) ||
			     (!sender && f->ua_reads < f->expected_reads);

		KUNIT_EXPECT_EQ(test, mode, DLM_LOCK_CR);
		KUNIT_EXPECT_EQ(test, flags, DLM_LKF_CONVERT | (retry ? 0 : DLM_LKF_VALBLK));
		if (!sender) {
			KUNIT_EXPECT_EQ(test, f->ua_reads, retry ? 2U : f->expected_reads);
			KUNIT_EXPECT_NOT_NULL(test, f->reg_pw[index]);
			KUNIT_EXPECT_PTR_EQ(test, lksb->request, f->reg_pw[index]);
			if (lksb->request)
				KUNIT_EXPECT_EQ(test, lksb->lksb.sb_lkid,
						lksb->request->lksb.sb_lkid);
			f->reg_pw[index] = NULL;
		}
		f->reg_downgrades++;
		if (!(flags & DLM_LKF_VALBLK))
			return 0;
		f->store[index].reg = *reg;
		f->reg_publishes++;
	}
	return 0;
}

static int dlm_import_ua_lock(dlm_lockspace_t *ls, int mode, struct scst_lksb *lksb, int flags,
			      const char *name, void (*bast)(void *, int))
{
	struct kunit *test = kunit_get_current_test();
	struct dlm_grant_fixture *f = test->priv;
	struct dlm_ua_lvb *ua = (void *)lksb->lksb.sb_lvbptr;
	struct dlm_ua_store *store = &f->store[f->ua_slot];
	char expected[32];
	unsigned int slot;

	if (f->refresh_before_grant && !strcmp(name, PR_LOCK)) {
		f->refresh_before_grant = false;
		KUNIT_EXPECT_TRUE(test, f->dlm.refresh_pending);
		KUNIT_EXPECT_TRUE(test, list_empty(&f->dev.dev_registrants_list));
		scst_dlm_refresh_work(&f->dlm.refresh_work.work);
		KUNIT_EXPECT_FALSE(test, f->dlm.refresh_pending);
		KUNIT_EXPECT_TRUE(test, list_is_singular(&f->dev.dev_registrants_list));
	}
	if (f->fail_pr_lock && !strcmp(name, PR_LOCK)) {
		f->fail_pr_lock = false;
		return -ENOMEM;
	}
	if (f->detaching && mode == DLM_LOCK_EX && lksb == &f->dlm.data_lksb &&
	    (f->probes > 1 || f->shared_lvb)) {
		KUNIT_FAIL(test, "Unexpected last-node probe during handoff");
		return 0;
	}
	if (bast || !strcmp(name, PR_LOCK) || mode == DLM_LOCK_PR || lksb == &f->dlm.data_lksb)
		return dlm_late_lock(ls, mode, lksb, flags, name, bast);

	KUNIT_EXPECT_TRUE(test, mutex_is_locked(&f->dlm.ls_mutex));
	if (!f->detaching || mode == DLM_LOCK_NL)
		KUNIT_EXPECT_TRUE(test, f->pw);
	if (mode == DLM_LOCK_EX)
		KUNIT_EXPECT_FALSE(test, f->pw);
	if (!strcmp(name, "pr_reg_00") || !strcmp(name, "pr_reg_01"))
		return dlm_import_reg_lock(test, f, !strcmp(name, "pr_reg_01"), mode, lksb,
					   flags);

	for (slot = 0; slot < ARRAY_SIZE(store->slots); slot++) {
		snprintf(expected, sizeof(expected), PR_REG_UA_LOCK, f->ua_slot, (int)slot);
		if (!strcmp(name, expected))
			break;
	}
	if (slot == ARRAY_SIZE(store->slots)) {
		KUNIT_FAIL(test, "Unexpected UA lock %s", name);
		return -EINVAL;
	}
	if (f->detaching && !f->pw) {
		KUNIT_EXPECT_EQ(test, lksb->lksb.sb_lkid, 44U + slot);
		if (mode == DLM_LOCK_EX) {
			KUNIT_EXPECT_EQ(test, flags, DLM_LKF_CONVERT | DLM_LKF_NOQUEUE);
			f->ua_probes++;
			return slot < f->receiver->ua_pins ? -EAGAIN : 0;
		}
		KUNIT_EXPECT_EQ(test, mode, DLM_LOCK_CR);
		KUNIT_EXPECT_EQ(test, flags, DLM_LKF_CONVERT);
		return 0;
	}
	if (!f->shared_lvb) {
		if (mode == DLM_LOCK_NL) {
			KUNIT_EXPECT_EQ(test, lksb->lksb.sb_lkid, 0U);
			if (f->fail_ua_nl && slot == 0) {
				f->fail_ua_nl = false;
				return -ENOMEM;
			}
		}
		lksb->lksb.sb_lkid = 44 + slot;
		if (mode == DLM_LOCK_CR) {
			KUNIT_EXPECT_EQ(test, flags, DLM_LKF_CONVERT | DLM_LKF_VALBLK);
			if (f->fail_ua_cr && slot == 1) {
				f->fail_ua_cr = false;
				return -DLM_ECANCEL;
			}
			store->slots[slot] = *ua;
		}
		return 0;
	}
	if (mode == DLM_LOCK_CR) {
		KUNIT_EXPECT_EQ(test, f->dlm.local_nodeid, 31U);
		KUNIT_EXPECT_EQ(test, flags, DLM_LKF_CONVERT);
		KUNIT_EXPECT_EQ(test, lksb->lksb.sb_lkid, DLM_UA_PIN_BASE + slot);
		f->ua_pins++;
		return 0;
	}
	KUNIT_EXPECT_EQ(test, mode, DLM_LOCK_PW);
	KUNIT_EXPECT_EQ(test, flags, DLM_LKF_VALBLK);
	KUNIT_EXPECT_EQ(test, slot, f->ua_reads < 2 ? f->ua_reads : f->ua_reads - 2);
	if (++f->ua_reads == 2)
		return -ENOMEM;
	lksb->lksb.sb_lkid = (f->dlm.local_nodeid == 31 ? DLM_UA_PIN_BASE : 44) + slot;
	*ua = store->slots[slot];
	return 0;
}

static void dlm_drop_regs(struct dlm_grant_fixture *f)
{
	struct scst_dev_registrant *reg, *tmp;

	kunit_get_current_test()->priv = f;
	scst_pr_write_lock(&f->dev);
	list_for_each_entry_safe(reg, tmp, &f->dev.dev_registrants_list, dev_registrants_list_entry)
		scst_pr_remove_registrant(&f->dev, reg);
	scst_pr_write_unlock(&f->dev);
	mutex_destroy(&f->dlm.ls_mutex);
	mutex_destroy(&f->dev.dev_pr_mutex);
}

static void dlm_init_reg_pair(struct kunit *test, struct dlm_grant_fixture *sender,
			      struct dlm_grant_fixture *peer, struct dlm_ua_store *store)
{
	static struct lock_class_key receiver_key;

	dlm_grant_init(test, peer, 17, 23);
	dlm_grant_init(test, sender, 23, 17);
	lockdep_set_class(&peer->dlm.ls_mutex, &receiver_key);
	kunit_activate_static_stub(test, scst_dlm_lock_wait, dlm_import_ua_lock);
	dlm_assert_stub(test, scst_dlm_lock_wait, dlm_import_ua_lock);
	sender->store = store;
	peer->store = store;
	peer->shared_lvb = (void *)sender->dlm.lvb;
	sender->receiver = peer;
}

static void scst_dlm_retry_reg_move(struct kunit *test)
{
	struct dlm_grant_fixture *sender = kunit_kzalloc(test, sizeof(*sender), GFP_KERNEL);
	struct dlm_grant_fixture *peer = kunit_kzalloc(test, sizeof(*peer), GFP_KERNEL);
	struct scst_dev_registrant *local, *holder;
	const u8 tid[TID_COMMON_SIZE] = {};
	struct dlm_ua_store store[2] = {};
	struct scst_lksb lock;

	KUNIT_ASSERT_NOT_NULL(test, sender);
	KUNIT_ASSERT_NOT_NULL(test, peer);
	dlm_init_reg_pair(test, sender, peer, store);

	/* Both nodes retain slot zero in CR before the unregister. */
	sender->dev.cl_ops->pr_write_lock(&sender->dev, &lock);
	local = scst_pr_add_registrant(&sender->dev, tid, 0, cpu_to_be64(1), false);
	holder = scst_pr_add_registrant(&sender->dev, tid, 1, cpu_to_be64(2), false);
	if (holder) {
		holder->registered_by_nodeid = 17;
		scst_pr_set_holder(&sender->dev, holder, SCOPE_LU, TYPE_WRITE_EXCLUSIVE);
	}
	sender->dev.cl_ops->pr_write_unlock(&sender->dev, &lock);
	if (!local || !holder || !peer->dev.pr_holder) {
		KUNIT_FAIL(test, "Failed to establish the two registrations");
		goto cleanup;
	}
	KUNIT_EXPECT_FALSE(test, store[0].reg.is_holder);
	KUNIT_EXPECT_EQ(test, peer->dev.pr_holder->dlm_idx, 1);
	KUNIT_EXPECT_EQ(test, peer->nr_grants, 2U);
	KUNIT_EXPECT_EQ(test, peer->released, 0U);

	/* Fail both the new slot request and its first write conversion. */
	sender->fail_reg_nl = true;
	sender->fail_reg_pw = true;
	sender->dev.cl_ops->pr_write_lock(&sender->dev, &lock);
	scst_pr_remove_registrant(&sender->dev, local);
	sender->dev.cl_ops->pr_write_unlock(&sender->dev, &lock);
	KUNIT_EXPECT_FALSE(test, sender->fail_reg_nl);
	KUNIT_EXPECT_FALSE(test, sender->fail_reg_pw);
	KUNIT_EXPECT_EQ(test, sender->reg_publishes, 3U);
	KUNIT_EXPECT_EQ(test, sender->publishes, 2);
	KUNIT_EXPECT_EQ(test, be32_to_cpu(peer->shared_lvb->nr_registrants), 1U);
	KUNIT_EXPECT_TRUE(test, store[0].reg.is_holder);
	KUNIT_EXPECT_FALSE(test, peer->dlm.refresh_pending);
	KUNIT_EXPECT_TRUE(test, list_is_singular(&peer->dev.dev_registrants_list));
	KUNIT_EXPECT_EQ(test, peer->dev.pr_type, TYPE_WRITE_EXCLUSIVE);
	KUNIT_EXPECT_NOT_NULL(test, peer->dev.pr_holder);
	if (peer->dev.pr_holder) {
		KUNIT_EXPECT_EQ(test, peer->dev.pr_holder->dlm_idx, 0);
		KUNIT_EXPECT_EQ(test, be64_to_cpu(peer->dev.pr_holder->key), 2ULL);
		KUNIT_EXPECT_EQ(test, peer->dev.pr_holder->registered_by_nodeid, 17U);
	}
cleanup:
	dlm_drop_regs(sender);
	dlm_drop_regs(peer);
	KUNIT_EXPECT_EQ(test, peer->released, peer->nr_grants);
}

static bool dlm_check_read_reservation(struct kunit *test, struct scst_device *dev,
				       u32 generation, u64 key, u8 type)
{
	struct scst_cmd *cmd = kunit_kzalloc(test, sizeof(*cmd), GFP_KERNEL);
	u8 *buf = kunit_kzalloc(test, 24, GFP_KERNEL);
	struct scatterlist sg;

	if (!cmd || !buf) {
		KUNIT_FAIL(test, "Failed to prepare READ RESERVATION");
		return false;
	}
	sg_init_one(&sg, buf, 24);
	cmd->dev = dev;
	cmd->sg = &sg;
	cmd->sg_cnt = 1;
	cmd->bufflen = 24;
	scst_pr_read_lock(dev);
	scst_pr_read_reservation(cmd, buf, 24);
	scst_pr_read_unlock(dev);
	KUNIT_EXPECT_EQ(test, cmd->resp_data_len, 24);
	KUNIT_EXPECT_EQ(test, get_unaligned_be32(buf), generation);
	KUNIT_EXPECT_EQ(test, get_unaligned_be64(buf + 8), key);
	KUNIT_EXPECT_EQ(test, buf[21], type);
	return true;
}

static struct scst_dev_registrant *dlm_fail_holder_alloc(u32 tid_len, u16 rel_tgt_id,
							 __be64 key, gfp_t gfp_flags)
{
	struct kunit *test = kunit_get_current_test();
	struct dlm_grant_fixture *f = test->priv;

	if (++f->allocations == 1 && f->staged) {
		KUNIT_EXPECT_EQ(test, tid_len, TID_COMMON_SIZE);
		KUNIT_EXPECT_EQ(test, rel_tgt_id, 0);
		KUNIT_EXPECT_EQ(test, be64_to_cpu(key), be64_to_cpu(f->staged->key));
		return f->staged;
	}
	KUNIT_EXPECT_EQ(test, be64_to_cpu(key), 2ULL);
	return NULL;
}

static void dlm_free_staged(const struct scst_dev_registrant *reg)
{
	struct kunit *test = kunit_get_current_test();
	struct dlm_grant_fixture *f = test->priv;

	KUNIT_EXPECT_PTR_EQ(test, reg, f->staged);
	f->staged_freed = reg == f->staged;
	kunit_deactivate_static_stub(test, scst_pr_free_registrant);
	scst_pr_free_registrant(reg);
}

enum dlm_holder_change {
	DLM_NEW_HOLDER,
	DLM_REKEY_HOLDER,
	DLM_REKEY_BOTH,
	DLM_REKEY_READ_ERROR,
};

static void dlm_retry_holder_import(struct kunit *test, enum dlm_holder_change change)
{
	struct dlm_grant_fixture *sender = kunit_kzalloc(test, sizeof(*sender), GFP_KERNEL);
	struct dlm_grant_fixture *peer = kunit_kzalloc(test, sizeof(*peer), GFP_KERNEL);
	struct scst_dev_registrant *holder, *old, *second = NULL, *other = NULL;
	struct dlm_ua_store store[2] = {};
	u8 tid[TID_COMMON_SIZE] = {};
	struct scst_lksb lock;
	bool read_error = change == DLM_REKEY_READ_ERROR;
	bool both = change == DLM_REKEY_BOTH || read_error;
	unsigned int initial = both ? 2 : 1;
	unsigned int count = change == DLM_REKEY_HOLDER ? 1 : 2;
	unsigned int grants = read_error ? 0 : count;

	KUNIT_ASSERT_NOT_NULL(test, sender);
	KUNIT_ASSERT_NOT_NULL(test, peer);
	dlm_init_reg_pair(test, sender, peer, store);

	sender->dev.cl_ops->pr_write_lock(&sender->dev, &lock);
	holder = scst_pr_add_registrant(&sender->dev, tid, 0, cpu_to_be64(1), false);
	if (both) {
		tid[8] = 1;
		second = scst_pr_add_registrant(&sender->dev, tid, 0, cpu_to_be64(4), false);
	}
	sender->dev.pr_generation = 8;
	if (holder)
		scst_pr_set_holder(&sender->dev, holder, SCOPE_LU, TYPE_WRITE_EXCLUSIVE);
	sender->dev.cl_ops->pr_write_unlock(&sender->dev, &lock);
	old = peer->dev.pr_holder;
	if (both) {
		scst_pr_read_lock(&peer->dev);
		other = scst_pr_find_reg(&peer->dev, tid, 0);
		scst_pr_read_unlock(&peer->dev);
	}
	if (!holder || !old || (both && (!second || !other))) {
		KUNIT_FAIL(test, "Failed to establish the original reservation");
		goto cleanup;
	}

	/* Miss the first slot read after the holder changes. */
	peer->fail_reg_pw = true;
	sender->dev.cl_ops->pr_write_lock(&sender->dev, &lock);
	if (both) {
		holder->key = cpu_to_be64(3);
		second->key = cpu_to_be64(2);
		holder = second;
	} else if (change == DLM_REKEY_HOLDER) {
		holder->key = cpu_to_be64(2);
	} else {
		tid[8] = 1;
		holder = scst_pr_add_registrant(&sender->dev, tid, 0, cpu_to_be64(2), false);
	}
	sender->dev.pr_generation++;
	if (holder)
		scst_pr_set_holder(&sender->dev, holder, SCOPE_LU, TYPE_WRITE_EXCLUSIVE);
	sender->dev.cl_ops->pr_write_unlock(&sender->dev, &lock);
	if (!holder) {
		KUNIT_FAIL(test, "Failed to allocate the new holder");
		goto cleanup;
	}
	KUNIT_EXPECT_FALSE(test, peer->fail_reg_pw);
	KUNIT_EXPECT_TRUE(test, peer->dlm.refresh_pending);
	KUNIT_EXPECT_EQ(test, peer->nr_grants, initial);
	if (!dlm_check_read_reservation(test, &peer->dev, 8, 1, TYPE_WRITE_EXCLUSIVE))
		goto cleanup;

	/* Fail either before the first allocation or while allocating the holder. */
	test->priv = peer;
	peer->fail_reg_pw = read_error;
	if (both) {
		peer->staged = scst_pr_alloc_registrant(sizeof(tid), 0, cpu_to_be64(3), GFP_KERNEL);
		if (!peer->staged) {
			KUNIT_FAIL(test, "Failed to prepare the first allocation");
			goto cleanup;
		}
		kunit_activate_static_stub(test, scst_pr_free_registrant, dlm_free_staged);
		if (!kunit_hooks.get_static_stub_address(test, scst_pr_free_registrant)) {
			KUNIT_FAIL(test, "Failed to install the registrant free stub");
			scst_pr_free_registrant(peer->staged);
			goto cleanup;
		}
	}
	kunit_activate_static_stub(test, scst_pr_alloc_registrant, dlm_fail_holder_alloc);
	if (kunit_hooks.get_static_stub_address(test, scst_pr_alloc_registrant)) {
		scst_dlm_refresh_work(&peer->dlm.refresh_work.work);
		kunit_deactivate_static_stub(test, scst_pr_alloc_registrant);
	} else {
		KUNIT_FAIL(test, "Failed to install the registrant allocation stub");
	}
	/* Only the first call to dlm_fail_holder_alloc() transfers ownership. */
	if (both && !peer->allocations) {
		kunit_deactivate_static_stub(test, scst_pr_free_registrant);
		scst_pr_free_registrant(peer->staged);
	}
	KUNIT_EXPECT_FALSE(test, peer->fail_reg_pw);
	KUNIT_EXPECT_EQ(test, peer->allocations, read_error ? 0U : initial);
	KUNIT_EXPECT_TRUE(test, peer->dlm.refresh_pending);
	KUNIT_EXPECT_EQ(test, peer->refreshes, 4);
	KUNIT_EXPECT_EQ(test, peer->nr_grants, initial + grants);
	KUNIT_EXPECT_EQ(test, peer->released, grants);
	KUNIT_EXPECT_EQ(test, peer->reg_publishes, initial);
	KUNIT_EXPECT_EQ(test, peer->publishes, 1);
	if (both) {
		void *stub = kunit_hooks.get_static_stub_address(test, scst_pr_free_registrant);
		struct scst_dev_registrant *reg;

		KUNIT_EXPECT_EQ(test, peer->staged_freed, !read_error);
		KUNIT_EXPECT_NULL(test, stub);
		scst_pr_read_lock(&peer->dev);
		reg = scst_pr_find_reg(&peer->dev, tid, 0);
		KUNIT_EXPECT_PTR_EQ(test, reg, other);
		if (reg)
			KUNIT_EXPECT_EQ(test, be64_to_cpu(reg->key), 4ULL);
		KUNIT_EXPECT_EQ(test, list_count_nodes(&peer->dev.dev_registrants_list), 2U);
		scst_pr_read_unlock(&peer->dev);
	} else {
		KUNIT_EXPECT_TRUE(test, list_is_singular(&peer->dev.dev_registrants_list));
	}
	KUNIT_EXPECT_PTR_EQ(test, peer->dev.pr_holder, old);
	if (peer->dev.pr_holder)
		KUNIT_EXPECT_PTR_EQ(test, peer->dev.pr_holder->lksb.request, &peer->grants[0]);
	if (!dlm_check_read_reservation(test, &peer->dev, 8, 1, TYPE_WRITE_EXCLUSIVE))
		goto cleanup;

	peer->dev.cl_ops->pr_write_lock(&peer->dev, &lock);
	KUNIT_EXPECT_NULL(test, lock.pr_dlm);
	peer->dev.cl_ops->pr_write_unlock(&peer->dev, &lock);
	scst_dlm_refresh_work(&peer->dlm.refresh_work.work);
	KUNIT_EXPECT_FALSE(test, peer->dlm.refresh_pending);
	KUNIT_EXPECT_EQ(test, peer->reg_publishes, initial + count);
	dlm_check_read_reservation(test, &peer->dev, 9, 2, TYPE_WRITE_EXCLUSIVE);
cleanup:
	dlm_drop_regs(sender);
	dlm_drop_regs(peer);
	KUNIT_EXPECT_EQ(test, peer->released, peer->nr_grants);
}

static void scst_dlm_retry_holder_import(struct kunit *test)
{
	dlm_retry_holder_import(test, DLM_NEW_HOLDER);
	dlm_retry_holder_import(test, DLM_REKEY_HOLDER);
	dlm_retry_holder_import(test, DLM_REKEY_BOTH);
	dlm_retry_holder_import(test, DLM_REKEY_READ_ERROR);
}

static void dlm_detach_ua_sender(struct kunit *test, struct dlm_grant_fixture *sender,
				 struct dlm_grant_fixture *peer)
{
	struct scst_dev_registrant *reg;
	struct scst_lksb lock;
	dlm_lockspace_t *ls = sender->dlm.ls;
	unsigned int downgrades = sender->reg_downgrades;

	test->priv = sender;
	sender->detaching = true;
	sender->receiver = peer;
	sender->toggles = 0;
	scst_dlm_lock_for_cleanup(&sender->dlm, &lock);
	if (peer->ua_pins) {
		KUNIT_EXPECT_EQ(test, sender->ua_probes, 2U);
		KUNIT_EXPECT_EQ(test, sender->toggles, 0);
		KUNIT_EXPECT_EQ(test, sender->probes, 0);
	} else {
		KUNIT_EXPECT_EQ(test, sender->ua_probes, 1U);
		KUNIT_EXPECT_EQ(test, sender->probes, 1);
		KUNIT_EXPECT_EQ(test, sender->toggles, 3);
		KUNIT_EXPECT_EQ(test, sender->reg_downgrades, downgrades + 2);
		KUNIT_EXPECT_FALSE(test, peer->dlm.refresh_pending);
	}
	scst_pr_write_lock(&sender->dev);
	list_for_each_entry(reg, &sender->dev.dev_registrants_list, dev_registrants_list_entry)
		sender->dev.cl_ops->pr_rm_reg(&sender->dev, reg);
	scst_pr_write_unlock(&sender->dev);
	sender->dlm.ls = NULL;
	mutex_unlock(&sender->dlm.ls_mutex);
	scst_dlm_remove_lock(ls, &lock, PR_LOCK);
	KUNIT_EXPECT_EQ(test, sender->ua_drops, 2U);
	test->priv = peer;
}

enum dlm_move_slot {
	DLM_KEEP_SLOT,
	DLM_DETACH_SENDER,
	DLM_MOVE_UNREAD,
	DLM_MOVE_IMPORTED,
	DLM_REKEY_ACKED,
	DLM_MOVE_ACKED,
};

static void dlm_retry_ua_import(struct kunit *test, enum dlm_move_slot move)
{
	static struct lock_class_key receiver_key;
	struct dlm_grant_fixture *f = kunit_kzalloc(test, sizeof(*f), GFP_KERNEL);
	struct dlm_grant_fixture *sender = kunit_kzalloc(test, sizeof(*sender), GFP_KERNEL);
	struct dlm_grant_fixture *origin = NULL;
	struct scst_tgt_dev *td = kunit_kzalloc(test, sizeof(*td), GFP_KERNEL);
	struct scst_dev_registrant *reg, *remote, *local;
	static const u8 ascq[] = { 0x04, 0x03, 0x05 };
	bool unread = move == DLM_MOVE_UNREAD || move == DLM_MOVE_IMPORTED;
	bool rekey = move == DLM_REKEY_ACKED || move == DLM_MOVE_ACKED;
	bool compact = unread || move == DLM_MOVE_ACKED;
	unsigned int count = unread ? 3 : 2;
	unsigned int index = unread || rekey ? 1 : 0;
	struct scst_tgt_dev_UA *ua, *tmp;
	u8 tid[TID_COMMON_SIZE] = {};
	struct dlm_ua_store store[2] = {};
	struct scst_lksb lock;
	unsigned int delivered = 0;
	unsigned int published;

	KUNIT_ASSERT_NOT_NULL(test, f);
	KUNIT_ASSERT_NOT_NULL(test, sender);
	KUNIT_ASSERT_NOT_NULL(test, td);
	f->sess.tgt = kunit_kzalloc(test, sizeof(*f->sess.tgt), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, f->sess.tgt);
	f->sess.transport_id = tid;
	dlm_grant_init(test, sender, 23, 17);
	dlm_grant_init(test, f, 17, 23);
	lockdep_set_class(&f->dlm.ls_mutex, &receiver_key);
	kunit_activate_static_stub(test, scst_dlm_lock_wait, dlm_import_ua_lock);
	dlm_assert_stub(test, scst_dlm_lock_wait, dlm_import_ua_lock);
	f->store = store;
	sender->store = store;
	f->shared_lvb = (void *)sender->dlm.lvb;
	sender->ua_slot = index;
	f->ua_slot = index;
	f->expected_reads = count + 2;
	td->dev = &f->dev;
	td->sess = &f->sess;
	spin_lock_init(&td->tgt_dev_lock);
	INIT_LIST_HEAD(&td->UA_list);
	list_add_tail(&td->dev_tgt_dev_list_entry, &f->dev.dev_tgt_dev_list);
	scst_pr_write_lock(&f->dev);
	reg = scst_pr_add_registrant(&f->dev, tid, 0, cpu_to_be64(1), false);
	if (!reg) {
		scst_pr_write_unlock(&f->dev);
		KUNIT_FAIL(test, "Failed to allocate receiver registration");
		goto cleanup;
	}
	if (!index) {
		f->dev.pr_generation = 8;
		scst_pr_set_holder(&f->dev, reg, SCOPE_LU, TYPE_WRITE_EXCLUSIVE);
	}
	scst_pr_write_unlock(&f->dev);
	KUNIT_EXPECT_PTR_EQ(test, td->registrant, reg);

	test->priv = sender;
	scst_pr_write_lock(&sender->dev);
	local = scst_pr_add_registrant(&sender->dev, tid, 1, cpu_to_be64(2), false);
	remote = scst_pr_add_registrant(&sender->dev, tid, 0, cpu_to_be64(1), false);
	scst_pr_write_unlock(&sender->dev);
	if (!remote || !local) {
		KUNIT_FAIL(test, "Failed to allocate sender registration");
		goto cleanup;
	}
	remote->dlm_idx = index;
	remote->registered_by_nodeid = 17;
	remote->lksb.lksb.sb_lkid = 43;
	if (move == DLM_MOVE_IMPORTED)
		local->registered_by_nodeid = 31;
	sender->dev.cl_ops->pr_write_lock(&sender->dev, &lock);
	if (!index || rekey) {
		sender->dev.pr_generation = 9;
		scst_pr_set_holder(&sender->dev, local, SCOPE_LU, TYPE_EXCLUSIVE_ACCESS);
	}
	sender->dev.cl_ops->pr_reg_queue_rem_ua(&sender->dev, remote, UNIT_ATTENTION, 0x2a, 0x04);
	sender->dev.cl_ops->pr_reg_queue_rem_ua(&sender->dev, remote, UNIT_ATTENTION, 0x2a, 0x03);
	sender->dev.cl_ops->pr_write_unlock(&sender->dev, &lock);
	KUNIT_EXPECT_EQ(test, be16_to_cpu(store[index].reg.next_rem_ua_idx), 2);

	/* The second read fails. Do not deliver the prefix or acknowledge either UA. */
	test->priv = f;
	scst_copy_from_dlm_work(&f->dlm.copy_from_dlm_work);
	KUNIT_EXPECT_EQ(test, f->ua_reads, 2U);
	KUNIT_EXPECT_EQ(test, f->nr_grants, 2U);
	KUNIT_EXPECT_EQ(test, f->reg_downgrades, f->nr_grants);
	KUNIT_EXPECT_EQ(test, f->released, 0U);
	KUNIT_EXPECT_NULL(test, f->reg_pw[0]);
	KUNIT_EXPECT_NULL(test, f->reg_pw[1]);
	if (!index && !dlm_check_read_reservation(test, &f->dev, 9, 2, TYPE_EXCLUSIVE_ACCESS))
		goto cleanup;
	KUNIT_EXPECT_TRUE(test, list_empty(&td->UA_list));
	KUNIT_EXPECT_EQ(test, be16_to_cpu(store[index].reg.next_rem_ua_idx), 2);
	KUNIT_EXPECT_EQ(test, f->reg_publishes, 0U);
	KUNIT_EXPECT_EQ(test, f->publishes, 0);
	KUNIT_EXPECT_EQ(test, f->retries, 0);
	KUNIT_EXPECT_TRUE(test, f->dlm.refresh_pending);
	KUNIT_EXPECT_EQ(test, f->refreshes, 1);

	/* Detach before the receiver's delayed retry can run. */
	if (move == DLM_DETACH_SENDER)
		dlm_detach_ua_sender(test, sender, f);

	if (move == DLM_MOVE_IMPORTED) {
		/* A third node imports both registrations, then removes its own. */
		struct dlm_grant_fixture *mover = kunit_kzalloc(test, sizeof(*mover), GFP_KERNEL);

		if (!mover) {
			KUNIT_FAIL(test, "Failed to allocate third node");
			goto cleanup;
		}
		dlm_grant_init(test, mover, 31, 17);
		kunit_activate_static_stub(test, scst_dlm_lock_wait, dlm_import_ua_lock);
		dlm_assert_stub(test, scst_dlm_lock_wait, dlm_import_ua_lock);
		mover->store = store;
		mover->shared_lvb = f->shared_lvb;
		mover->ua_slot = index;
		mover->expected_reads = 4;
		scst_copy_from_dlm_work(&mover->dlm.copy_from_dlm_work);
		KUNIT_EXPECT_TRUE(test, mover->dlm.refresh_pending);
		KUNIT_EXPECT_EQ(test, mover->ua_pins, 0U);
		KUNIT_EXPECT_EQ(test, mover->reg_publishes, 0U);
		scst_dlm_refresh_work(&mover->dlm.refresh_work.work);
		KUNIT_EXPECT_FALSE(test, mover->dlm.refresh_pending);
		KUNIT_EXPECT_EQ(test, mover->ua_pins, 2U);
		KUNIT_EXPECT_EQ(test, be16_to_cpu(store[index].reg.next_rem_ua_idx), 2);
		dlm_detach_ua_sender(test, sender, mover);
		origin = sender;
		sender = mover;
		sender->shared_lvb = NULL;
		f->shared_lvb = (void *)sender->dlm.lvb;
		scst_pr_write_lock(&sender->dev);
		local = scst_pr_find_reg(&sender->dev, tid, 1);
		remote = scst_pr_find_reg(&sender->dev, tid, 0);
		scst_pr_write_unlock(&sender->dev);
		if (!local || !remote) {
			KUNIT_FAIL(test, "Missing imported registration");
			goto cleanup;
		}
	}
	if (unread) {
		/* The next publication must put the unread pair ahead of the new UA. */
		test->priv = sender;
		sender->ua_slot = 0;
		sender->retry_old = true;
		sender->fail_ua_nl = move == DLM_MOVE_UNREAD;
		sender->fail_ua_cr = move == DLM_MOVE_IMPORTED;
		published = sender->reg_publishes;
		sender->dev.cl_ops->pr_write_lock(&sender->dev, &lock);
		scst_pr_remove_registrant(&sender->dev, local);
		sender->dev.cl_ops->pr_reg_queue_rem_ua(&sender->dev, remote, UNIT_ATTENTION,
						       0x2a, 0x05);
		sender->dev.cl_ops->pr_write_unlock(&sender->dev, &lock);
		KUNIT_EXPECT_EQ(test, sender->old_reads, 2U);
		KUNIT_EXPECT_FALSE(test, sender->fail_ua_nl);
		KUNIT_EXPECT_FALSE(test, sender->fail_ua_cr);
		KUNIT_EXPECT_EQ(test, sender->reg_publishes, published + 1);
		KUNIT_EXPECT_TRUE(test, list_empty(&remote->pending_rem_ua_list));
		KUNIT_EXPECT_EQ(test, sender->ua_pins, 0U);
		KUNIT_EXPECT_EQ(test, remote->dlm_idx, 0);
		KUNIT_EXPECT_EQ(test, be16_to_cpu(store[0].reg.next_rem_ua_idx), count);
		index = 0;
		f->ua_slot = 0;
		test->priv = f;
	}
	scst_dlm_refresh_work(&f->dlm.refresh_work.work);
	KUNIT_EXPECT_FALSE(test, f->dlm.refresh_pending);
	KUNIT_EXPECT_EQ(test, f->ua_reads, 2 + count);
	KUNIT_EXPECT_EQ(test, be16_to_cpu(store[index].reg.next_rem_ua_idx), 0);
	KUNIT_EXPECT_EQ(test, f->released, 2U);
	KUNIT_EXPECT_EQ(test, f->reg_publishes, unread ? 1U : 2U);
	KUNIT_EXPECT_EQ(test, f->publishes, 1);
	KUNIT_EXPECT_EQ(test, f->retries, 1);
	list_for_each_entry_safe(ua, tmp, &td->UA_list, UA_list_entry) {
		KUNIT_EXPECT_EQ(test, ua->UA_sense_buffer[2], UNIT_ATTENTION);
		KUNIT_EXPECT_EQ(test, ua->UA_sense_buffer[12], 0x2a);
		KUNIT_EXPECT_LT(test, delivered, count);
		if (delivered < count)
			KUNIT_EXPECT_EQ(test, ua->UA_sense_buffer[13], ascq[delivered]);
		delivered++;
		list_del(&ua->UA_list_entry);
		mempool_free(ua, scst_ua_mempool);
	}
	KUNIT_EXPECT_EQ(test, delivered, count);
	if (move == DLM_DETACH_SENDER) {
		scst_dlm_release_work(&f->dlm.release_work.work);
		KUNIT_EXPECT_FALSE(test, f->dlm.reread_pending);
		KUNIT_EXPECT_TRUE(test, list_empty(&td->UA_list));
		goto cleanup;
	}

	/* Fail to take PR_LOCK after the acknowledgment, then let the sender write first. */
	f->fail_pr_lock = true;
	scst_dlm_release_work(&f->dlm.release_work.work);
	KUNIT_EXPECT_FALSE(test, f->fail_pr_lock);
	KUNIT_EXPECT_TRUE(test, f->dlm.reread_pending);
	KUNIT_EXPECT_EQ(test, f->retries, 2);
	KUNIT_EXPECT_EQ(test, f->toggles, 0);
	test->priv = sender;
	KUNIT_EXPECT_EQ(test, remote->next_rem_ua_idx, count);
	KUNIT_EXPECT_FALSE(test, list_empty(&remote->sent_rem_ua_list));
	published = sender->reg_publishes;
	sender->dev.cl_ops->pr_write_lock(&sender->dev, &lock);
	if (rekey) {
		/* REGISTER AND MOVE changes the destination key before UNREG. */
		KUNIT_EXPECT_EQ(test, be64_to_cpu(store[index].reg.key), 1ULL);
		remote->key = cpu_to_be64(3);
		scst_pr_set_holder(&sender->dev, remote, SCOPE_LU, TYPE_WRITE_EXCLUSIVE);
		sender->dev.pr_generation++;
	}
	if (move == DLM_MOVE_ACKED) {
		sender->ua_slot = 0;
		scst_pr_remove_registrant(&sender->dev, local);
		index = 0;
		f->ua_slot = 0;
	}
	sender->dev.cl_ops->pr_write_unlock(&sender->dev, &lock);
	if (move == DLM_MOVE_ACKED)
		KUNIT_EXPECT_EQ(test, sender->old_reads, 1U);
	KUNIT_EXPECT_EQ(test, sender->reg_publishes, published + (compact ? 1 : 2));
	KUNIT_EXPECT_EQ(test, be64_to_cpu(store[index].reg.key), rekey ? 3ULL : 1ULL);
	KUNIT_EXPECT_EQ(test, be16_to_cpu(store[index].reg.next_rem_ua_idx), 0);
	KUNIT_EXPECT_EQ(test, remote->next_rem_ua_idx, 0);
	KUNIT_EXPECT_TRUE(test, list_empty(&remote->sent_rem_ua_list));

	test->priv = f;
	scst_copy_from_dlm_work(&f->dlm.copy_from_dlm_work);
	if (rekey) {
		KUNIT_EXPECT_NOT_NULL(test, td->registrant);
		KUNIT_EXPECT_PTR_EQ(test, td->registrant, f->dev.pr_holder);
		if (td->registrant)
			KUNIT_EXPECT_EQ(test, be64_to_cpu(td->registrant->key), 3ULL);
	}
	KUNIT_EXPECT_EQ(test, f->ua_reads, 2 + count);
	KUNIT_EXPECT_TRUE(test, list_empty(&td->UA_list));
	scst_dlm_release_work(&f->dlm.release_work.work);
	KUNIT_EXPECT_EQ(test, f->toggles, 3);
	KUNIT_EXPECT_FALSE(test, f->dlm.reread_pending);
	KUNIT_EXPECT_EQ(test, f->retries, 2);

cleanup:
	list_del(&td->dev_tgt_dev_list_entry);
	list_for_each_entry_safe(ua, tmp, &td->UA_list, UA_list_entry) {
		list_del(&ua->UA_list_entry);
		mempool_free(ua, scst_ua_mempool);
	}
	if (origin)
		dlm_drop_regs(origin);
	dlm_drop_regs(sender);
	KUNIT_EXPECT_EQ(test, sender->released, sender->nr_grants);
	dlm_drop_regs(f);
	KUNIT_EXPECT_EQ(test, f->released, f->nr_grants);
}

static void scst_dlm_retry_ua_import(struct kunit *test)
{
	dlm_retry_ua_import(test, DLM_KEEP_SLOT);
	dlm_retry_ua_import(test, DLM_DETACH_SENDER);
	dlm_retry_ua_import(test, DLM_MOVE_UNREAD);
	dlm_retry_ua_import(test, DLM_MOVE_IMPORTED);
	dlm_retry_ua_import(test, DLM_REKEY_ACKED);
	dlm_retry_ua_import(test, DLM_MOVE_ACKED);
}

static void dlm_retry_import(struct kunit *test, bool replacement)
{
	static struct lock_class_key receiver_key;
	struct dlm_grant_fixture *a = kunit_kzalloc(test, sizeof(*a), GFP_KERNEL);
	struct dlm_grant_fixture *b = kunit_kzalloc(test, sizeof(*b), GFP_KERNEL);
	struct scst_lksb lksb;
	struct pr_lvb *lvb;

	KUNIT_ASSERT_NOT_NULL(test, a);
	KUNIT_ASSERT_NOT_NULL(test, b);
	dlm_grant_init(test, a, 17, 23);
	scst_res_lock(&a->dev, &lksb);
	scst_reserve_dev(&a->dev, &a->sess);
	scst_res_unlock(&a->dev, &lksb);

	dlm_grant_init(test, b, 23, 17);
	lvb = (void *)b->dlm.lvb;
	memcpy(lvb, a->dlm.lvb, sizeof(*lvb));
	scst_res_lock(&b->dev, &lksb);
	scst_res_unlock(&b->dev, &lksb);
	dlm_cancel_reset(b);

	/* All three requests succeed on B, but A cannot submit its PW conversion. */
	lockdep_set_class(&a->dlm.ls_mutex, &receiver_key);
	b->receiver = a;
	a->shared_lvb = lvb;
	a->fail_import = true;
	scst_dlm_release_work(&b->dlm.release_work.work);
	dlm_expect_reread(test, b);
	KUNIT_EXPECT_FALSE(test, b->dlm.reread_pending);
	KUNIT_EXPECT_EQ(test, b->dlm.release_nodeid, 0U);
	KUNIT_EXPECT_EQ(test, be32_to_cpu(lvb->reserved_by_nodeid), 0U);
	KUNIT_EXPECT_PTR_EQ(test, a->dev.reserved_by, &a->sess);
	KUNIT_EXPECT_TRUE(test, a->dlm.refresh_pending);
	KUNIT_EXPECT_EQ(test, a->refreshes, 1);

	/* A must not publish the stale holder before the retry. */
	test->priv = a;
	a->dev.cl_ops->pr_write_lock(&a->dev, &lksb);
	a->dev.cl_ops->pr_write_unlock(&a->dev, &lksb);
	KUNIT_EXPECT_NULL(test, lksb.pr_dlm);
	KUNIT_EXPECT_EQ(test, a->publishes, 1);
	a->cancel = true;
	scst_dlm_refresh_work(&a->dlm.refresh_work.work);
	KUNIT_EXPECT_TRUE(test, a->dlm.refresh_pending);
	KUNIT_EXPECT_EQ(test, a->refreshes, 2);
	a->cancel = false;

	if (replacement) {
		lvb->reserved_by_nodeid = cpu_to_be32(23);
		lvb->res_generation = cpu_to_be32(2);
	}
	scst_dlm_refresh_work(&a->dlm.refresh_work.work);
	KUNIT_EXPECT_NULL(test, a->dev.reserved_by);
	KUNIT_EXPECT_EQ(test, a->dlm.reserved_by_nodeid, replacement ? 23U : 0U);
	KUNIT_EXPECT_EQ(test, a->dlm.res_generation, replacement ? 2U : 1U);
	KUNIT_EXPECT_EQ(test, scst_is_not_reservation_holder(&a->dev, &a->sess), replacement);
	KUNIT_EXPECT_FALSE(test, a->dlm.refresh_pending);
	KUNIT_EXPECT_EQ(test, a->refreshes, 2);
	KUNIT_EXPECT_EQ(test, a->unlocks, 3);
	KUNIT_EXPECT_FALSE(test, a->pw);
	mutex_destroy(&a->dlm.ls_mutex);
	mutex_destroy(&a->dev.dev_pr_mutex);
	mutex_destroy(&b->dlm.ls_mutex);
	mutex_destroy(&b->dev.dev_pr_mutex);
}

static void scst_dlm_retry_import(struct kunit *test)
{
	dlm_retry_import(test, false);
	dlm_retry_import(test, true);
}

static void scst_dlm_notified_reset(struct kunit *test)
{
	struct dlm_grant_fixture *f = kunit_kzalloc(test, sizeof(*f), GFP_KERNEL);
	struct pr_lvb *lvb;

	KUNIT_ASSERT_NOT_NULL(test, f);
	dlm_grant_init(test, f, 23, 17);
	lvb = (void *)f->dlm.lvb;
	lvb->reserved_by_nodeid = cpu_to_be32(17);
	lvb->res_generation = cpu_to_be32(29);
	scst_copy_from_dlm_work(&f->dlm.copy_from_dlm_work);
	KUNIT_EXPECT_EQ(test, f->dlm.reserved_by_nodeid, 17U);
	KUNIT_EXPECT_EQ(test, f->dlm.res_generation, 29U);

	/* No successful command has refreshed the generation since the notification. */
	dlm_cancel_reset(f);
	KUNIT_EXPECT_EQ(test, f->retries, 1);
	KUNIT_EXPECT_EQ(test, f->dlm.release_generation, 29U);
	KUNIT_EXPECT_EQ(test, be32_to_cpu(lvb->reserved_by_nodeid), 17U);
	scst_dlm_release_work(&f->dlm.release_work.work);
	KUNIT_EXPECT_EQ(test, be32_to_cpu(lvb->reserved_by_nodeid), 0U);
	KUNIT_EXPECT_FALSE(test, scst_is_not_reservation_holder(&f->dev, &f->sess));
	dlm_expect_reread(test, f);
	mutex_destroy(&f->dlm.ls_mutex);
	mutex_destroy(&f->dev.dev_pr_mutex);
}

static void scst_dlm_remote_reset(struct kunit *test)
{
	struct dlm_grant_fixture *a = kunit_kzalloc(test, sizeof(*a), GFP_KERNEL);
	struct dlm_grant_fixture *b = kunit_kzalloc(test, sizeof(*b), GFP_KERNEL);
	struct scst_lksb lksb;
	struct pr_lvb *lvb;

	KUNIT_ASSERT_NOT_NULL(test, a);
	KUNIT_ASSERT_NOT_NULL(test, b);
	dlm_grant_init(test, a, 17, 23);
	scst_res_lock(&a->dev, &lksb);
	scst_reserve_dev(&a->dev, &a->sess);
	scst_res_unlock(&a->dev, &lksb);

	dlm_grant_init(test, b, 23, 17);
	lvb = (void *)b->dlm.lvb;
	memcpy(lvb, a->dlm.lvb, sizeof(*lvb));
	scst_res_lock(&b->dev, &lksb);
	scst_res_unlock(&b->dev, &lksb);
	dlm_cancel_reset(b);
	KUNIT_EXPECT_TRUE(test, scst_is_not_reservation_holder(&b->dev, &b->sess));
	KUNIT_EXPECT_EQ(test, b->retries, 1);
	KUNIT_EXPECT_EQ(test, be32_to_cpu(lvb->reserved_by_nodeid), 17U);

	/* A releases and reacquires before B can take PR_LOCK. */
	test->priv = a;
	scst_res_lock(&a->dev, &lksb);
	scst_clear_dev_reservation(&a->dev);
	scst_res_unlock(&a->dev, &lksb);
	scst_res_lock(&a->dev, &lksb);
	scst_reserve_dev(&a->dev, &a->sess);
	scst_res_unlock(&a->dev, &lksb);
	test->priv = b;
	memcpy(lvb, a->dlm.lvb, sizeof(*lvb));
	scst_dlm_release_work(&b->dlm.release_work.work);
	KUNIT_EXPECT_EQ(test, be32_to_cpu(lvb->reserved_by_nodeid), 17U);
	KUNIT_EXPECT_TRUE(test, scst_is_not_reservation_holder(&b->dev, &b->sess));

	/* B publishes the second reset but cannot submit pr_pre_17. */
	dlm_cancel_reset(b);
	b->reject_release = true;
	b->fail_toggle = 2;
	scst_dlm_release_work(&b->dlm.release_work.work);
	KUNIT_EXPECT_EQ(test, b->release_attempts, 2U);
	KUNIT_EXPECT_EQ(test, be32_to_cpu(lvb->reserved_by_nodeid), 0U);
	KUNIT_EXPECT_FALSE(test, scst_is_not_reservation_holder(&b->dev, &b->sess));
	dlm_expect_reread(test, b);
	KUNIT_EXPECT_EQ(test, b->retries, 3);
	KUNIT_EXPECT_EQ(test, b->dlm.release_nodeid, 0U);
	KUNIT_EXPECT_TRUE(test, b->dlm.reread_pending);

	/* A still has the old local session when it reserves again. */
	test->priv = a;
	memcpy(a->dlm.lvb, lvb, sizeof(*lvb));
	scst_res_lock(&a->dev, &lksb);
	scst_reserve_dev(&a->dev, &a->sess);
	scst_res_unlock(&a->dev, &lksb);
	test->priv = b;
	memcpy(lvb, a->dlm.lvb, sizeof(*lvb));
	KUNIT_EXPECT_EQ(test, be32_to_cpu(lvb->res_generation), 3U);

	/* B must repeat the handshake without touching A's new reservation. */
	b->toggles = 0;
	scst_dlm_release_work(&b->dlm.release_work.work);
	dlm_expect_reread(test, b);
	KUNIT_EXPECT_FALSE(test, b->dlm.reread_pending);
	KUNIT_EXPECT_EQ(test, b->retries, 3);
	KUNIT_EXPECT_EQ(test, b->downgrades, 3);
	KUNIT_EXPECT_EQ(test, b->publishes, 2);
	KUNIT_EXPECT_EQ(test, be32_to_cpu(lvb->reserved_by_nodeid), 17U);
	KUNIT_EXPECT_EQ(test, be32_to_cpu(lvb->res_generation), 3U);
	mutex_destroy(&a->dlm.ls_mutex);
	mutex_destroy(&b->dlm.ls_mutex);
}

static void scst_dlm_retry_reread_at_cleanup(struct kunit *test)
{
	struct dlm_grant_fixture *f = kunit_kzalloc(test, sizeof(*f), GFP_KERNEL);
	struct scst_lksb lksb;
	struct pr_lvb *lvb;

	KUNIT_ASSERT_NOT_NULL(test, f);
	dlm_grant_init(test, f, 23, 17);
	lvb = (void *)f->dlm.lvb;
	f->dlm.reserved_by_nodeid = 17;
	lvb->reserved_by_nodeid = cpu_to_be32(17);
	dlm_cancel_reset(f);

	/* Lose the first post-update request in the flushed worker. */
	f->fail_toggle = 1;
	scst_dlm_release_work(&f->dlm.release_work.work);
	dlm_expect_reread(test, f);
	KUNIT_EXPECT_EQ(test, f->retries, 2);
	KUNIT_EXPECT_EQ(test, be32_to_cpu(lvb->reserved_by_nodeid), 0U);
	KUNIT_EXPECT_EQ(test, f->dlm.release_nodeid, 0U);
	KUNIT_EXPECT_TRUE(test, f->dlm.reread_pending);

	/* Lose the final post-update request on cleanup's first attempt. */
	f->fail_toggle = 6;
	scst_dlm_lock_for_cleanup(&f->dlm, &lksb);
	KUNIT_EXPECT_TRUE(test, mutex_is_locked(&f->dlm.ls_mutex));
	KUNIT_EXPECT_FALSE(test, f->dlm.reread_pending);
	KUNIT_EXPECT_EQ(test, f->toggles, 9);
	KUNIT_EXPECT_EQ(test, f->unlocks, 2);
	KUNIT_EXPECT_EQ(test, f->downgrades, 1);
	KUNIT_EXPECT_EQ(test, f->publishes, 1);
	KUNIT_EXPECT_EQ(test, f->probes, 0);
	mutex_unlock(&f->dlm.ls_mutex);
	scst_dlm_remove_lock(f->dlm.ls, &lksb, PR_LOCK);
	mutex_destroy(&f->dlm.ls_mutex);
	mutex_destroy(&f->dev.dev_pr_mutex);
}

static int dlm_discover_peer(struct scst_pr_dlm_data *dlm)
{
	struct kunit *test = kunit_get_current_test();
	struct dlm_grant_fixture *f = test->priv;

	KUNIT_EXPECT_PTR_EQ(test, dlm, &f->dlm);
	KUNIT_EXPECT_TRUE(test, mutex_is_locked(&dlm->ls_mutex));
	if (f->fail_scan) {
		f->fail_scan = false;
		return -EIO;
	}
	dlm->nodeid = &f->peer;
	return 0;
}

static void dlm_release_after_join(struct kunit *test, bool cancelled)
{
	struct dlm_grant_fixture *sender = kunit_kzalloc(test, sizeof(*sender), GFP_KERNEL);
	struct dlm_grant_fixture *peer = kunit_kzalloc(test, sizeof(*peer), GFP_KERNEL);
	struct dlm_ua_store store = {};
	struct scst_lksb lock;
	const struct pr_lvb *lvb;

	KUNIT_ASSERT_NOT_NULL(test, sender);
	KUNIT_ASSERT_NOT_NULL(test, peer);
	dlm_init_reg_pair(test, sender, peer, &store);
	sender->dlm.nodeid = &sender->dlm.local_nodeid;
	lvb = peer->shared_lvb;
	scst_res_lock(&sender->dev, &lock);
	scst_reserve_dev(&sender->dev, &sender->sess);
	scst_res_unlock(&sender->dev, &lock);

	/* A cancelled disconnect leaves the old holder visible to a new peer. */
	if (cancelled) {
		sender->cancel = true;
		scst_res_lock(&sender->dev, &lock);
		scst_clear_dev_reservation(&sender->dev);
		scst_res_unlock(&sender->dev, &lock);
		sender->cancel = false;
		KUNIT_EXPECT_NULL(test, sender->dev.reserved_by);
		KUNIT_EXPECT_EQ(test, sender->dlm.release_nodeid, 23U);
	}

	test->priv = peer;
	scst_copy_from_dlm_work(&peer->dlm.copy_from_dlm_work);
	KUNIT_EXPECT_EQ(test, peer->dlm.reserved_by_nodeid, 23U);
	KUNIT_EXPECT_TRUE(test, scst_is_not_reservation_holder(&peer->dev, &peer->sess));
	KUNIT_EXPECT_EQ(test, peer->retries, 0);

	/* Publish the clear, but fail to discover the peer on the first scan. */
	test->priv = sender;
	sender->fail_scan = true;
	kunit_activate_static_stub(test, scst_dlm_update_nodeids, dlm_discover_peer);
	dlm_assert_stub(test, scst_dlm_update_nodeids, dlm_discover_peer);
	if (cancelled) {
		scst_dlm_release_work(&sender->dlm.release_work.work);
	} else {
		scst_res_lock(&sender->dev, &lock);
		scst_clear_dev_reservation(&sender->dev);
		scst_res_unlock(&sender->dev, &lock);
	}
	KUNIT_EXPECT_FALSE(test, sender->fail_scan);
	KUNIT_EXPECT_EQ(test, be32_to_cpu(lvb->reserved_by_nodeid), 0U);
	KUNIT_EXPECT_EQ(test, sender->dlm.release_nodeid, 0U);
	KUNIT_EXPECT_TRUE(test, sender->dlm.reread_pending);
	KUNIT_EXPECT_EQ(test, sender->retries, cancelled ? 2 : 1);
	KUNIT_EXPECT_EQ(test, sender->toggles, 0);
	KUNIT_EXPECT_TRUE(test, scst_is_not_reservation_holder(&peer->dev, &peer->sess));

	/* The notification alone must end the conflict on the peer. */
	scst_dlm_release_work(&sender->dlm.release_work.work);
	dlm_expect_reread(test, sender);
	KUNIT_EXPECT_FALSE(test, sender->dlm.reread_pending);
	KUNIT_EXPECT_EQ(test, sender->publishes, 2);
	KUNIT_EXPECT_EQ(test, sender->downgrades, 2);
	KUNIT_EXPECT_EQ(test, peer->dlm.reserved_by_nodeid, 0U);
	KUNIT_EXPECT_FALSE(test, scst_is_not_reservation_holder(&peer->dev, &peer->sess));
	dlm_drop_regs(sender);
	dlm_drop_regs(peer);
}

static void scst_dlm_release_after_late_join(struct kunit *test)
{
	dlm_release_after_join(test, true);
	dlm_release_after_join(test, false);
}

enum dlm_cleanup_case {
	DLM_VALID_LVB,
	DLM_REPAIR_LVB,
	DLM_REPAIR_REPLACEMENT,
	DLM_REPAIR_LATE_JOIN,
	DLM_LAST_NODE,
	DLM_LAST_NODE_SCAN_FAILED,
};

static void dlm_cleanup_release(struct kunit *test, enum dlm_cleanup_case scenario)
{
	struct dlm_grant_fixture *f = kunit_kzalloc(test, sizeof(*f), GFP_KERNEL);
	bool last = scenario == DLM_LAST_NODE || scenario == DLM_LAST_NODE_SCAN_FAILED;
	bool late = scenario == DLM_REPAIR_LATE_JOIN;
	bool replacement = scenario == DLM_REPAIR_REPLACEMENT;
	struct scst_lksb lksb;
	struct pr_lvb *lvb;

	KUNIT_ASSERT_NOT_NULL(test, f);
	dlm_grant_init(test, f, 23, 17);
	if (late)
		f->dlm.nodeid = &f->dlm.local_nodeid;
	lvb = (void *)f->dlm.lvb;
	scst_res_lock(&f->dev, &lksb);
	scst_reserve_dev(&f->dev, &f->sess);
	scst_res_unlock(&f->dev, &lksb);
	KUNIT_EXPECT_EQ(test, f->toggles, late ? 0 : 2);
	f->toggles = 0;
	f->cancel = true;
	scst_res_lock(&f->dev, &lksb);
	scst_clear_dev_reservation(&f->dev);
	scst_res_unlock(&f->dev, &lksb);
	scst_dlm_release_work(&f->dlm.release_work.work);
	KUNIT_EXPECT_EQ(test, f->retries, 2);
	KUNIT_EXPECT_EQ(test, be32_to_cpu(lvb->reserved_by_nodeid), 23U);

	f->cancel = false;
	f->detaching = true;
	f->invalid = scenario != DLM_VALID_LVB && scenario != DLM_LAST_NODE_SCAN_FAILED;
	f->fail_scan = scenario != DLM_VALID_LVB;
	kunit_activate_static_stub(test, scst_dlm_update_nodeids, dlm_discover_peer);
	dlm_assert_stub(test, scst_dlm_update_nodeids, dlm_discover_peer);
	f->replacement = replacement;
	if (last)
		f->dlm.participants = 0;
	scst_dlm_lock_for_cleanup(&f->dlm, &lksb);
	KUNIT_EXPECT_TRUE(test, mutex_is_locked(&f->dlm.ls_mutex));
	KUNIT_EXPECT_EQ(test, f->probes, late ? 2 : (int)(f->invalid || last));
	if (!last) {
		KUNIT_EXPECT_EQ(test, f->unlocks, 1 + f->probes);
		KUNIT_EXPECT_EQ(test, f->repaired, f->invalid);
		KUNIT_EXPECT_EQ(test, be32_to_cpu(lvb->reserved_by_nodeid), replacement ? 23U : 0U);
		KUNIT_EXPECT_EQ(test, f->dlm.release_nodeid, 0U);
		KUNIT_EXPECT_EQ(test, f->publishes, replacement ? 1 : 2);
		KUNIT_EXPECT_EQ(test, f->toggles, f->invalid && !replacement ? 6 : 3);
	} else {
		KUNIT_EXPECT_EQ(test, f->publishes, f->invalid ? 1 : 2);
		KUNIT_EXPECT_EQ(test, f->toggles, 0);
	}
	mutex_unlock(&f->dlm.ls_mutex);
	scst_dlm_remove_lock(f->dlm.ls, &lksb, PR_LOCK);
	mutex_destroy(&f->dlm.ls_mutex);
	mutex_destroy(&f->dev.dev_pr_mutex);
}

static void scst_dlm_release_at_cleanup(struct kunit *test)
{
	dlm_cleanup_release(test, DLM_VALID_LVB);
	dlm_cleanup_release(test, DLM_REPAIR_LVB);
	dlm_cleanup_release(test, DLM_REPAIR_REPLACEMENT);
	dlm_cleanup_release(test, DLM_REPAIR_LATE_JOIN);
	dlm_cleanup_release(test, DLM_LAST_NODE);
	dlm_cleanup_release(test, DLM_LAST_NODE_SCAN_FAILED);
}

static void dlm_detach_peer(dlm_lockspace_t *ls, struct scst_lksb *lksb, const char *name)
{
	struct kunit *test = kunit_get_current_test();
	struct dlm_grant_fixture *f = test->priv;
	struct dlm_grant_fixture *peer = f->departing;
	struct scst_lksb peer_lock;

	dlm_grant_unlock(ls, lksb, name);
	if (!peer || !name || strcmp(name, PR_LOCK))
		return;

	/* The peer can now take PR_LOCK and detach before the retry. */
	KUNIT_EXPECT_NE(test, f->dlm.release_nodeid, 0U);
	test->priv = peer;
	scst_dlm_lock_for_cleanup(&peer->dlm, &peer_lock);
	ls = peer->dlm.ls;
	peer->dlm.ls = NULL;
	mutex_unlock(&peer->dlm.ls_mutex);
	dlm_grant_unlock(ls, &peer_lock, PR_LOCK);
	test->priv = f;
	f->departing = NULL;
	f->dlm.participants = 0;
}

static void dlm_note_update(struct work_struct *work)
{
	struct dlm_grant_fixture *f = container_of(work, struct dlm_grant_fixture,
						   dlm.lvb_upd_work);

	f->repaired = true;
}

static void scst_dlm_peer_detach_during_cleanup(struct kunit *test)
{
	struct dlm_grant_fixture *a = kunit_kzalloc(test, sizeof(*a), GFP_KERNEL);
	struct dlm_grant_fixture *b = kunit_kzalloc(test, sizeof(*b), GFP_KERNEL);
	struct scst_lksb lksb;

	KUNIT_ASSERT_NOT_NULL(test, a);
	KUNIT_ASSERT_NOT_NULL(test, b);
	dlm_grant_init(test, a, 23, 17);

	/* A must drop PW without publishing, even if the first downgrade fails. */
	a->invalid = true;
	a->reject_cr = true;
	INIT_WORK(&a->dlm.lvb_upd_work, dlm_note_update);
	a->dlm.upd_wq = alloc_ordered_workqueue("scst_test_update", 0);
	KUNIT_ASSERT_NOT_NULL(test, a->dlm.upd_wq);
	scst_copy_from_dlm_work(&a->dlm.copy_from_dlm_work);
	destroy_workqueue(a->dlm.upd_wq);
	KUNIT_EXPECT_TRUE(test, a->repaired);
	KUNIT_EXPECT_EQ(test, a->downgrades, 1);
	KUNIT_EXPECT_EQ(test, a->publishes, 0);
	KUNIT_EXPECT_FALSE(test, a->pw);

	/* B loses its first PW conversion. Only B remains for the invalid LVB probe. */
	dlm_grant_init(test, b, 17, 23);
	kunit_activate_static_stub(test, scst_dlm_remove_lock, dlm_detach_peer);
	dlm_assert_stub(test, scst_dlm_remove_lock, dlm_detach_peer);
	b->dlm.release_nodeid = 23;
	b->cancel_pw = true;
	b->departing = a;
	b->invalid = true;
	scst_dlm_lock_for_cleanup(&b->dlm, &lksb);
	KUNIT_EXPECT_TRUE(test, mutex_is_locked(&b->dlm.ls_mutex));
	KUNIT_EXPECT_NULL(test, a->dlm.ls);
	KUNIT_EXPECT_EQ(test, a->unlocks, 1);
	KUNIT_EXPECT_EQ(test, b->unlocks, 1);
	KUNIT_EXPECT_EQ(test, lksb.lksb.sb_lkid, 42U);
	KUNIT_EXPECT_EQ(test, b->probes, 1);
	KUNIT_EXPECT_EQ(test, b->publishes, 0);
	KUNIT_EXPECT_EQ(test, b->toggles, 0);
	mutex_unlock(&b->dlm.ls_mutex);
	scst_dlm_remove_lock(b->dlm.ls, &lksb, PR_LOCK);
	mutex_destroy(&a->dlm.ls_mutex);
	mutex_destroy(&a->dev.dev_pr_mutex);
	mutex_destroy(&b->dlm.ls_mutex);
	mutex_destroy(&b->dev.dev_pr_mutex);
}

static void dlm_cmd_done(struct scst_cmd *cmd, int next_state, enum scst_exec_context context)
{
	struct dlm_grant_fixture *f = kunit_get_current_test()->priv;

	f->done++;
}

static bool dlm_init_pr_cmd(struct kunit *test, struct dlm_grant_fixture *f, struct scst_cmd *cmd,
			    struct scatterlist *sg, u8 *buf, unsigned int len, u8 *tid, u8 action)
{
	cmd->tgt = kunit_kzalloc(test, sizeof(*cmd->tgt), GFP_KERNEL);
	cmd->tgt_dev = kunit_kzalloc(test, sizeof(*cmd->tgt_dev), GFP_KERNEL);
	cmd->devt = kunit_kzalloc(test, sizeof(*cmd->devt), GFP_KERNEL);
	cmd->sess = kunit_kzalloc(test, sizeof(*cmd->sess), GFP_KERNEL);
	if (!cmd->tgt || !cmd->tgt_dev || !cmd->devt || !cmd->sess)
		return false;
	cmd->sess->tgt = cmd->tgt;
	cmd->sess->transport_id = tid;
	cmd->tgt_dev->sess = cmd->sess;
	cmd->tgt_dev->dev = &f->dev;
	cmd->cdb = cmd->cdb_buf;
	cmd->cdb[0] = PERSISTENT_RESERVE_OUT;
	cmd->cdb[1] = action;
	cmd->dev = &f->dev;
	cmd->scst_cmd_done = dlm_cmd_done;
	sg_init_one(sg, buf, len);
	cmd->sg = sg;
	cmd->sg_cnt = 1;
	cmd->bufflen = len;
	cmd->data_direction = SCST_DATA_WRITE;
	return true;
}

static void dlm_check_tid_key(struct kunit *test, struct scst_device *dev, const u8 *tid)
{
	struct scst_dev_registrant *reg;

	scst_pr_read_lock(dev);
	KUNIT_EXPECT_EQ(test, dev->pr_generation, 1U);
	KUNIT_EXPECT_TRUE(test, list_is_singular(&dev->dev_registrants_list));
	reg = scst_pr_find_reg(dev, tid, 0);
	KUNIT_EXPECT_NOT_NULL(test, reg);
	if (reg)
		KUNIT_EXPECT_EQ(test, be64_to_cpu(reg->key), 1ULL);
	scst_pr_read_unlock(dev);
}

static void scst_dlm_tid_limit(struct kunit *test)
{
	const unsigned int slot = sizeof_field(struct pr_reg_lvb, tid);
	const unsigned int size = 28 + 2 * slot;
	struct dlm_grant_fixture *sender = kunit_kzalloc(test, sizeof(*sender), GFP_KERNEL);
	struct dlm_grant_fixture *peer = kunit_kzalloc(test, sizeof(*peer), GFP_KERNEL);
	struct scst_device *local = kunit_kzalloc(test, sizeof(*local), GFP_KERNEL);
	struct scst_cmd *cmd = kunit_kcalloc(test, 3, sizeof(*cmd), GFP_KERNEL);
	u8 *buf = kunit_kzalloc(test, size, GFP_KERNEL);
	u8 *sense = kunit_kzalloc(test, SCST_SENSE_BUFFERSIZE, GFP_KERNEL);
	struct dlm_ua_store store[2] = {};
	struct scst_dev_registrant *reg;
	struct scatterlist sg;
	u8 issuer[TID_COMMON_SIZE] = {};
	u8 tid[232] = {};
	u8 *wildcard;
	int i;

	KUNIT_ASSERT_NOT_NULL(test, sender);
	KUNIT_ASSERT_NOT_NULL(test, peer);
	KUNIT_ASSERT_NOT_NULL(test, local);
	KUNIT_ASSERT_NOT_NULL(test, cmd);
	KUNIT_ASSERT_NOT_NULL(test, buf);
	KUNIT_ASSERT_NOT_NULL(test, sense);
	dlm_init_reg_pair(test, sender, peer, store);
	tid[0] = 0x40 | SCSI_TRANSPORTID_PROTOCOLID_ISCSI;
	for (i = 0; i < 2; i++) {
		unsigned int len = i ? 220 : 216;

		/* The name, ISID, NUL and padding follow the four-byte header. */
		memset(tid + 4, 'a', len);
		memcpy(tid + 4 + len, ",i,0x1", 7);
		put_unaligned_be16(ALIGN(len + 7, 4), tid + 2);
		if (!dlm_init_pr_cmd(test, sender, &cmd[i], &sg, buf, 24, tid, PR_REGISTER)) {
			KUNIT_FAIL(test, "Failed to prepare REGISTER");
			goto cleanup;
		}
		cmd[i].sense = sense;
		cmd[i].sense_buflen = SCST_SENSE_BUFFERSIZE;
		buf[15] = i + 1;
		KUNIT_EXPECT_EQ(test, scst_persistent_reserve_out_local(&cmd[i]),
				SCST_EXEC_COMPLETED);
		KUNIT_EXPECT_EQ(test, cmd[i].status,
				i ? SAM_STAT_CHECK_CONDITION : SAM_STAT_GOOD);
		KUNIT_EXPECT_FALSE(test, peer->dlm.refresh_pending);
		dlm_check_tid_key(test, &sender->dev, store[0].reg.tid);
		dlm_check_tid_key(test, &peer->dev, store[0].reg.tid);
		KUNIT_EXPECT_EQ(test, be64_to_cpu(store[0].reg.key), 1ULL);
		if (!i)
			KUNIT_EXPECT_MEMEQ(test, store[0].reg.tid, tid, sizeof(store[0].reg.tid));
	}
	KUNIT_EXPECT_EQ(test, sense[12], 0x55);
	KUNIT_EXPECT_EQ(test, sense[13], 0x04);

	/*
	 * SPEC_I_PT changes the first key before expanding the wildcard.
	 * The 220-byte name fits, but the connected port also has an ISID.
	 */
	if (!dlm_init_pr_cmd(test, sender, &cmd[2], &sg, buf, size, issuer, PR_REGISTER)) {
		KUNIT_FAIL(test, "Failed to prepare SPEC_I_PT REGISTER");
		goto cleanup;
	}
	memset(sense, 0, SCST_SENSE_BUFFERSIZE);
	cmd[2].sense = sense;
	cmd[2].sense_buflen = SCST_SENSE_BUFFERSIZE;
	buf[15] = 3;
	buf[20] = BIT(3);
	put_unaligned_be32(2 * slot, buf + 24);
	memcpy(buf + 28, store[0].reg.tid, slot);
	wildcard = buf + 28 + slot;
	wildcard[0] = SCSI_TRANSPORTID_PROTOCOLID_ISCSI;
	put_unaligned_be16(slot - 4, wildcard + 2);
	memcpy(wildcard + 4, tid + 4, 220);
	list_add_tail(&cmd[1].tgt_dev->dev_tgt_dev_list_entry, &sender->dev.dev_tgt_dev_list);
	KUNIT_EXPECT_EQ(test, scst_persistent_reserve_out_local(&cmd[2]), SCST_EXEC_COMPLETED);
	list_del(&cmd[1].tgt_dev->dev_tgt_dev_list_entry);
	KUNIT_EXPECT_EQ(test, cmd[2].status, SAM_STAT_CHECK_CONDITION);
	KUNIT_EXPECT_EQ(test, sense[12], 0x55);
	KUNIT_EXPECT_EQ(test, sense[13], 0x04);
	KUNIT_EXPECT_EQ(test, sender->reg_publishes, 3U);
	KUNIT_EXPECT_EQ(test, peer->nr_grants, 3U);
	KUNIT_EXPECT_FALSE(test, peer->dlm.refresh_pending);
	KUNIT_EXPECT_EQ(test, be32_to_cpu(peer->shared_lvb->pr_generation), 1U);
	KUNIT_EXPECT_EQ(test, be64_to_cpu(store[0].reg.key), 1ULL);
	dlm_check_tid_key(test, &sender->dev, buf + 28);
	dlm_check_tid_key(test, &peer->dev, buf + 28);

	/* A local table may contain the long ID but cannot seed a lockspace. */
	scst_pr_init(local);
	INIT_LIST_HEAD(&local->dev_tgt_dev_list);
	spin_lock_init(&local->dev_lock);
	scst_pr_write_lock(local);
	reg = scst_pr_add_registrant(local, tid, 0, cpu_to_be64(2), false);
	scst_pr_write_unlock(local);
	KUNIT_EXPECT_NOT_NULL(test, reg);
	KUNIT_EXPECT_EQ(test, scst_pr_set_cluster_mode(local, true, "test"), -E2BIG);
	KUNIT_EXPECT_NULL(test, local->pr_dlm);
	KUNIT_EXPECT_PTR_EQ(test, local->cl_ops, &scst_no_dlm_cl_ops);
	KUNIT_EXPECT_TRUE(test, list_is_singular(&local->dev_registrants_list));
	scst_pr_clear_dev(local);
	mutex_destroy(&local->dev_pr_mutex);
cleanup:
	dlm_drop_regs(sender);
	dlm_drop_regs(peer);
}

static struct scst_dev_registrant *dlm_check_connection(struct kunit *test, struct scst_cmd *cmd)
{
	struct scst_dev_registrant *reg;

	scst_pr_read_lock(cmd->dev);
	reg = scst_pr_find_reg(cmd->dev, cmd->sess->transport_id, 0);
	KUNIT_EXPECT_NOT_NULL(test, reg);
	KUNIT_EXPECT_PTR_EQ(test, cmd->tgt_dev->registrant, reg);
	if (reg)
		KUNIT_EXPECT_PTR_EQ(test, reg->tgt_dev, cmd->tgt_dev);
	scst_pr_read_unlock(cmd->dev);
	return reg;
}

static void dlm_reserve_between_retries(struct kunit *test, struct dlm_grant_fixture *sender,
					struct scst_cmd *cmd)
{
	struct dlm_grant_fixture *peer = sender->receiver;

	/* Without pr_pre_17 the final post request cannot trigger an import. */
	sender->toggles = 0;
	sender->fail_toggle = 2;
	scst_dlm_release_work(&sender->dlm.release_work.work);
	dlm_expect_reread(test, sender);
	KUNIT_EXPECT_EQ(test, sender->fail_toggle, 0);
	KUNIT_EXPECT_EQ(test, sender->downgrades, 1);
	KUNIT_EXPECT_EQ(test, sender->reg_publishes, 1U);
	KUNIT_EXPECT_EQ(test, sender->retries, 2);
	KUNIT_EXPECT_TRUE(test, sender->dlm.ua_pending);
	KUNIT_EXPECT_FALSE(test, peer->dlm.refresh_pending);
	KUNIT_EXPECT_EQ(test, peer->nr_grants, 1U);
	KUNIT_EXPECT_EQ(test, be16_to_cpu(peer->store->reg.next_rem_ua_idx), 0);

	/* The peer can write its cached zero count before the next retry. */
	test->priv = peer;
	peer->shared_lvb = NULL;
	KUNIT_EXPECT_EQ(test, scst_persistent_reserve_out_local(cmd), SCST_EXEC_COMPLETED);
	KUNIT_EXPECT_EQ(test, cmd->status, SAM_STAT_GOOD);
	KUNIT_EXPECT_TRUE(test, peer->store->reg.is_holder);
	memcpy(sender->dlm.lvb, peer->dlm.lvb, sizeof(struct pr_lvb));
	peer->shared_lvb = (void *)sender->dlm.lvb;

	test->priv = sender;
	sender->toggles = 0;
	scst_dlm_release_work(&sender->dlm.release_work.work);
	dlm_expect_reread(test, sender);
	KUNIT_EXPECT_FALSE(test, sender->dlm.ua_pending);
	KUNIT_EXPECT_FALSE(test, sender->dlm.reread_pending);
	KUNIT_EXPECT_EQ(test, sender->reg_publishes, 2U);
	KUNIT_EXPECT_TRUE(test, peer->store->reg.is_holder);
	KUNIT_EXPECT_PTR_EQ(test, peer->dev.pr_holder, cmd->tgt_dev->registrant);
	KUNIT_EXPECT_TRUE(test, list_is_singular(&cmd->tgt_dev->UA_list));
}

enum dlm_handoff_case {
	DLM_FAILED_REG_READ,
	DLM_FAILED_UA_SEND,
	DLM_FAILED_UA_PREPARE,
	DLM_REKEY_BEFORE_RETRY,
};

static void dlm_retry_handoff(struct kunit *test, enum dlm_handoff_case failure)
{
	static struct lock_class_key receiver_key;
	struct dlm_grant_fixture *sender = kunit_kzalloc(test, sizeof(*sender), GFP_KERNEL);
	struct dlm_grant_fixture *peer = kunit_kzalloc(test, sizeof(*peer), GFP_KERNEL);
	struct scst_cmd *cmd = kunit_kzalloc(test, sizeof(*cmd), GFP_KERNEL);
	u8 *buf = kunit_kzalloc(test, 24, GFP_KERNEL);
	struct scst_dev_registrant *reg, *remote;
	struct scst_tgt_dev_UA *ua, *tmp;
	u8 tid[TID_COMMON_SIZE] = {};
	struct dlm_ua_store store = {};
	struct scst_lksb lock;
	struct scatterlist sg;
	unsigned int delivered = 0;
	bool send_ua = failure != DLM_FAILED_REG_READ;

	KUNIT_ASSERT_NOT_NULL(test, sender);
	KUNIT_ASSERT_NOT_NULL(test, peer);
	KUNIT_ASSERT_NOT_NULL(test, cmd);
	KUNIT_ASSERT_NOT_NULL(test, buf);
	KUNIT_ASSERT_TRUE(test, dlm_init_pr_cmd(test, peer, cmd, &sg, buf, 24, tid, PR_RESERVE));
	dlm_grant_init(test, peer, 17, 23);
	dlm_grant_init(test, sender, 23, 17);
	lockdep_set_class(&peer->dlm.ls_mutex, &receiver_key);
	kunit_activate_static_stub(test, scst_dlm_lock_wait, dlm_import_ua_lock);
	dlm_assert_stub(test, scst_dlm_lock_wait, dlm_import_ua_lock);
	sender->store = &store;
	peer->store = &store;
	peer->shared_lvb = (void *)sender->dlm.lvb;
	sender->receiver = peer;
	cmd->cdb[2] = TYPE_WRITE_EXCLUSIVE;
	buf[7] = 1;
	spin_lock_init(&cmd->tgt_dev->tgt_dev_lock);
	INIT_LIST_HEAD(&cmd->tgt_dev->UA_list);
	list_add_tail(&cmd->tgt_dev->dev_tgt_dev_list_entry, &peer->dev.dev_tgt_dev_list);

	/* Lose either the peer's first slot request or our first UA request. */
	peer->fail_reg_pw = !send_ua;
	sender->fail_ua_nl = send_ua;
	sender->dev.cl_ops->pr_write_lock(&sender->dev, &lock);
	remote = scst_pr_add_registrant(&sender->dev, tid, 0, cpu_to_be64(1), false);
	if (remote) {
		remote->registered_by_nodeid = 17;
		if (send_ua)
			sender->dev.cl_ops->pr_reg_queue_rem_ua(&sender->dev, remote,
							       UNIT_ATTENTION, 0x2a, 0x04);
	}
	sender->dev.cl_ops->pr_write_unlock(&sender->dev, &lock);
	if (!remote) {
		KUNIT_FAIL(test, "Failed to allocate sender registration");
		goto cleanup;
	}
	KUNIT_EXPECT_FALSE(test, peer->fail_reg_pw);
	KUNIT_EXPECT_FALSE(test, sender->fail_ua_nl);
	KUNIT_EXPECT_EQ(test, be16_to_cpu(store.reg.next_rem_ua_idx), 0);
	KUNIT_EXPECT_EQ(test, peer->dlm.refresh_pending, !send_ua);
	KUNIT_EXPECT_EQ(test, peer->nr_grants, send_ua ? 1U : 0U);
	KUNIT_EXPECT_EQ(test, sender->dlm.ua_pending, send_ua);
	if (send_ua) {
		reg = dlm_check_connection(test, cmd);
		if (!reg || !cmd->tgt_dev->registrant)
			goto cleanup;
		peer->expected_reads = 1;
		KUNIT_EXPECT_EQ(test, sender->retries, 1);
	} else {
		KUNIT_EXPECT_NULL(test, cmd->tgt_dev->registrant);
	}
	if (failure == DLM_FAILED_UA_PREPARE) {
		dlm_reserve_between_retries(test, sender, cmd);
	} else if (failure == DLM_REKEY_BEFORE_RETRY) {
		/* The receiver changes its key before the first UA retry. */
		test->priv = peer;
		peer->shared_lvb = NULL;
		peer->dev.cl_ops->pr_write_lock(&peer->dev, &lock);
		buf[15] = 2;
		scst_pr_register(cmd, buf, 24);
		peer->dev.cl_ops->pr_write_unlock(&peer->dev, &lock);
		KUNIT_EXPECT_EQ(test, cmd->status, SAM_STAT_GOOD);
		KUNIT_EXPECT_EQ(test, be64_to_cpu(store.reg.key), 2ULL);
		buf[7] = 2;
		buf[15] = 0;

		/* Import the replacement record, then retry without another PR OUT. */
		test->priv = sender;
		sender->receiver = NULL;
		sender->shared_lvb = (void *)peer->dlm.lvb;
		scst_copy_from_dlm_work(&sender->dlm.copy_from_dlm_work);
		sender->shared_lvb = NULL;
		sender->receiver = peer;
		peer->shared_lvb = (void *)sender->dlm.lvb;
		scst_pr_read_lock(&sender->dev);
		remote = scst_pr_find_reg(&sender->dev, tid, 0);
		scst_pr_read_unlock(&sender->dev);
		if (!remote) {
			KUNIT_FAIL(test, "Missing rekeyed registration");
			goto cleanup;
		}
		KUNIT_EXPECT_EQ(test, be64_to_cpu(remote->key), 2ULL);
		KUNIT_EXPECT_TRUE(test, list_is_singular(&remote->pending_rem_ua_list));
		KUNIT_EXPECT_TRUE(test, sender->dlm.ua_pending);
	} else if (send_ua) {
		/* Cleanup flushes the worker, but PR_LOCK can still fail. */
		sender->fail_pr_lock = true;
		scst_dlm_release_work(&sender->dlm.release_work.work);
		KUNIT_EXPECT_EQ(test, sender->retries, 2);
		KUNIT_EXPECT_TRUE(test, sender->dlm.ua_pending);
	}

	sender->detaching = true;
	sender->toggles = 0;
	scst_dlm_lock_for_cleanup(&sender->dlm, &lock);
	KUNIT_EXPECT_EQ(test, sender->reg_probes, send_ua ? 1U : 2U);
	KUNIT_EXPECT_EQ(test, sender->probes, send_ua ? 0 : 1);
	KUNIT_EXPECT_EQ(test, sender->toggles, failure == DLM_FAILED_UA_PREPARE ? 0 : 3);
	KUNIT_EXPECT_FALSE(test, sender->dlm.ua_pending);
	KUNIT_EXPECT_TRUE(test, list_empty(&remote->pending_rem_ua_list));
	scst_pr_write_lock(&sender->dev);
	sender->dev.cl_ops->pr_rm_reg(&sender->dev, remote);
	scst_pr_write_unlock(&sender->dev);
	mutex_unlock(&sender->dlm.ls_mutex);
	scst_dlm_remove_lock(sender->dlm.ls, &lock, PR_LOCK);
	sender->dlm.ls = NULL;

	test->priv = peer;
	scst_dlm_refresh_work(&peer->dlm.refresh_work.work);
	KUNIT_EXPECT_FALSE(test, peer->dlm.refresh_pending);
	KUNIT_EXPECT_EQ(test, be64_to_cpu(store.reg.key), (u64)buf[7]);
	KUNIT_EXPECT_EQ(test, be16_to_cpu(store.reg.next_rem_ua_idx), 0);
	KUNIT_EXPECT_EQ(test, peer->ua_reads, send_ua ? 1U : 0U);
	list_for_each_entry_safe(ua, tmp, &cmd->tgt_dev->UA_list, UA_list_entry) {
		KUNIT_EXPECT_EQ(test, ua->UA_sense_buffer[2], UNIT_ATTENTION);
		KUNIT_EXPECT_EQ(test, ua->UA_sense_buffer[12], 0x2a);
		KUNIT_EXPECT_EQ(test, ua->UA_sense_buffer[13], 0x04);
		delivered++;
		list_del(&ua->UA_list_entry);
		mempool_free(ua, scst_ua_mempool);
	}
	KUNIT_EXPECT_EQ(test, delivered, send_ua ? 1U : 0U);
	if (failure == DLM_FAILED_UA_PREPARE)
		goto cleanup;

	/* The surviving node can use the imported key for PR OUT. */
	reg = dlm_check_connection(test, cmd);
	peer->shared_lvb = NULL;
	peer->dlm.participants = 0;
	KUNIT_EXPECT_EQ(test, scst_persistent_reserve_out_local(cmd), SCST_EXEC_COMPLETED);
	KUNIT_EXPECT_EQ(test, cmd->status, SAM_STAT_GOOD);
	KUNIT_EXPECT_PTR_EQ(test, peer->dev.pr_holder, reg);
	KUNIT_EXPECT_TRUE(test, store.reg.is_holder);
cleanup:
	list_del(&cmd->tgt_dev->dev_tgt_dev_list_entry);
	dlm_drop_regs(sender);
	dlm_drop_regs(peer);
	KUNIT_EXPECT_EQ(test, sender->released, sender->nr_grants);
	KUNIT_EXPECT_EQ(test, peer->released, peer->nr_grants);
}

static void scst_dlm_handoff_at_cleanup(struct kunit *test)
{
	dlm_retry_handoff(test, DLM_FAILED_REG_READ);
	dlm_retry_handoff(test, DLM_FAILED_UA_SEND);
	dlm_retry_handoff(test, DLM_FAILED_UA_PREPARE);
	dlm_retry_handoff(test, DLM_REKEY_BEFORE_RETRY);
}

static void scst_dlm_handoff_after_late_join(struct kunit *test)
{
	struct dlm_grant_fixture *sender = kunit_kzalloc(test, sizeof(*sender), GFP_KERNEL);
	struct dlm_grant_fixture *peer = kunit_kzalloc(test, sizeof(*peer), GFP_KERNEL);
	const u8 tid[TID_COMMON_SIZE] = {};
	struct scst_dev_registrant *reg;
	struct dlm_ua_store store = {};
	struct scst_lksb lock;

	KUNIT_ASSERT_NOT_NULL(test, sender);
	KUNIT_ASSERT_NOT_NULL(test, peer);
	dlm_init_reg_pair(test, sender, peer, &store);

	/* The peer reads the empty table after the sender's initial scan. */
	sender->dlm.nodeid = &sender->dlm.local_nodeid;
	test->priv = peer;
	scst_copy_from_dlm_work(&peer->dlm.copy_from_dlm_work);
	KUNIT_EXPECT_FALSE(test, peer->dlm.refresh_pending);
	KUNIT_EXPECT_EQ(test, peer->retries, 0);

	test->priv = sender;
	sender->dev.cl_ops->pr_write_lock(&sender->dev, &lock);
	reg = scst_pr_add_registrant(&sender->dev, tid, 0, cpu_to_be64(1), false);
	sender->dev.cl_ops->pr_write_unlock(&sender->dev, &lock);
	if (!reg) {
		KUNIT_FAIL(test, "Failed to allocate sender registration");
		goto cleanup;
	}
	KUNIT_EXPECT_EQ(test, sender->toggles, 0);
	KUNIT_EXPECT_EQ(test, peer->refreshes, 0);
	KUNIT_EXPECT_TRUE(test, list_empty(&peer->dev.dev_registrants_list));

	sender->detaching = true;
	sender->fail_scan = true;
	kunit_activate_static_stub(test, scst_dlm_update_nodeids, dlm_discover_peer);
	dlm_assert_stub(test, scst_dlm_update_nodeids, dlm_discover_peer);
	scst_dlm_lock_for_cleanup(&sender->dlm, &lock);
	KUNIT_EXPECT_EQ(test, sender->probes, 2);
	KUNIT_EXPECT_EQ(test, sender->reg_probes, 3U);
	KUNIT_EXPECT_EQ(test, sender->toggles, 3);
	KUNIT_EXPECT_TRUE(test, dlm_peer_holds_reg(peer, 0));
	scst_pr_write_lock(&sender->dev);
	sender->dev.cl_ops->pr_rm_reg(&sender->dev, reg);
	scst_pr_write_unlock(&sender->dev);
	mutex_unlock(&sender->dlm.ls_mutex);
	scst_dlm_remove_lock(sender->dlm.ls, &lock, PR_LOCK);

	KUNIT_EXPECT_EQ(test, be64_to_cpu(store.reg.key), 1ULL);
	scst_pr_read_lock(&peer->dev);
	reg = scst_pr_find_reg(&peer->dev, tid, 0);
	KUNIT_EXPECT_NOT_NULL(test, reg);
	if (reg)
		KUNIT_EXPECT_EQ(test, be64_to_cpu(reg->key), 1ULL);
	scst_pr_read_unlock(&peer->dev);
cleanup:
	dlm_drop_regs(sender);
	dlm_drop_regs(peer);
	KUNIT_EXPECT_EQ(test, peer->released, peer->nr_grants);
}

static void scst_dlm_detach_after_missed_unregister(struct kunit *test)
{
	struct dlm_grant_fixture *sender = kunit_kzalloc(test, sizeof(*sender), GFP_KERNEL);
	struct dlm_grant_fixture *peer = kunit_kzalloc(test, sizeof(*peer), GFP_KERNEL);
	struct scst_cmd *cmd = kunit_kzalloc(test, sizeof(*cmd), GFP_KERNEL);
	u8 *buf = kunit_kzalloc(test, 24, GFP_KERNEL);
	u8 tid[TID_COMMON_SIZE] = {};
	struct dlm_ua_store store = {};
	struct scst_lksb lock;
	struct scatterlist sg;

	KUNIT_ASSERT_NOT_NULL(test, sender);
	KUNIT_ASSERT_NOT_NULL(test, peer);
	KUNIT_ASSERT_NOT_NULL(test, cmd);
	KUNIT_ASSERT_NOT_NULL(test, buf);
	KUNIT_ASSERT_TRUE(test, dlm_init_pr_cmd(test, sender, cmd, &sg, buf, 24, tid, PR_REGISTER));
	dlm_init_reg_pair(test, sender, peer, &store);
	list_add_tail(&cmd->tgt_dev->dev_tgt_dev_list_entry, &sender->dev.dev_tgt_dev_list);

	/* The sender scanned before the peer joined and knows only itself. */
	sender->dlm.nodeid = &sender->dlm.local_nodeid;
	buf[15] = 1;
	sender->dev.cl_ops->pr_write_lock(&sender->dev, &lock);
	scst_pr_register(cmd, buf, 24);
	sender->dev.cl_ops->pr_write_unlock(&sender->dev, &lock);
	if (!cmd->tgt_dev->registrant) {
		KUNIT_FAIL(test, "Failed to register the initial key");
		goto cleanup;
	}

	test->priv = peer;
	scst_copy_from_dlm_work(&peer->dlm.copy_from_dlm_work);
	KUNIT_EXPECT_FALSE(test, peer->dlm.refresh_pending);
	KUNIT_EXPECT_TRUE(test, dlm_peer_holds_reg(peer, 0));
	KUNIT_EXPECT_EQ(test, peer->retries, 0);

	test->priv = sender;
	buf[7] = 1;
	buf[15] = 0;
	sender->dev.cl_ops->pr_write_lock(&sender->dev, &lock);
	scst_pr_register(cmd, buf, 24);
	sender->dev.cl_ops->pr_write_unlock(&sender->dev, &lock);
	KUNIT_EXPECT_EQ(test, cmd->status, SAM_STAT_GOOD);
	KUNIT_EXPECT_EQ(test, sender->toggles, 0);
	KUNIT_EXPECT_EQ(test, be32_to_cpu(peer->shared_lvb->nr_registrants), 0U);
	KUNIT_EXPECT_FALSE(test, dlm_peer_holds_reg(sender, 0));
	KUNIT_EXPECT_TRUE(test, dlm_peer_holds_reg(peer, 0));
	KUNIT_EXPECT_EQ(test, peer->dev.pr_generation, 1U);

	/* The sender stays attached and cannot take a lock on the removed slot. */
	test->priv = peer;
	peer->detaching = true;
	peer->receiver = sender;
	scst_dlm_lock_for_cleanup(&peer->dlm, &lock);
	KUNIT_EXPECT_EQ(test, peer->reg_probes, 0U);
	KUNIT_EXPECT_EQ(test, peer->toggles, 0);
	KUNIT_EXPECT_EQ(test, peer->unlocks, 0);
	KUNIT_EXPECT_EQ(test, peer->dev.pr_generation, 2U);
	KUNIT_EXPECT_TRUE(test, list_empty(&peer->dev.dev_registrants_list));
	KUNIT_EXPECT_EQ(test, peer->released, 1U);
	mutex_unlock(&peer->dlm.ls_mutex);
	scst_dlm_remove_lock(peer->dlm.ls, &lock, PR_LOCK);
cleanup:
	list_del(&cmd->tgt_dev->dev_tgt_dev_list_entry);
	dlm_drop_regs(sender);
	dlm_drop_regs(peer);
	KUNIT_EXPECT_EQ(test, peer->released, peer->nr_grants);
}

static bool dlm_competing_reserve(struct kunit *test, struct dlm_grant_fixture *peer, u8 *tid)
{
	struct scst_cmd *cmd = kunit_kzalloc(test, sizeof(*cmd), GFP_KERNEL);
	u8 *buf = kunit_kzalloc(test, 24, GFP_KERNEL);
	struct scst_dev_registrant *reg;
	struct scatterlist sg;

	if (!cmd || !buf || !dlm_init_pr_cmd(test, peer, cmd, &sg, buf, 24, tid, PR_RESERVE))
		return false;
	test->priv = peer;
	cmd->cdb[2] = TYPE_WRITE_EXCLUSIVE;
	cmd->tgt->rel_tgt_id = 1;
	buf[7] = 2;
	scst_pr_write_lock(&peer->dev);
	reg = scst_pr_add_registrant(&peer->dev, tid, 1, cpu_to_be64(2), false);
	scst_pr_write_unlock(&peer->dev);
	if (!reg)
		return false;
	reg->tgt_dev = cmd->tgt_dev;
	cmd->tgt_dev->registrant = reg;

	KUNIT_EXPECT_TRUE(test, peer->post_armed);
	KUNIT_EXPECT_TRUE(test, peer->dlm.refresh_pending);
	KUNIT_EXPECT_EQ(test, peer->refreshes, 1);
	KUNIT_EXPECT_EQ(test, scst_persistent_reserve_out_local(cmd), SCST_EXEC_COMPLETED);
	KUNIT_EXPECT_EQ(test, cmd->status, SAM_STAT_BUSY);
	KUNIT_EXPECT_EQ(test, peer->done, 1);
	KUNIT_EXPECT_EQ(test, peer->unlocks, 1);
	KUNIT_EXPECT_EQ(test, peer->toggles, 0);
	KUNIT_EXPECT_EQ(test, peer->publishes, 0);
	KUNIT_EXPECT_FALSE(test, peer->dev.pr_is_set);
	KUNIT_EXPECT_TRUE(test, peer->dlm.refresh_pending);
	return true;
}

static void dlm_pr_notification(struct kunit *test, int fail)
{
	static struct lock_class_key receiver_key;
	struct dlm_grant_fixture *sender = kunit_kzalloc(test, sizeof(*sender), GFP_KERNEL);
	struct dlm_grant_fixture *peer = kunit_kzalloc(test, sizeof(*peer), GFP_KERNEL);
	struct scst_cmd *cmd = kunit_kzalloc(test, sizeof(*cmd), GFP_KERNEL);
	u8 *buf = kunit_kzalloc(test, 24, GFP_KERNEL);
	struct dlm_ua_store store[2] = {};
	struct scst_dev_registrant *reg;
	u8 tid[TID_COMMON_SIZE] = {};
	struct scatterlist sg;

	KUNIT_ASSERT_NOT_NULL(test, sender);
	KUNIT_ASSERT_NOT_NULL(test, peer);
	KUNIT_ASSERT_NOT_NULL(test, cmd);
	KUNIT_ASSERT_NOT_NULL(test, buf);
	KUNIT_ASSERT_TRUE(test, dlm_init_pr_cmd(test, sender, cmd, &sg, buf, 24, tid, PR_RESERVE));
	dlm_grant_init(test, peer, 17, 23);
	dlm_grant_init(test, sender, 23, 17);
	lockdep_set_class(&peer->dlm.ls_mutex, &receiver_key);
	kunit_activate_static_stub(test, scst_dlm_lock_wait, dlm_import_ua_lock);
	dlm_assert_stub(test, scst_dlm_lock_wait, dlm_import_ua_lock);
	sender->store = store;
	peer->store = store;
	peer->shared_lvb = (void *)sender->dlm.lvb;

	cmd->cdb[2] = TYPE_WRITE_EXCLUSIVE;
	buf[7] = 1;
	scst_pr_write_lock(&sender->dev);
	reg = scst_pr_add_registrant(&sender->dev, tid, 0, cpu_to_be64(1), false);
	scst_pr_write_unlock(&sender->dev);
	if (!reg) {
		KUNIT_FAIL(test, "Failed to allocate local registration");
		goto cleanup;
	}
	cmd->tgt_dev->registrant = reg;
	reg->tgt_dev = cmd->tgt_dev;
	if (fail == 3) {
		struct scst_dev_registrant *remote;

		scst_pr_write_lock(&sender->dev);
		remote = scst_pr_add_registrant(&sender->dev, tid, 1, cpu_to_be64(2), false);
		scst_pr_write_unlock(&sender->dev);
		if (!remote) {
			KUNIT_FAIL(test, "Failed to allocate remote registration");
			goto cleanup;
		}
		remote->registered_by_nodeid = 17;
		sender->receiver = peer;
	}
	sender->fail_toggle = fail;
	KUNIT_EXPECT_EQ(test, scst_persistent_reserve_out_local(cmd), SCST_EXEC_COMPLETED);
	KUNIT_EXPECT_EQ(test, sender->done, 1);
	KUNIT_EXPECT_EQ(test, sender->unlocks, 1);
	KUNIT_EXPECT_FALSE(test, peer->dev.pr_is_set);
	KUNIT_EXPECT_EQ(test, sender->fail_toggle, 0);
	if (fail == 1) {
		KUNIT_EXPECT_EQ(test, sender->toggles, 2);
		KUNIT_EXPECT_STREQ(test, sender->peer_locks[0], "pr_post_17");
		KUNIT_EXPECT_STREQ(test, sender->peer_locks[1], "pr_post_17");
	} else {
		dlm_expect_reread(test, sender);
	}
	if (fail < 3) {
		/* Even a partial pre-update must be paired with a post-update. */
		KUNIT_EXPECT_EQ(test, cmd->status, SAM_STAT_BUSY);
		KUNIT_EXPECT_FALSE(test, sender->dev.pr_is_set);
		KUNIT_EXPECT_EQ(test, sender->downgrades, 0);
		KUNIT_EXPECT_EQ(test, sender->publishes, 0);
		KUNIT_EXPECT_EQ(test, sender->retries, 0);
	} else {
		KUNIT_EXPECT_EQ(test, cmd->status, SAM_STAT_GOOD);
		KUNIT_EXPECT_PTR_EQ(test, sender->dev.pr_holder, reg);
		KUNIT_EXPECT_TRUE(test, sender->dlm.reread_pending);
		KUNIT_EXPECT_EQ(test, sender->retries, 1);
		KUNIT_EXPECT_EQ(test, sender->publishes, 1);

		/* The second initiator must not replace the holder before the retry. */
		if (!dlm_competing_reserve(test, peer, tid)) {
			KUNIT_FAIL(test, "Failed to prepare competing RESERVE");
			goto cleanup;
		}
		KUNIT_EXPECT_TRUE(test, store[0].reg.is_holder);
		KUNIT_EXPECT_FALSE(test, store[1].reg.is_holder);
		test->priv = sender;
		sender->toggles = 0;
		scst_dlm_release_work(&sender->dlm.release_work.work);
		dlm_expect_reread(test, sender);
		KUNIT_EXPECT_FALSE(test, sender->dlm.reread_pending);
		KUNIT_EXPECT_EQ(test, sender->publishes, 1);
		KUNIT_EXPECT_TRUE(test, peer->dev.pr_is_set);
		KUNIT_EXPECT_EQ(test, peer->dev.pr_type, TYPE_WRITE_EXCLUSIVE);
		KUNIT_EXPECT_NOT_NULL(test, peer->dev.pr_holder);
		if (peer->dev.pr_holder)
			KUNIT_EXPECT_EQ(test, be64_to_cpu(peer->dev.pr_holder->key), 1ULL);
		KUNIT_EXPECT_FALSE(test, peer->dlm.refresh_pending);
		test->priv = peer;
		scst_dlm_refresh_work(&peer->dlm.refresh_work.work);
		KUNIT_EXPECT_EQ(test, peer->unlocks, 1);
	}
cleanup:
	dlm_drop_regs(sender);
	dlm_drop_regs(peer);
}

static void scst_dlm_retry_pr_notification(struct kunit *test)
{
	dlm_pr_notification(test, 1);
	dlm_pr_notification(test, 2);
	dlm_pr_notification(test, 3);
}

static void scst_dlm_spc2_reserve_release(struct kunit *test)
{
	struct dlm_grant_fixture *f = kunit_kzalloc(test, sizeof(*f), GFP_KERNEL);
	struct scst_cmd *cmd = kunit_kzalloc(test, sizeof(*cmd), GFP_KERNEL);
	const struct pr_lvb *lvb;

	KUNIT_ASSERT_NOT_NULL(test, f);
	KUNIT_ASSERT_NOT_NULL(test, cmd);
	cmd->tgt = kunit_kzalloc(test, sizeof(*cmd->tgt), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, cmd->tgt);
	dlm_grant_init(test, f, 23, 17);
	lvb = (const void *)f->dlm.lvb;
	cmd->cdb = cmd->cdb_buf;
	cmd->dev = &f->dev;
	cmd->sess = &f->sess;
	cmd->sess->tgt = cmd->tgt;
	cmd->scst_cmd_done = dlm_cmd_done;

	cmd->cdb[0] = RESERVE_6;
	KUNIT_EXPECT_EQ(test, scst_reserve_local(cmd), SCST_EXEC_NOT_COMPLETED);
	KUNIT_EXPECT_PTR_EQ(test, f->dev.reserved_by, &f->sess);
	KUNIT_EXPECT_EQ(test, f->dlm.reserved_by_nodeid, 23U);
	KUNIT_EXPECT_EQ(test, be32_to_cpu(lvb->reserved_by_nodeid), 23U);
	KUNIT_EXPECT_EQ(test, be32_to_cpu(lvb->res_generation), 1U);
	KUNIT_EXPECT_EQ(test, f->publishes, 1);

	cmd->cdb[0] = RELEASE_6;
	KUNIT_EXPECT_EQ(test, scst_release_local(cmd), SCST_EXEC_NOT_COMPLETED);
	KUNIT_EXPECT_NULL(test, f->dev.reserved_by);
	KUNIT_EXPECT_EQ(test, f->dlm.reserved_by_nodeid, 0U);
	KUNIT_EXPECT_EQ(test, be32_to_cpu(lvb->reserved_by_nodeid), 0U);
	KUNIT_EXPECT_EQ(test, be32_to_cpu(lvb->res_generation), 1U);
	KUNIT_EXPECT_EQ(test, f->publishes, 2);
	KUNIT_EXPECT_EQ(test, f->done, 0);
	mutex_destroy(&f->dlm.ls_mutex);
	mutex_destroy(&f->dev.dev_pr_mutex);
}

static void dlm_spc2_during_refresh(struct kunit *test, u8 opcode)
{
	struct dlm_grant_fixture *sender = kunit_kzalloc(test, sizeof(*sender), GFP_KERNEL);
	struct dlm_grant_fixture *peer = kunit_kzalloc(test, sizeof(*peer), GFP_KERNEL);
	struct scst_cmd *cmd = kunit_kzalloc(test, sizeof(*cmd), GFP_KERNEL);
	enum scst_exec_res (*run)(struct scst_cmd *cmd);
	struct scst_device *dev;
	struct scst_dev_registrant *reg, *imported;
	u8 tid[TID_COMMON_SIZE] = {};
	struct dlm_ua_store store = {};
	struct scst_lksb lock;
	struct pr_lvb *lvb;

	KUNIT_ASSERT_NOT_NULL(test, sender);
	KUNIT_ASSERT_NOT_NULL(test, peer);
	KUNIT_ASSERT_NOT_NULL(test, cmd);
	cmd->tgt = kunit_kzalloc(test, sizeof(*cmd->tgt), GFP_KERNEL);
	cmd->tgt_dev = kunit_kzalloc(test, sizeof(*cmd->tgt_dev), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, cmd->tgt);
	KUNIT_ASSERT_NOT_NULL(test, cmd->tgt_dev);
	dlm_init_reg_pair(test, sender, peer, &store);
	dev = &sender->dev;
	lvb = (void *)peer->dlm.lvb;
	cmd->cdb = cmd->cdb_buf;
	cmd->cdb[0] = opcode;
	run = opcode == RESERVE_6 ? scst_reserve_local : scst_release_local;
	cmd->dev = &peer->dev;
	cmd->sess = &peer->sess;
	cmd->sess->tgt = cmd->tgt;
	cmd->sess->transport_id = tid;
	cmd->tgt_dev->sess = cmd->sess;
	cmd->tgt_dev->dev = cmd->dev;
	cmd->scst_cmd_done = dlm_cmd_done;
	list_add_tail(&cmd->tgt_dev->dev_tgt_dev_list_entry, &peer->dev.dev_tgt_dev_list);

	/* The first registration is visible to the peer only on retry. */
	peer->fail_reg_pw = true;
	dev->cl_ops->pr_write_lock(dev, &lock);
	reg = scst_pr_add_registrant(dev, tid, 0, cpu_to_be64(1), false);
	dev->pr_generation = 1;
	dev->cl_ops->pr_write_unlock(dev, &lock);
	if (!reg) {
		KUNIT_FAIL(test, "Failed to allocate the first registration");
		goto cleanup;
	}
	KUNIT_EXPECT_FALSE(test, peer->fail_reg_pw);
	KUNIT_EXPECT_TRUE(test, peer->dlm.refresh_pending);
	KUNIT_EXPECT_NULL(test, cmd->tgt_dev->registrant);

	test->priv = peer;
	peer->refresh_before_grant = true;
	KUNIT_EXPECT_EQ(test, run(cmd), SCST_EXEC_COMPLETED);
	KUNIT_EXPECT_FALSE(test, peer->refresh_before_grant);
	KUNIT_EXPECT_EQ(test, peer->done, 1);
	KUNIT_EXPECT_EQ(test, cmd->status, SAM_STAT_RESERVATION_CONFLICT);
	KUNIT_EXPECT_NULL(test, peer->dev.reserved_by);
	KUNIT_EXPECT_EQ(test, peer->dlm.reserved_by_nodeid, 0U);
	KUNIT_EXPECT_EQ(test, be32_to_cpu(lvb->reserved_by_nodeid), 0U);
	KUNIT_EXPECT_EQ(test, be32_to_cpu(lvb->res_generation), 0U);
	KUNIT_EXPECT_EQ(test, be32_to_cpu(lvb->nr_registrants), 1U);
	KUNIT_EXPECT_EQ(test, be32_to_cpu(lvb->pr_generation), 1U);
	KUNIT_EXPECT_EQ(test, be64_to_cpu(store.reg.key), 1ULL);
	KUNIT_EXPECT_EQ(test, peer->reg_publishes, 1U);
	KUNIT_EXPECT_EQ(test, peer->unlocks, 2);
	KUNIT_EXPECT_FALSE(test, peer->pw);
	KUNIT_EXPECT_FALSE(test, mutex_is_locked(&peer->dlm.ls_mutex));
	KUNIT_EXPECT_FALSE(test, mutex_is_locked(&peer->dev.dev_pr_mutex));
	dlm_check_tid_key(test, dev, tid);
	dlm_check_tid_key(test, &peer->dev, tid);
	imported = dlm_check_connection(test, cmd);
	if (!imported)
		goto cleanup;

	/* The same command is compatible once this nexus holds a PR. */
	test->priv = sender;
	dev->cl_ops->pr_write_lock(dev, &lock);
	scst_pr_set_holder(dev, reg, SCOPE_LU, TYPE_WRITE_EXCLUSIVE);
	dev->cl_ops->pr_write_unlock(dev, &lock);
	test->priv = peer;
	KUNIT_EXPECT_PTR_EQ(test, peer->dev.pr_holder, imported);
	cmd->status = 0;
	cmd->completed = 0;
	KUNIT_EXPECT_EQ(test, run(cmd), SCST_EXEC_COMPLETED);
	KUNIT_EXPECT_EQ(test, peer->done, 2);
	KUNIT_EXPECT_EQ(test, cmd->status, SAM_STAT_GOOD);
	KUNIT_EXPECT_TRUE(test, cmd->completed);
	KUNIT_EXPECT_NULL(test, peer->dev.reserved_by);
	KUNIT_EXPECT_EQ(test, be32_to_cpu(lvb->reserved_by_nodeid), 0U);
	KUNIT_EXPECT_EQ(test, be32_to_cpu(lvb->res_generation), 0U);
	KUNIT_EXPECT_TRUE(test, store.reg.is_holder);
	KUNIT_EXPECT_EQ(test, be64_to_cpu(store.reg.key), 1ULL);
cleanup:
	list_del(&cmd->tgt_dev->dev_tgt_dev_list_entry);
	dlm_drop_regs(sender);
	dlm_drop_regs(peer);
	KUNIT_EXPECT_EQ(test, peer->released, peer->nr_grants);
}

static void scst_dlm_spc2_during_refresh(struct kunit *test)
{
	dlm_spc2_during_refresh(test, RESERVE_6);
	dlm_spc2_during_refresh(test, RELEASE_6);
}

static void scst_dlm_register_after_missed_update(struct kunit *test)
{
	struct dlm_grant_fixture *a = kunit_kzalloc(test, sizeof(*a), GFP_KERNEL);
	struct dlm_grant_fixture *b = kunit_kzalloc(test, sizeof(*b), GFP_KERNEL);
	struct scst_cmd *cmd = kunit_kzalloc(test, sizeof(*cmd), GFP_KERNEL);
	u8 *buf = kunit_kzalloc(test, 24, GFP_KERNEL);
	u8 tid[TID_COMMON_SIZE] = {};
	struct scst_lksb lksb;
	struct scatterlist sg;
	struct pr_lvb *lvb;

	KUNIT_ASSERT_NOT_NULL(test, a);
	KUNIT_ASSERT_NOT_NULL(test, b);
	KUNIT_ASSERT_NOT_NULL(test, cmd);
	KUNIT_ASSERT_NOT_NULL(test, buf);
	KUNIT_ASSERT_TRUE(test, dlm_init_pr_cmd(test, b, cmd, &sg, buf, 24, tid, PR_REGISTER));
	dlm_grant_init(test, a, 17, 23);
	a->fail_toggle = 1;
	scst_res_lock(&a->dev, &lksb);
	scst_reserve_dev(&a->dev, &a->sess);
	scst_res_unlock(&a->dev, &lksb);
	KUNIT_EXPECT_TRUE(test, a->dlm.reread_pending);
	KUNIT_EXPECT_STREQ(test, a->peer_locks[0], "pr_pre_23");

	/* B sees A's reservation only when its PR OUT obtains PW. */
	dlm_grant_init(test, b, 23, 17);
	b->shared_lvb = (void *)a->dlm.lvb;
	KUNIT_EXPECT_FALSE(test, scst_dev_reserved(&b->dev));
	KUNIT_EXPECT_EQ(test, scst_persistent_reserve_out_local(cmd), SCST_EXEC_COMPLETED);
	KUNIT_EXPECT_EQ(test, cmd->status, SAM_STAT_RESERVATION_CONFLICT);
	KUNIT_EXPECT_EQ(test, b->done, 1);
	KUNIT_EXPECT_EQ(test, b->dev.pr_generation, 0U);
	KUNIT_EXPECT_EQ(test, b->dlm.reserved_by_nodeid, 17U);
	KUNIT_EXPECT_EQ(test, b->dlm.res_generation, 1U);
	lvb = (void *)b->dlm.lvb;
	KUNIT_EXPECT_EQ(test, be32_to_cpu(lvb->reserved_by_nodeid), 17U);
	KUNIT_EXPECT_EQ(test, be32_to_cpu(lvb->res_generation), 1U);
	KUNIT_EXPECT_EQ(test, b->downgrades, 1);
	KUNIT_EXPECT_EQ(test, b->publishes, 0);
	KUNIT_EXPECT_EQ(test, b->unlocks, 1);
	KUNIT_EXPECT_FALSE(test, b->pw);
	dlm_expect_reread(test, b);
	mutex_destroy(&a->dlm.ls_mutex);
	mutex_destroy(&a->dev.dev_pr_mutex);
	mutex_destroy(&b->dlm.ls_mutex);
	mutex_destroy(&b->dev.dev_pr_mutex);
}

static void scst_dlm_cancelled_pw_commands(struct kunit *test)
{
	static const struct {
		u8 opcode;
		enum scst_exec_res (*run)(struct scst_cmd *cmd);
	} cases[] = {
		{ RESERVE_6, scst_reserve_local },
		{ RELEASE_6, scst_release_local },
		{ PERSISTENT_RESERVE_OUT, scst_persistent_reserve_out_local },
	};
	struct dlm_grant_fixture *f = kunit_kzalloc(test, sizeof(*f), GFP_KERNEL);
	struct scst_tgt_dev *td = kunit_kzalloc(test, sizeof(*td), GFP_KERNEL);
	struct scst_cmd *cmd = kunit_kzalloc(test, sizeof(*cmd), GFP_KERNEL);
	u8 *buf = kunit_kzalloc(test, 24, GFP_KERNEL);
	struct scatterlist sg;
	unsigned int i;

	KUNIT_ASSERT_NOT_NULL(test, f);
	KUNIT_ASSERT_NOT_NULL(test, td);
	KUNIT_ASSERT_NOT_NULL(test, cmd);
	KUNIT_ASSERT_NOT_NULL(test, buf);
	dlm_grant_init(test, f, 23, 17);
	f->cancel_pw = true;
	for (i = 0; i < ARRAY_SIZE(cases); i++) {
		bool held = cases[i].opcode == RELEASE_6;

		memset(cmd, 0, sizeof(*cmd));
		cmd->cdb = cmd->cdb_buf;
		cmd->cdb[0] = cases[i].opcode;
		cmd->sess = &f->sess;
		cmd->dev = &f->dev;
		cmd->tgt_dev = td;
		cmd->scst_cmd_done = dlm_cmd_done;
		if (cases[i].opcode == PERSISTENT_RESERVE_OUT) {
			cmd->cdb[1] = PR_RESERVE;
			sg_init_one(&sg, buf, 24);
			cmd->sg = &sg;
			cmd->sg_cnt = 1;
			cmd->bufflen = 24;
			cmd->data_direction = SCST_DATA_WRITE;
		}
		f->dev.reserved_by = held ? &f->sess : NULL;
		f->dlm.reserved_by_nodeid = held ? 23 : 0;
		f->done = 0;
		f->unlocks = 0;
		KUNIT_EXPECT_EQ(test, cases[i].run(cmd), SCST_EXEC_COMPLETED);
		KUNIT_EXPECT_EQ(test, cmd->status, SAM_STAT_BUSY);
		KUNIT_EXPECT_EQ(test, f->done, 1);
		KUNIT_EXPECT_PTR_EQ(test, f->dev.reserved_by, held ? &f->sess : NULL);
		KUNIT_EXPECT_EQ(test, f->dlm.reserved_by_nodeid, held ? 23U : 0U);
		KUNIT_EXPECT_FALSE(test, f->dev.pr_is_set);
		KUNIT_EXPECT_EQ(test, f->dev.pr_generation, 0U);
		KUNIT_EXPECT_EQ(test, f->unlocks, 1);
		KUNIT_ASSERT_FALSE(test, mutex_is_locked(&f->dlm.ls_mutex));
		KUNIT_EXPECT_FALSE(test, mutex_is_locked(&f->dev.dev_pr_mutex));
	}
	KUNIT_EXPECT_EQ(test, f->publishes, 0);
	KUNIT_EXPECT_EQ(test, f->toggles, 3);
	mutex_destroy(&f->dlm.ls_mutex);
}

struct dlm_missing_fixture {
	struct scst_dlm_request *queued;
	char *lvb;
	int cancels;
	int probes;
	int unlocks;
	int flags;
	bool busy;
	bool fail_force;
	bool retry_unlock;
	bool fail_cancel;
	bool vanished;
	bool deferred;
	bool pinned;
	bool reacquired;
	void (*bast)(void *arg, int mode);
};

static int dlm_missing_unlock(dlm_lockspace_t *ls, struct scst_dlm_request *req, int flags)
{
	struct kunit *test = kunit_get_current_test();
	struct dlm_missing_fixture *f = test->priv;

	if (flags & DLM_LKF_CANCEL) {
		KUNIT_EXPECT_EQ(test, req->lksb.sb_lkid, 42U);
		f->cancels++;
		if (f->fail_cancel)
			return f->cancels == 1 ? -ENOBUFS : -EINVAL;
		return 0;
	}
	if (f->fail_force) {
		KUNIT_EXPECT_EQ(test, flags, DLM_LKF_FORCEUNLOCK);
		f->fail_force = false;
		f->retry_unlock = true;
		return -ENOBUFS;
	}
	KUNIT_EXPECT_EQ(test, flags, f->retry_unlock ? 0 : DLM_LKF_FORCEUNLOCK);
	if (req->lksb.sb_lkid == 43) {
		KUNIT_EXPECT_TRUE(test, f->reacquired);
		f->pinned = false;
	} else {
		KUNIT_EXPECT_EQ(test, req->lksb.sb_lkid, 42U);
		/* Even a late grant dispatched through the current AST is harmless. */
		req->lksb.sb_status = 0;
		scst_dlm_ast(req);
		KUNIT_EXPECT_FALSE(test, completion_done(&req->drained));
	}
	f->unlocks++;
	req->lksb.sb_status = -DLM_EUNLOCK;
	scst_dlm_ast(req);
	return 0;
}

static int dlm_probe_grant(dlm_lockspace_t *ls, struct scst_dlm_request *req,
			   int flags, void (*bast)(void *, int))
{
	struct dlm_missing_fixture *f = kunit_get_current_test()->priv;

	f->probes++;
	f->flags = flags;
	KUNIT_EXPECT_TRUE(kunit_get_current_test(), bast == f->bast);
	KUNIT_EXPECT_PTR_EQ(kunit_get_current_test(), req->lksb.sb_lvbptr, f->lvb);
	/* Bound the number of busy probes even if the caller fails to hand off. */
	if (f->deferred && f->probes <= 2)
		return -EBUSY;
	if (f->vanished && f->probes == (f->deferred ? 3 : 1))
		return -ENOENT;
	/* Complete a second probe so a regression fails without hanging. */
	if (f->busy || f->vanished) {
		req->lksb.sb_status = -DLM_ECANCEL;
		scst_dlm_ast(req);
		return -EBUSY;
	}
	return 0;
}

static int dlm_missing_lock(dlm_lockspace_t *ls, int mode, struct scst_dlm_request *req,
			    int flags, const char *name, void (*bast)(void *, int))
{
	struct kunit *test = kunit_get_current_test();
	struct dlm_missing_fixture *f = test->priv;

	if (f->vanished || f->deferred) {
		KUNIT_EXPECT_STREQ(test, name, PR_LOCK);
		KUNIT_EXPECT_EQ(test, flags, 0);
		req->lksb.sb_lkid = 42;
		init_completion(&req->completion);
		return scst_dlm_wait_for_grant(ls, mode, req, flags, bast, 0);
	}
	if (flags & DLM_LKF_CONVERT) {
		if (mode == DLM_LOCK_NL) {
			KUNIT_EXPECT_TRUE(test, f->reacquired);
			KUNIT_EXPECT_STREQ(test, name, "pr_pre_23");
			return 0;
		}
		f->bast = bast;
		init_completion(&req->completion);
		return scst_dlm_wait_for_grant(ls, mode, req, flags, bast, 0);
	}

	KUNIT_EXPECT_EQ(test, flags, 0);
	KUNIT_EXPECT_EQ(test, req->lksb.sb_lkid, 0U);
	KUNIT_EXPECT_TRUE(test, bast == f->bast);
	if (bast) {
		KUNIT_EXPECT_EQ(test, mode, DLM_LOCK_EX);
		KUNIT_EXPECT_STREQ(test, name, "pr_post_23");
	} else {
		KUNIT_EXPECT_EQ(test, mode, DLM_LOCK_CR);
		KUNIT_EXPECT_STREQ(test, name, PR_DATA_LOCK);
		if (!f->unlocks) {
			req->lksb.sb_lkid = 43;
			f->pinned = true;
			return 0;
		}
		KUNIT_EXPECT_TRUE(test, f->pinned);
	}
	KUNIT_EXPECT_EQ(test, f->unlocks, 1);
	KUNIT_EXPECT_EQ(test, req->lksb.sb_status, 0);
	req->lksb.sb_lkid = 44;
	f->reacquired = true;
	return 0;
}

static void dlm_capture_reap(struct scst_dlm_request *req)
{
	struct dlm_missing_fixture *f = kunit_get_current_test()->priv;

	KUNIT_EXPECT_NULL(kunit_get_current_test(), f->queued);
	f->queued = req;
}

enum dlm_waiter_outcome {
	DLM_ID_GONE,
	DLM_LATE_GRANT,
	DLM_LATE_CANCEL,
	DLM_MISSED_GRANT,
	DLM_MISSED_CANCEL,
};

static void dlm_install_retire_stubs(struct kunit *test)
{
	kunit_activate_static_stub(test, scst_dlm_unlock, dlm_missing_unlock);
	dlm_assert_stub(test, scst_dlm_unlock, dlm_missing_unlock);
	kunit_activate_static_stub(test, scst_dlm_drop_grant, dlm_probe_grant);
	dlm_assert_stub(test, scst_dlm_drop_grant, dlm_probe_grant);
	kunit_activate_static_stub(test, scst_dlm_lock_once, dlm_missing_lock);
	dlm_assert_stub(test, scst_dlm_lock_once, dlm_missing_lock);
	kunit_activate_static_stub(test, scst_dlm_queue_reap, dlm_capture_reap);
	dlm_assert_stub(test, scst_dlm_queue_reap, dlm_capture_reap);
}

static void dlm_retire_request(struct kunit *test, struct dlm_missing_fixture *f,
			       struct scst_lksb *lock, dlm_lockspace_t *ls)
{
	test->priv = f;
	KUNIT_EXPECT_EQ(test, scst_dlm_lock_wait(ls, DLM_LOCK_EX, lock, 0, PR_LOCK, NULL),
			-ETIMEDOUT);
	KUNIT_EXPECT_EQ(test, f->cancels, 1);
	KUNIT_EXPECT_EQ(test, f->probes, 1);
	KUNIT_EXPECT_EQ(test, f->unlocks, 0);
	KUNIT_EXPECT_EQ(test, lock->lksb.sb_lkid, 0U);
	KUNIT_EXPECT_NULL(test, lock->request);
}

static void dlm_retired_waiter(struct kunit *test, enum dlm_waiter_outcome outcome)
{
	bool deferred = outcome != DLM_ID_GONE;
	bool vanished = outcome != DLM_LATE_GRANT && outcome != DLM_MISSED_GRANT;
	bool callback = outcome == DLM_LATE_GRANT || outcome == DLM_LATE_CANCEL;
	struct dlm_missing_fixture f = { .deferred = deferred, .vanished = vanished };
	struct scst_dlm_request *req, *tmp;
	struct scst_lksb lock = {};
	dlm_lockspace_t *ls = (void *)&f;
	LIST_HEAD(retired);

	dlm_install_retire_stubs(test);
	dlm_retire_request(test, &f, &lock, ls);
	/* Reuse the caller's storage before the waiter finishes. */
	lock.lksb.sb_lkid = 43;
	KUNIT_EXPECT_EQ(test, !!f.queued, deferred);
	if (f.queued) {
		KUNIT_EXPECT_PTR_EQ(test, f.queued->ls, ls);
		KUNIT_EXPECT_EQ(test, f.queued->lksb.sb_lkid, 42U);
		if (callback) {
			f.queued->lksb.sb_status = vanished ? -DLM_ECANCEL : 0;
			scst_dlm_ast(f.queued);
		}
		scst_dlm_reap_waiter(f.queued, 0);
		KUNIT_EXPECT_EQ(test, f.probes, callback ? 1 : 3);
		KUNIT_EXPECT_EQ(test, f.unlocks, vanished ? 0 : 1);
		KUNIT_EXPECT_EQ(test, f.cancels, 1);
	}
	scst_dlm_collect_retired(ls, &retired);
	KUNIT_EXPECT_TRUE(test, list_is_singular(&retired));
	list_for_each_entry_safe(req, tmp, &retired, entry) {
		if (deferred)
			KUNIT_EXPECT_PTR_EQ(test, req, f.queued);
		if (vanished && !callback) {
			KUNIT_EXPECT_FALSE(test, completion_done(&req->completion));
			req->lksb.sb_status = -DLM_ECANCEL;
			scst_dlm_ast(req);
			KUNIT_EXPECT_TRUE(test, completion_done(&req->completion));
		}
		KUNIT_EXPECT_EQ(test, lock.lksb.sb_status, 0);
		KUNIT_EXPECT_EQ(test, lock.lksb.sb_lkid, 43U);
		list_del(&req->entry);
		kfree(req);
	}
	test->priv = NULL;
}

struct dlm_reap_fixture {
	struct work_struct collect;
	struct list_head retired;
	struct completion started;
	struct completion release;
	struct completion finished;
	struct completion collecting;
	struct completion collected;
	bool timed_out;
	bool waited;
};

static void dlm_hold_reaper(struct work_struct *work)
{
	struct scst_dlm_request *req = container_of(work, struct scst_dlm_request, reap_work);
	struct dlm_reap_fixture *f = (void *)req->ls;

	complete(&f->started);
	f->timed_out = !wait_for_completion_timeout(&f->release, 10 * HZ);
	/* Both the collector and the test task observe this completion. */
	complete_all(&f->finished);
}

static void dlm_collect_waiter(struct work_struct *work)
{
	struct dlm_reap_fixture *f = container_of(work, struct dlm_reap_fixture, collect);

	complete(&f->collecting);
	scst_dlm_collect_retired((void *)f, &f->retired);
	f->waited = completion_done(&f->finished);
	complete_all(&f->collected);
}

static void scst_dlm_wait_for_reaper(struct kunit *test)
{
	struct dlm_missing_fixture missing = { .deferred = true };
	struct scst_dlm_request *req, *tmp;
	struct scst_lksb lock = {};
	struct dlm_reap_fixture *f;

	dlm_install_retire_stubs(test);
	f = kzalloc_obj(*f);
	KUNIT_ASSERT_NOT_NULL(test, f);
	INIT_LIST_HEAD(&f->retired);
	INIT_WORK(&f->collect, dlm_collect_waiter);
	init_completion(&f->started);
	init_completion(&f->release);
	init_completion(&f->finished);
	init_completion(&f->collecting);
	init_completion(&f->collected);
	dlm_retire_request(test, &missing, &lock, (void *)f);
	test->priv = NULL;
	if (!missing.queued || !try_module_get(THIS_MODULE)) {
		KUNIT_FAIL(test, "Cannot start the controlled reaper");
		scst_dlm_collect_retired((void *)f, &f->retired);
		goto cleanup;
	}

	/* Only the test task has DLM stubs. Neither worker calls the DLM. */
	INIT_WORK(&missing.queued->reap_work, dlm_hold_reaper);
	queue_work(system_unbound_wq, &missing.queued->reap_work);
	KUNIT_EXPECT_NE(test, wait_for_completion_timeout(&f->started, 3 * HZ), 0UL);
	queue_work(system_unbound_wq, &f->collect);
	KUNIT_EXPECT_NE(test, wait_for_completion_timeout(&f->collecting, 3 * HZ), 0UL);
	KUNIT_EXPECT_EQ(test, wait_for_completion_timeout(&f->collected, HZ / 10), 0UL);
	complete(&f->release);
	if (!wait_for_completion_timeout(&f->finished, 5 * HZ) ||
	    !wait_for_completion_timeout(&f->collected, 5 * HZ)) {
		scst_kunit_retain(test, "DLM reaper or collector did not finish");
		return;
	}
	flush_work(&f->collect);
	flush_work(&missing.queued->reap_work);
	KUNIT_EXPECT_FALSE(test, f->timed_out);
	KUNIT_EXPECT_TRUE(test, f->waited);
	KUNIT_EXPECT_TRUE(test, list_is_singular(&f->retired));
	module_put(THIS_MODULE);
cleanup:
	list_for_each_entry_safe(req, tmp, &f->retired, entry) {
		KUNIT_EXPECT_PTR_EQ(test, req, missing.queued);
		list_del(&req->entry);
		kfree(req);
	}
	kfree(f);
}

static void scst_dlm_vanished_waiter(struct kunit *test)
{
	dlm_retired_waiter(test, DLM_ID_GONE);
}

static void scst_dlm_deferred_cancel(struct kunit *test)
{
	/* CANCEL returned success. The worker sees either a grant or cancellation. */
	dlm_retired_waiter(test, DLM_LATE_GRANT);
	dlm_retired_waiter(test, DLM_LATE_CANCEL);
	/* With no callback, another busy probe precedes the final outcome. */
	dlm_retired_waiter(test, DLM_MISSED_GRANT);
	dlm_retired_waiter(test, DLM_MISSED_CANCEL);
}

static void scst_dlm_missing_grant(struct kunit *test)
{
	static const struct {
		int mode;
		int flags;
		int publish;
		int result;
	} conversions[] = {
		/* Recovery restores CR, so neither upgrade succeeded. */
		{ DLM_LOCK_PW, DLM_LKF_VALBLK, 0, -ETIMEDOUT },
		{ DLM_LOCK_EX, DLM_LKF_NOQUEUE, 0, -ETIMEDOUT },
		/* Finish a missed publication while dropping to NL. */
		{ DLM_LOCK_CR, DLM_LKF_VALBLK, DLM_LKF_VALBLK, 0 },
	};
	struct dlm_missing_fixture *f = kunit_kzalloc(test, sizeof(*f), GFP_KERNEL);
	struct scst_lksb lksb = {};
	struct scst_dlm_request req = {};
	char *lvb = kunit_kzalloc(test, PR_DLM_LVB_LEN, GFP_KERNEL);
	unsigned int i;

	KUNIT_ASSERT_NOT_NULL(test, f);
	KUNIT_ASSERT_NOT_NULL(test, lvb);
	f->fail_force = true;
	test->priv = f;
	kunit_activate_static_stub(test, scst_dlm_unlock, dlm_missing_unlock);
	dlm_assert_stub(test, scst_dlm_unlock, dlm_missing_unlock);
	kunit_activate_static_stub(test, scst_dlm_drop_grant, dlm_probe_grant);
	dlm_assert_stub(test, scst_dlm_drop_grant, dlm_probe_grant);
	req.lksb.sb_lkid = 42;
	init_completion(&req.completion);
	KUNIT_EXPECT_EQ(test, scst_dlm_wait_for_grant(NULL, DLM_LOCK_EX, &req, 0, NULL, 0),
			-ETIMEDOUT);
	KUNIT_EXPECT_EQ(test, f->cancels, 1);
	KUNIT_EXPECT_FALSE(test, f->fail_force);
	KUNIT_EXPECT_EQ(test, f->probes, 1);
	KUNIT_EXPECT_EQ(test, f->unlocks, 1);
	KUNIT_EXPECT_EQ(test, req.lksb.sb_lkid, 0U);
	KUNIT_EXPECT_FALSE(test, completion_done(&req.drained));

	/* The same storage is now free. A pending cancellation can win. */
	f->busy = true;
	req.lksb.sb_lkid = 42;
	init_completion(&req.completion);
	KUNIT_EXPECT_EQ(test, scst_dlm_wait_for_grant(NULL, DLM_LOCK_EX, &req, 0, NULL, 0),
			-DLM_ECANCEL);
	KUNIT_EXPECT_EQ(test, f->cancels, 2);
	KUNIT_EXPECT_EQ(test, f->probes, 2);
	KUNIT_EXPECT_EQ(test, f->unlocks, 1);
	KUNIT_EXPECT_EQ(test, req.lksb.sb_lkid, 0U);

	/* A lost NL downgrade must let removal proceed to destruction. */
	req.lksb.sb_lkid = 42;
	init_completion(&req.completion);
	KUNIT_EXPECT_EQ(test, scst_dlm_wait_for_grant(NULL, DLM_LOCK_NL, &req,
						      DLM_LKF_CONVERT, NULL, 0), -ETIMEDOUT);
	KUNIT_EXPECT_EQ(test, req.lksb.sb_lkid, 42U);

	/* A failed send leaves CANCEL set on a still queued request. */
	*f = (struct dlm_missing_fixture) { .fail_cancel = true };
	init_completion(&req.completion);
	KUNIT_EXPECT_EQ(test, scst_dlm_wait_for_grant(NULL, DLM_LOCK_EX, &req, 0, NULL, 0),
			-ETIMEDOUT);
	KUNIT_EXPECT_EQ(test, f->cancels, 1);
	KUNIT_EXPECT_EQ(test, f->probes, 0);
	KUNIT_EXPECT_EQ(test, f->unlocks, 1);
	KUNIT_EXPECT_EQ(test, req.lksb.sb_lkid, 0U);

	kunit_activate_static_stub(test, scst_dlm_lock_once, dlm_missing_lock);
	dlm_assert_stub(test, scst_dlm_lock_once, dlm_missing_lock);
	lksb.lksb.sb_lvbptr = lvb;
	lksb.request = kzalloc_obj(*lksb.request);
	KUNIT_ASSERT_NOT_NULL(test, lksb.request);
	for (i = 0; i < ARRAY_SIZE(conversions); i++) {
		int flags = DLM_LKF_CONVERT | conversions[i].flags;
		int res;

		*f = (struct dlm_missing_fixture) { .lvb = lvb };
		lksb.request->lksb.sb_lkid = 42;
		res = scst_dlm_lock_wait(NULL, conversions[i].mode, &lksb, flags,
					 PR_DATA_LOCK, NULL);
		KUNIT_EXPECT_EQ_MSG(test, res, conversions[i].result,
				    "mode %d", conversions[i].mode);
		KUNIT_EXPECT_EQ(test, f->probes, 1);
		KUNIT_EXPECT_EQ(test, f->flags, conversions[i].publish);
		KUNIT_EXPECT_EQ(test, f->unlocks, 2);
		KUNIT_EXPECT_FALSE(test, f->pinned);
		KUNIT_EXPECT_TRUE(test, f->reacquired);
		KUNIT_EXPECT_EQ(test, lksb.lksb.sb_lkid, 44U);
		KUNIT_ASSERT_NOT_NULL(test, lksb.request);
		KUNIT_EXPECT_PTR_EQ(test, lksb.lksb.sb_lvbptr, lvb);
		KUNIT_EXPECT_PTR_EQ(test, lksb.request->lksb.sb_lvbptr, lvb);
	}
	kfree(lksb.request);
	test->priv = NULL;
}

static void scst_dlm_missing_notification(struct kunit *test)
{
	struct scst_pr_dlm_data *dlm = kunit_kzalloc(test, sizeof(*dlm), GFP_KERNEL);
	struct dlm_missing_fixture *f = kunit_kzalloc(test, sizeof(*f), GFP_KERNEL);

	KUNIT_ASSERT_NOT_NULL(test, dlm);
	KUNIT_ASSERT_NOT_NULL(test, f);
	test->priv = f;
	kunit_activate_static_stub(test, scst_dlm_unlock, dlm_missing_unlock);
	dlm_assert_stub(test, scst_dlm_unlock, dlm_missing_unlock);
	kunit_activate_static_stub(test, scst_dlm_drop_grant, dlm_probe_grant);
	dlm_assert_stub(test, scst_dlm_drop_grant, dlm_probe_grant);
	kunit_activate_static_stub(test, scst_dlm_lock_once, dlm_missing_lock);
	dlm_assert_stub(test, scst_dlm_lock_once, dlm_missing_lock);
	kunit_activate_static_stub(test, scst_dlm_schedule_refresh, dlm_expect_refresh);
	dlm_assert_stub(test, scst_dlm_schedule_refresh, dlm_expect_refresh);
	mutex_init(&dlm->ls_mutex);
	dlm->ls = (void *)dlm;
	dlm->local_nodeid = 23;
	dlm->pre_upd_lksb.request = kunit_kzalloc(test, sizeof(*dlm->pre_upd_lksb.request),
						  GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, dlm->pre_upd_lksb.request);
	dlm->post_upd_lksb.pr_dlm = dlm;
	dlm->post_upd_lksb.request = kzalloc_obj(*dlm->post_upd_lksb.request);
	KUNIT_ASSERT_NOT_NULL(test, dlm->post_upd_lksb.request);
	dlm->post_upd_lksb.request->lksb.sb_lkid = 42;
	scst_pre_upd_work(&dlm->pre_upd_work);
	KUNIT_EXPECT_TRUE(test, f->bast);
	KUNIT_EXPECT_TRUE(test, f->reacquired);
	KUNIT_EXPECT_EQ(test, f->unlocks, 1);
	KUNIT_EXPECT_EQ(test, dlm->post_upd_lksb.lksb.sb_lkid, 44U);
	KUNIT_ASSERT_NOT_NULL(test, dlm->post_upd_lksb.request);
	KUNIT_EXPECT_PTR_EQ(test, dlm->post_upd_lksb.request->notify, &dlm->post_upd_lksb);
	kfree(dlm->post_upd_lksb.request);
	mutex_destroy(&dlm->ls_mutex);
	test->priv = NULL;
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

static void scst_dlm_cleanup_without_lockspace(struct kunit *test)
{
	u8 tid[2][TID_COMMON_SIZE] = {};
	struct scst_dev_registrant *regs;
	struct scst_device *dev;
	struct scst_lksb lock;
	int error = -EIO;
	int i;

	dev = kunit_kzalloc(test, sizeof(*dev), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, dev);
	regs = kunit_kcalloc(test, 2, sizeof(*regs), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, regs);
	scst_pr_init(dev);
	dev->virt_name = "ua-cleanup-test";
	for (i = 0; i < 2; i++) {
		tid[i][8] = i;
		regs[i].transport_id = tid[i];
		list_add_tail(&regs[i].dev_registrants_list_entry, &dev->dev_registrants_list);
	}

	test->priv = &error;
	kunit_activate_static_stub(test, scst_dlm_read_nodeids, scst_dlm_read_nodeids_error);
	dlm_assert_stub(test, scst_dlm_read_nodeids, scst_dlm_read_nodeids_error);
	KUNIT_ASSERT_EQ(test, scst_pr_set_cluster_mode(dev, true, "test"), 0);
	KUNIT_EXPECT_NULL(test, dev->pr_dlm->ls);

	dev->cl_ops->pr_write_lock(dev, &lock);
	for (i = 0; i < 2; i++)
		dev->cl_ops->pr_reg_queue_rem_ua(dev, &regs[i],
						 SCST_LOAD_SENSE(scst_sense_reservation_released));
	dev->cl_ops->pr_write_unlock(dev, &lock);
	for (i = 0; i < 2; i++)
		KUNIT_EXPECT_FALSE(test, list_empty(&regs[i].pending_rem_ua_list));

	KUNIT_EXPECT_EQ(test, scst_pr_set_cluster_mode(dev, false, "test"), 0);
	KUNIT_EXPECT_NULL(test, dev->pr_dlm);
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
	static const int errors[] = { -EIO, -EACCES, -ENOMEM, 0 };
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
		KUNIT_EXPECT_EQ(test, ret, error ?: -EINVAL);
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
	KUNIT_CASE(scst_dlm_retry_remote_ua),
	KUNIT_CASE(scst_dlm_retry_reg_move),
	KUNIT_CASE(scst_dlm_retry_holder_import),
	KUNIT_CASE(scst_dlm_retry_ua_import),
	KUNIT_CASE(scst_dlm_handoff_at_cleanup),
	KUNIT_CASE(scst_dlm_handoff_after_late_join),
	KUNIT_CASE(scst_dlm_detach_after_missed_unregister),
	KUNIT_CASE(scst_dlm_tid_limit),
	KUNIT_CASE(scst_dlm_spc2_reserve_release),
	KUNIT_CASE(scst_dlm_spc2_during_refresh),
	KUNIT_CASE(scst_dlm_register_after_missed_update),
	KUNIT_CASE(scst_dlm_retry_pr_notification),
	KUNIT_CASE(scst_dlm_late_grants),
	KUNIT_CASE(scst_dlm_remote_reset),
	KUNIT_CASE(scst_dlm_notified_reset),
	KUNIT_CASE(scst_dlm_retry_import),
	KUNIT_CASE(scst_dlm_retry_session_reread),
	KUNIT_CASE(scst_dlm_retry_reread_at_cleanup),
	KUNIT_CASE(scst_dlm_release_after_late_join),
	KUNIT_CASE(scst_dlm_release_at_cleanup),
	KUNIT_CASE(scst_dlm_peer_detach_during_cleanup),
	KUNIT_CASE(scst_dlm_cancelled_pw_commands),
	KUNIT_CASE(scst_dlm_vanished_waiter),
	KUNIT_CASE(scst_dlm_deferred_cancel),
	KUNIT_CASE(scst_dlm_wait_for_reaper),
	KUNIT_CASE(scst_dlm_missing_grant),
	KUNIT_CASE(scst_dlm_missing_notification),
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
