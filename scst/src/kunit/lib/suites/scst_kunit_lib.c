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

static int dlm_test_lock(dlm_lockspace_t *ls, int mode, struct scst_lksb *lksb, int flags,
			 const char *name, void (*bast)(void *, int))
{
	struct dlm_ua_lvb *ua = kunit_get_current_test()->priv;

	lksb->lksb.sb_lkid = 1;
	if (name && !strcmp(name, "pr_ua_0000000000000001_0000")) {
		if (mode == DLM_LOCK_CR)
			memcpy(ua, lksb->lksb.sb_lvbptr, sizeof(*ua));
		else if (mode == DLM_LOCK_PW)
			memcpy(lksb->lksb.sb_lvbptr, ua, sizeof(*ua));
	}
	return 0;
}

static void dlm_test_unlock(dlm_lockspace_t *ls, struct scst_lksb *lksb, const char *name)
{
	lksb->lksb.sb_lkid = 0;
}

static void scst_dlm_move_remote_registrant(struct kunit *test)
{
	struct scst_dev_registrant *reg;
	struct scst_pr_dlm_data *dlm;
	struct scst_device *dev;
	struct dlm_ua_lvb *ua;
	struct pr_reg_lvb *lvb;

	dev = kunit_kzalloc(test, sizeof(*dev), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, dev);
	dlm = kunit_kzalloc(test, sizeof(*dlm), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, dlm);
	reg = kunit_kzalloc(test, sizeof(*reg), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, reg);
	ua = kunit_kzalloc(test, sizeof(*ua), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, ua);
	test->priv = ua;
	kunit_activate_static_stub(test, scst_dlm_lock_wait, dlm_test_lock);
	dlm_assert_stub(test, scst_dlm_lock_wait, dlm_test_lock);
	kunit_activate_static_stub(test, scst_dlm_remove_lock, dlm_test_unlock);
	dlm_assert_stub(test, scst_dlm_remove_lock, dlm_test_unlock);
	scst_pr_init(dev);
	spin_lock_init(&dev->dev_lock);
	dev->cl_ops = &scst_dlm_cl_ops;
	dev->pr_dlm = dlm;
	mutex_init(&dlm->ls_mutex);
	dlm->local_nodeid = 17;
	reg->transport_id = kunit_kzalloc(test, TID_COMMON_SIZE, GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, reg->transport_id);
	dev->cl_ops->pr_init_reg(dev, reg);
	list_add(&reg->dev_registrants_list_entry, &dev->dev_registrants_list);

	/* New registrations take the local node. */
	mutex_lock(&dlm->ls_mutex);
	scst_copy_to_dlm(dev, NULL);
	mutex_unlock(&dlm->ls_mutex);
	KUNIT_EXPECT_EQ(test, reg->registered_by_nodeid, 17U);

	/* Node 23 now owns the only survivor after slot zero was freed. */
	scst_pr_write_lock(dev);
	reg->registered_by_nodeid = 23;
	reg->dlm_idx = 1;
	scst_pr_send_ua_reg(dev, reg, scst_sense_reservation_released);
	scst_pr_write_unlock(dev);
	KUNIT_EXPECT_TRUE(test, list_is_singular(&reg->pending_rem_ua_list));

	mutex_lock(&dlm->ls_mutex);
	scst_copy_to_dlm(dev, NULL);
	mutex_unlock(&dlm->ls_mutex);
	lvb = (void *)reg->lvb;
	KUNIT_EXPECT_EQ(test, reg->dlm_idx, 0);
	KUNIT_EXPECT_EQ(test, be32_to_cpu(lvb->registered_by_nodeid), 23U);
	KUNIT_EXPECT_EQ(test, be16_to_cpu(lvb->next_rem_ua_idx), 1);
	KUNIT_EXPECT_TRUE(test, list_empty(&reg->pending_rem_ua_list));
	KUNIT_EXPECT_TRUE(test, list_is_singular(&reg->sent_rem_ua_list));
	KUNIT_EXPECT_EQ(test, ua->key, UNIT_ATTENTION);
	KUNIT_EXPECT_EQ(test, ua->asc, 0x2a);
	KUNIT_EXPECT_EQ(test, ua->ascq, 0x04);

	/* A disconnected recipient must not accumulate duplicate releases. */
	scst_pr_write_lock(dev);
	scst_pr_send_ua_reg(dev, reg, scst_sense_reservation_released);
	scst_pr_send_ua_reg(dev, reg, scst_sense_reservation_released);
	scst_pr_write_unlock(dev);
	KUNIT_EXPECT_TRUE(test, list_is_singular(&reg->pending_rem_ua_list));
	mutex_lock(&dlm->ls_mutex);
	scst_copy_to_dlm(dev, NULL);
	mutex_unlock(&dlm->ls_mutex);
	KUNIT_EXPECT_TRUE(test, list_empty(&reg->pending_rem_ua_list));
	KUNIT_EXPECT_TRUE(test, list_is_singular(&reg->sent_rem_ua_list));
	KUNIT_EXPECT_EQ(test, be16_to_cpu(lvb->next_rem_ua_idx), 1);

	/* A sender left before acknowledgment. Reuse its empty slot. */
	memset(ua, 0, sizeof(*ua));
	scst_pr_write_lock(dev);
	scst_pr_send_ua_reg(dev, reg, scst_sense_reservation_released);
	scst_pr_write_unlock(dev);
	mutex_lock(&dlm->ls_mutex);
	scst_copy_to_dlm(dev, NULL);
	mutex_unlock(&dlm->ls_mutex);
	KUNIT_EXPECT_TRUE(test, list_empty(&reg->pending_rem_ua_list));
	KUNIT_EXPECT_TRUE(test, list_is_singular(&reg->sent_rem_ua_list));
	KUNIT_EXPECT_EQ(test, be16_to_cpu(lvb->next_rem_ua_idx), 1);
	KUNIT_EXPECT_EQ(test, ua->version, 1);
	KUNIT_EXPECT_EQ(test, ua->ascq, 0x04);

	/* A different sense code still gets its own lock. */
	scst_pr_write_lock(dev);
	scst_pr_send_ua_reg(dev, reg, scst_sense_reservation_preempted);
	scst_pr_write_unlock(dev);
	mutex_lock(&dlm->ls_mutex);
	scst_copy_to_dlm(dev, NULL);
	mutex_unlock(&dlm->ls_mutex);
	KUNIT_EXPECT_EQ(test, list_count_nodes(&reg->sent_rem_ua_list), 2U);
	KUNIT_EXPECT_EQ(test, be16_to_cpu(lvb->next_rem_ua_idx), 2);

	/* Acknowledgment can precede our local reread of the queue. */
	lvb->next_rem_ua_idx = 0;
	mutex_lock(&dlm->ls_mutex);
	scst_copy_to_dlm(dev, NULL);
	mutex_unlock(&dlm->ls_mutex);
	KUNIT_EXPECT_TRUE(test, list_empty(&reg->sent_rem_ua_list));
	KUNIT_EXPECT_EQ(test, be16_to_cpu(lvb->next_rem_ua_idx), 0);

	scst_pr_write_lock(dev);
	dev->cl_ops->pr_rm_reg(dev, reg);
	scst_pr_write_unlock(dev);
	mutex_destroy(&dlm->ls_mutex);
}

struct dlm_ua_node {
	struct scst_pr_dlm_data dlm;
	struct scst_device dev;
	u32 peer;
	int retries;
};

struct dlm_nexus_fixture {
	struct dlm_ua_node sender;
	struct dlm_ua_node receiver;
	struct scst_tgt tgt;
	struct scst_tgt_dev td;
	struct scst_tgt_dev replacement;
	struct scst_session sess;
	u8 tid[TID_COMMON_SIZE];
	struct pr_lvb data;
	struct pr_reg_lvb slot[2];
	struct dlm_ua_lvb ua[3];
	const struct scst_lksb *ua_writer[3];
	int refs[3];
	int allocations;
	u32 fail_read;
	bool fail_data_pw;
	bool fail_reg_nl;
	bool fail_reg_pw;
	bool fail_cr;
	bool busy;
	bool command;
	bool pw;
	bool invalid_data;
	u32 invalid_reg;
	bool peer_gone;
	int probes;
	int done;
	int data_writes;
	int reg_writes;
	int reg_drops;
	bool fail_post;
	bool pre_ex;
	bool post_ex;
	bool suppress_pre;
	bool suppress_post;
	bool outer_held;
	bool fail_post_ex;
	bool fail_pre_ex;
	bool fail_pre_nl;
	bool fail_post_nl;
	int imports;
	int rearms;
	const struct scst_lksb *rearmed_join;
	int rereads;
	int handoffs;
	int toggles;
};

static void dlm_nexus_retry(struct scst_pr_dlm_data *dlm)
{
	struct dlm_ua_node *node = container_of(dlm, struct dlm_ua_node, dlm);

	node->retries++;
}

static void dlm_nexus_rearm(struct scst_pr_dlm_data *dlm)
{
	struct kunit *test = kunit_get_current_test();
	struct dlm_nexus_fixture *f = test->priv;

	KUNIT_EXPECT_PTR_EQ(test, dlm, &f->receiver.dlm);
	f->rearms++;
}

static void dlm_nexus_reread(struct scst_pr_dlm_data *dlm, unsigned long delay)
{
	struct kunit *test = kunit_get_current_test();
	struct dlm_nexus_fixture *f = test->priv;

	if (dlm == &f->receiver.dlm) {
		KUNIT_EXPECT_EQ(test, delay, 0UL);
		return;
	}
	KUNIT_EXPECT_PTR_EQ(test, dlm, &f->sender.dlm);
	KUNIT_EXPECT_EQ(test, delay, (unsigned long)HZ);
	f->rereads++;
}

enum dlm_fixture_lock {
	REG_FIRST = 1,
	REG_SECOND,
	UA_FIRST,
	UA_SECOND,
	UA_OTHER_REG,
	DATA_LOCK,
	OUTER_LOCK,
	PEER_LOCK,
};

static int dlm_nexus_convert(struct dlm_nexus_fixture *f, bool pre, int mode)
{
	struct kunit *test = kunit_get_current_test();
	bool ex = mode == DLM_LOCK_EX;
	bool *fail;

	if (pre)
		fail = ex ? &f->fail_pre_ex : &f->fail_pre_nl;
	else
		fail = ex ? &f->fail_post_ex : &f->fail_post_nl;
	if (*fail) {
		*fail = false;
		return -ENOBUFS;
	}
	KUNIT_EXPECT_TRUE(test, ex || mode == DLM_LOCK_NL);
	if (ex && (pre ? f->pre_ex : f->post_ex)) {
		KUNIT_EXPECT_TRUE(test, f->outer_held);
		if (pre)
			f->suppress_pre = false;
		else
			f->suppress_post = false;
	}
	if (pre)
		f->pre_ex = ex;
	else
		f->post_ex = ex;
	KUNIT_EXPECT_TRUE(test, f->pre_ex || f->post_ex);
	return 0;
}

/* Only a conflicting PR request runs the corresponding receiver worker. */
static int dlm_nexus_notify(struct dlm_nexus_fixture *f, const char *name)
{
	struct kunit *test = kunit_get_current_test();
	struct scst_pr_dlm_data *receiver = &f->receiver.dlm;

	if (!strcmp(name, "pr_pre_23") && f->pre_ex) {
		if (f->suppress_pre)
			return -DLM_ECANCEL;
		scst_pre_upd_work(&receiver->pre_upd_work);
		KUNIT_EXPECT_FALSE(test, f->pre_ex);
	} else if (!strcmp(name, "pr_post_23") && f->post_ex) {
		if (f->suppress_post)
			return -DLM_ECANCEL;
		if (f->fail_post) {
			f->fail_post = false;
			return -ENOBUFS;
		}
		f->imports++;
		scst_copy_from_dlm_work(&receiver->copy_from_dlm_work);
		KUNIT_EXPECT_FALSE(test, f->post_ex);
	}
	return 0;
}

static int dlm_nexus_lock(dlm_lockspace_t *ls, int mode, struct scst_lksb *lksb, int flags,
			  const char *name, void (*bast)(void *, int))
{
	struct kunit *test = kunit_get_current_test();
	struct dlm_nexus_fixture *f = test->priv;
	struct scst_pr_dlm_data *dlm = (void *)ls;
	u32 id = lksb->lksb.sb_lkid;
	void *value;
	size_t len;

	if (lksb == &dlm->pre_join_lksb || lksb == &dlm->post_join_lksb) {
		KUNIT_EXPECT_TRUE(test, f->outer_held);
		KUNIT_EXPECT_EQ(test, flags, DLM_LKF_CONVERT);
		KUNIT_EXPECT_NOT_NULL(test, bast);
		if (mode == DLM_LOCK_NL) {
			KUNIT_EXPECT_PTR_EQ(test, lksb, &dlm->post_join_lksb);
			KUNIT_EXPECT_PTR_EQ(test, f->rearmed_join, &dlm->pre_join_lksb);
			KUNIT_EXPECT_FALSE(test, f->pw);
			return 0;
		}
		KUNIT_EXPECT_EQ(test, mode, DLM_LOCK_EX);
		f->rearmed_join = lksb;
		return 0;
	}
	if (lksb == &dlm->pre_upd_lksb || lksb == &dlm->post_upd_lksb) {
		KUNIT_EXPECT_EQ(test, flags, DLM_LKF_CONVERT);
		KUNIT_EXPECT_NOT_NULL(test, bast);
		KUNIT_EXPECT_PTR_EQ(test, dlm, &f->receiver.dlm);
		return dlm_nexus_convert(f, lksb == &dlm->pre_upd_lksb, mode);
	}
	if (mode == DLM_LOCK_PR) {
		int res;

		KUNIT_EXPECT_FALSE(test, f->pw);
		f->toggles++;
		res = dlm_nexus_notify(f, name);
		if (res)
			return res;
		lksb->lksb.sb_lkid = PEER_LOCK;
		return 0;
	}
	if (name && !strcmp(name, PR_LOCK)) {
		KUNIT_EXPECT_FALSE(test, mutex_is_locked(&dlm->ls_mutex));
		KUNIT_EXPECT_EQ(test, mode, DLM_LOCK_EX);
		KUNIT_EXPECT_EQ(test, id, 0U);
		if (f->command)
			KUNIT_EXPECT_EQ(test, flags, 0);
		else if (!flags)
			KUNIT_EXPECT_GT(test, f->rereads, 0);
		else
			KUNIT_EXPECT_EQ(test, flags, DLM_LKF_NOQUEUE);
		if (f->busy)
			return flags ? -EAGAIN : -ENOBUFS;
		KUNIT_EXPECT_FALSE(test, f->outer_held);
		f->outer_held = true;
		lksb->lksb.sb_lkid = OUTER_LOCK;
		return 0;
	}

	/* Recovery must be able to request the same resource by name. */
	if (!name) {
		KUNIT_FAIL(test, "Missing resource name for lock %u", id);
		return -EINVAL;
	}
	if (!strcmp(name, "pr_reg_00")) {
		if (mode == DLM_LOCK_NL && f->fail_reg_nl) {
			f->fail_reg_nl = false;
			return -ENOBUFS;
		}
		id = REG_FIRST;
	} else if (!strcmp(name, "pr_reg_01")) {
		id = REG_SECOND;
	} else if (!strcmp(name, "pr_ua_0000000000000001_0000")) {
		id = UA_FIRST;
	} else if (!strcmp(name, "pr_ua_0000000000000001_0001")) {
		id = UA_SECOND;
	} else if (!strcmp(name, "pr_ua_0000000000000002_0000")) {
		id = UA_OTHER_REG;
	} else if (!strcmp(name, PR_DATA_LOCK)) {
		id = DATA_LOCK;
	} else {
		KUNIT_FAIL(test, "Unexpected lock %s", name);
		return -EINVAL;
	}
	if (flags & DLM_LKF_CONVERT) {
		KUNIT_EXPECT_EQ(test, lksb->lksb.sb_lkid, id);
	} else {
		if (id >= UA_FIRST && id <= UA_OTHER_REG) {
			if (f->fail_read == id) {
				f->fail_read = 0;
				return -ETIMEDOUT;
			}
			f->refs[id - UA_FIRST]++;
		}
		lksb->lksb.sb_lkid = id;
	}

	switch (id) {
	case REG_FIRST:
	case REG_SECOND:
		lksb->lksb.sb_flags = f->invalid_reg == id ? DLM_SBF_VALNOTVALID : 0;
		if (mode == DLM_LOCK_CR) {
			if (flags & DLM_LKF_VALBLK) {
				f->reg_writes++;
				if (f->invalid_reg == id)
					f->invalid_reg = 0;
			} else {
				f->reg_drops++;
			}
		}
		if (id == REG_FIRST && mode == DLM_LOCK_PW && f->fail_reg_pw) {
			KUNIT_EXPECT_TRUE(test, flags & DLM_LKF_CONVERT);
			f->fail_reg_pw = false;
			return -ETIMEDOUT;
		}
		value = &f->slot[id - REG_FIRST];
		len = sizeof(f->slot[0]);
		break;
	case UA_FIRST:
	case UA_SECOND:
	case UA_OTHER_REG:
		/* CR grants can coexist with a single PW holder. */
		if (mode == DLM_LOCK_PW) {
			KUNIT_EXPECT_NULL(test, f->ua_writer[id - UA_FIRST]);
			f->ua_writer[id - UA_FIRST] = lksb;
		} else {
			KUNIT_EXPECT_EQ(test, mode, DLM_LOCK_CR);
			KUNIT_EXPECT_PTR_EQ(test, f->ua_writer[id - UA_FIRST], lksb);
			f->ua_writer[id - UA_FIRST] = NULL;
		}
		value = &f->ua[id - UA_FIRST];
		len = sizeof(f->ua[0]);
		break;
	case DATA_LOCK:
		if (mode == DLM_LOCK_EX) {
			KUNIT_EXPECT_TRUE(test, f->outer_held);
			/* Only a joining node probes directly from PW. */
			KUNIT_EXPECT_EQ(test, f->pw, !dlm->ls);
			KUNIT_EXPECT_EQ(test, flags, DLM_LKF_CONVERT | DLM_LKF_NOQUEUE);
			f->probes++;
			if (!f->peer_gone)
				return -EAGAIN;
			f->pw = true;
			return 0;
		}
		if (mode == DLM_LOCK_PW && dlm == &f->receiver.dlm && f->fail_data_pw) {
			f->fail_data_pw = false;
			return -ENOBUFS;
		}
		if (mode == DLM_LOCK_CR && f->fail_cr) {
			f->fail_cr = false;
			return -ENOBUFS;
		}
		f->pw = mode == DLM_LOCK_PW;
		lksb->lksb.sb_flags = f->invalid_data ? DLM_SBF_VALNOTVALID : 0;
		if (mode == DLM_LOCK_CR && (flags & DLM_LKF_VALBLK))
			f->data_writes++;
		value = &f->data;
		len = sizeof(f->data);
		break;
	default:
		KUNIT_FAIL(test, "Unknown lock ID %u", id);
		return 0;
	}
	if (flags & DLM_LKF_VALBLK) {
		if (mode == DLM_LOCK_PW)
			memcpy(lksb->lksb.sb_lvbptr, value, len);
		if (mode == DLM_LOCK_CR)
			memcpy(value, lksb->lksb.sb_lvbptr, len);
	}
	return 0;
}

static void dlm_nexus_unlock(dlm_lockspace_t *ls, struct scst_lksb *lksb, const char *name)
{
	struct kunit *test = kunit_get_current_test();
	struct dlm_nexus_fixture *f = test->priv;
	u32 id = lksb->lksb.sb_lkid;

	if (id == OUTER_LOCK) {
		/* A peer requesting PW immediately after handoff must not block. */
		KUNIT_EXPECT_FALSE(test, f->pw);
		KUNIT_EXPECT_TRUE(test, f->outer_held);
		f->outer_held = false;
		f->handoffs++;
	}
	if (id >= UA_FIRST && id <= UA_OTHER_REG) {
		int i = id - UA_FIRST;

		if (f->ua_writer[i] == lksb)
			f->ua_writer[i] = NULL;
		if (!--f->refs[i])
			memset(&f->ua[i], 0, sizeof(f->ua[i]));
	}
	lksb->lksb.sb_lkid = 0;
}

static void dlm_init_node(struct dlm_ua_node *node, u32 local, u32 peer)
{
	struct scst_pr_dlm_data *dlm = &node->dlm;
	struct scst_device *dev = &node->dev;

	scst_pr_init(dev);
	spin_lock_init(&dev->dev_lock);
	INIT_LIST_HEAD(&dev->dev_tgt_dev_list);
	dev->cl_ops = &scst_dlm_cl_ops;
	dev->pr_dlm = dlm;
	dlm->dev = dev;
	dlm->ls = (void *)dlm;
	dlm->local_nodeid = local;
	node->peer = peer;
	dlm->participants = 1;
	dlm->nodeid = &node->peer;
	dlm->pre_upd_lksb.lksb.sb_lkid = 40;
	dlm->pre_join_lksb.lksb.sb_lkid = 41;
	dlm->post_upd_lksb.lksb.sb_lkid = 42;
	dlm->post_join_lksb.lksb.sb_lkid = 43;
	dlm->data_lksb.lksb.sb_lkid = DATA_LOCK;
	dlm->data_lksb.lksb.sb_lvbptr = dlm->lvb;
}

static void dlm_init_mapping(struct dlm_nexus_fixture *f, struct scst_tgt_dev *td)
{
	td->dev = &f->receiver.dev;
	td->sess = &f->sess;
	spin_lock_init(&td->tgt_dev_lock);
	INIT_LIST_HEAD(&td->UA_list);
}

static void dlm_drain_uas(struct scst_tgt_dev *td)
{
	struct scst_tgt_dev_UA *ua, *tmp;

	spin_lock_bh(&td->tgt_dev_lock);
	list_for_each_entry_safe(ua, tmp, &td->UA_list, UA_list_entry)
		scst_tgt_dev_del_free_UA(td, ua);
	spin_unlock_bh(&td->tgt_dev_lock);
}

static void dlm_drop_regs(struct dlm_ua_node *node)
{
	struct scst_device *dev = &node->dev;
	struct scst_dev_registrant *reg, *tmp;

	scst_pr_write_lock(dev);
	list_for_each_entry_safe(reg, tmp, &dev->dev_registrants_list, dev_registrants_list_entry)
		scst_pr_remove_registrant(dev, reg);
	scst_pr_write_unlock(dev);
}

static void dlm_node_cleanup(void *arg)
{
	struct dlm_ua_node *node = arg;

	dlm_drop_regs(node);
	mutex_destroy(&node->dlm.ls_mutex);
	mutex_destroy(&node->dev.dev_pr_mutex);
}

static void dlm_nexus_cleanup(void *arg)
{
	struct dlm_nexus_fixture *f = arg;

	dlm_node_cleanup(&f->sender);
	dlm_node_cleanup(&f->receiver);
	dlm_drain_uas(&f->td);
	dlm_drain_uas(&f->replacement);
}

static struct dlm_nexus_fixture *dlm_nexus_init(struct kunit *test, bool move)
{
	struct dlm_nexus_fixture *f = kunit_kzalloc(test, sizeof(*f), GFP_KERNEL);
	struct pr_reg_lvb *slot;

	KUNIT_ASSERT_NOT_NULL(test, f);
	test->priv = f;
	kunit_activate_static_stub(test, scst_dlm_schedule_ua_retry, dlm_nexus_retry);
	dlm_assert_stub(test, scst_dlm_schedule_ua_retry, dlm_nexus_retry);
	kunit_activate_static_stub(test, scst_dlm_schedule_reread, dlm_nexus_reread);
	dlm_assert_stub(test, scst_dlm_schedule_reread, dlm_nexus_reread);
	kunit_activate_static_stub(test, scst_dlm_lock_wait, dlm_nexus_lock);
	dlm_assert_stub(test, scst_dlm_lock_wait, dlm_nexus_lock);
	kunit_activate_static_stub(test, scst_dlm_remove_lock, dlm_nexus_unlock);
	dlm_assert_stub(test, scst_dlm_remove_lock, dlm_nexus_unlock);

	/* Separate lock classes for synchronous calls into the other node. */
	mutex_init(&f->sender.dlm.ls_mutex);
	mutex_init(&f->receiver.dlm.ls_mutex);
	dlm_init_node(&f->sender, 17, 23);
	dlm_init_node(&f->receiver, 23, 17);
	f->sess.tgt = &f->tgt;
	f->sess.transport_id = f->tid;
	f->sess.init_phase = SCST_SESS_IPH_READY;
	f->tgt.rel_tgt_id = 2;
	dlm_init_mapping(f, &f->td);
	dlm_init_mapping(f, &f->replacement);
	KUNIT_ASSERT_EQ(test, kunit_add_action_or_reset(test, dlm_nexus_cleanup, f), 0);

	/* The ALL_TG_PT creator is on node 17. Port 2 belongs to node 23. */
	f->data.version = SCST_PR_LVB_VERSION;
	f->data.last_reg_id = cpu_to_be64(move ? 2 : 1);
	f->data.nr_registrants = cpu_to_be32(move ? 2 : 1);
	slot = &f->slot[move ? 1 : 0];
	slot->version = SCST_PR_LVB_VERSION;
	slot->reg_id = cpu_to_be64(1);
	slot->registered_by_nodeid = cpu_to_be32(17);
	slot->rel_tgt_id = cpu_to_be16(2);
	slot->key = cpu_to_be64(1);
	if (move) {
		f->slot[0] = *slot;
		f->slot[0].reg_id = cpu_to_be64(2);
		f->slot[0].rel_tgt_id = cpu_to_be16(1);
	}
	return f;
}

static struct scst_dev_registrant *dlm_import(struct dlm_ua_node *node)
{
	struct kunit *test = kunit_get_current_test();
	const struct dlm_nexus_fixture *f = test->priv;
	struct scst_dev_registrant *reg;
	bool modified = false;
	int res;

	mutex_lock(&node->dlm.ls_mutex);
	memcpy(node->dlm.lvb, &f->data, sizeof(f->data));
	res = scst_copy_from_dlm(&node->dev, node->dlm.ls, &modified);
	mutex_unlock(&node->dlm.ls_mutex);
	KUNIT_ASSERT_EQ(test, res, 0);
	scst_pr_write_lock(&node->dev);
	reg = scst_pr_find_reg(&node->dev, f->tid, 2);
	scst_pr_write_unlock(&node->dev);
	KUNIT_ASSERT_NOT_NULL(test, reg);
	return reg;
}

static void dlm_publish(struct dlm_ua_node *node)
{
	struct dlm_nexus_fixture *f = kunit_get_current_test()->priv;

	mutex_lock(&node->dlm.ls_mutex);
	memcpy(node->dlm.lvb, &f->data, sizeof(f->data));
	scst_copy_to_dlm(&node->dev, node->dlm.ls);
	memcpy(&f->data, node->dlm.lvb, sizeof(f->data));
	mutex_unlock(&node->dlm.ls_mutex);
}

static void dlm_send_release(struct dlm_ua_node *node, bool batch)
{
	struct scst_dev_registrant *reg = dlm_import(node);

	scst_pr_write_lock(&node->dev);
	scst_pr_send_ua_reg(&node->dev, reg, scst_sense_reservation_released);
	if (batch)
		scst_pr_send_ua_reg(&node->dev, reg, scst_sense_reservation_preempted);
	scst_pr_write_unlock(&node->dev);
	dlm_publish(node);
}

static void dlm_link_mapping(struct scst_tgt_dev *td)
{
	mutex_lock(&scst_mutex);
	list_add(&td->dev_tgt_dev_list_entry, &td->dev->dev_tgt_dev_list);
	scst_dlm_tgt_dev_linked(td);
	mutex_unlock(&scst_mutex);
}

static void dlm_check_delivery(struct kunit *test, struct scst_tgt_dev *td, bool batch)
{
	struct dlm_nexus_fixture *f = test->priv;
	struct scst_tgt_dev_UA *ua;
	int idx = 0;

	KUNIT_EXPECT_EQ(test, be16_to_cpu(f->slot[0].next_rem_ua_idx), 0);
	KUNIT_EXPECT_EQ(test, be32_to_cpu(f->slot[0].registered_by_nodeid), 23U);
	KUNIT_EXPECT_EQ(test, list_count_nodes(&td->UA_list), batch ? 2U : 1U);
	list_for_each_entry(ua, &td->UA_list, UA_list_entry) {
		KUNIT_EXPECT_EQ(test, ua->UA_sense_buffer[12], 0x2a);
		KUNIT_EXPECT_EQ(test, ua->UA_sense_buffer[13], idx++ ? 0x03 : 0x04);
	}
	dlm_drain_uas(td);
	dlm_import(&f->receiver);
	KUNIT_EXPECT_TRUE(test, list_empty(&td->UA_list));
}

static void scst_dlm_remote_ua_batch_retry(struct kunit *test)
{
	struct dlm_nexus_fixture *f = dlm_nexus_init(test, false);
	struct scst_dev_registrant *reg;

	dlm_link_mapping(&f->td);
	dlm_send_release(&f->sender, true);
	f->fail_read = UA_SECOND;
	reg = dlm_import(&f->receiver);
	KUNIT_EXPECT_EQ(test, reg->next_rem_ua_idx, 2);
	KUNIT_EXPECT_EQ(test, be16_to_cpu(f->slot[0].next_rem_ua_idx), 2);
	KUNIT_EXPECT_TRUE(test, list_empty(&f->td.UA_list));
	KUNIT_EXPECT_EQ(test, f->receiver.retries, 1);
	f->busy = true;
	scst_retry_remote_uas(&f->receiver.dlm.retry_ua_work.work);
	KUNIT_EXPECT_EQ(test, f->handoffs, 0);
	KUNIT_EXPECT_EQ(test, f->receiver.retries, 2);
	KUNIT_EXPECT_TRUE(test, list_empty(&f->td.UA_list));
	f->busy = false;
	f->fail_cr = true;
	scst_retry_remote_uas(&f->receiver.dlm.retry_ua_work.work);
	KUNIT_EXPECT_FALSE(test, f->fail_cr);
	KUNIT_EXPECT_EQ(test, f->handoffs, 1);
	KUNIT_EXPECT_EQ(test, f->receiver.retries, 2);
	KUNIT_EXPECT_EQ(test, f->toggles, 3);
	dlm_check_delivery(test, &f->td, true);
}

static void scst_dlm_ua_unknown_version(struct kunit *test)
{
	struct dlm_nexus_fixture *f = dlm_nexus_init(test, false);
	struct scst_dev_registrant *reg;

	dlm_link_mapping(&f->td);
	dlm_send_release(&f->sender, true);
	KUNIT_ASSERT_EQ(test, f->ua[1].version, 1);
	f->ua[1].version = 2;
	reg = dlm_import(&f->receiver);
	KUNIT_EXPECT_TRUE(test, list_empty(&f->td.UA_list));
	KUNIT_EXPECT_EQ(test, reg->next_rem_ua_idx, 2);
	KUNIT_EXPECT_EQ(test, be16_to_cpu(f->slot[0].next_rem_ua_idx), 2);
	KUNIT_EXPECT_EQ(test, f->receiver.retries, 0);

	f->ua[1].version = 1;
	dlm_import(&f->receiver);
	dlm_check_delivery(test, &f->td, true);
}

static struct scst_tgt_dev_UA *dlm_fail_second_ua(void)
{
	struct dlm_nexus_fixture *f = kunit_get_current_test()->priv;

	if (++f->allocations == 2)
		return NULL;
	return mempool_alloc(scst_ua_mempool, GFP_ATOMIC);
}

static void scst_dlm_ua_rollback(struct kunit *test)
{
	struct dlm_nexus_fixture *f = dlm_nexus_init(test, false);
	struct scst_tgt_dev *td = &f->td;
	struct scst_tgt_dev_UA *original;
	u8 sense[SCST_STANDARD_SENSE_LEN];

	dlm_link_mapping(td);
	dlm_send_release(&f->sender, true);
	scst_set_sense(sense, sizeof(sense), false, scst_sense_reset_UA);
	scst_check_set_UA(td, sense, sizeof(sense), 0);
	KUNIT_ASSERT_TRUE(test, list_is_singular(&td->UA_list));
	original = list_first_entry(&td->UA_list, struct scst_tgt_dev_UA, UA_list_entry);

	kunit_activate_static_stub(test, scst_alloc_ua_entry, dlm_fail_second_ua);
	dlm_assert_stub(test, scst_alloc_ua_entry, dlm_fail_second_ua);
	dlm_import(&f->receiver);
	kunit_deactivate_static_stub(test, scst_alloc_ua_entry);
	KUNIT_EXPECT_EQ(test, f->allocations, 2);
	KUNIT_ASSERT_TRUE(test, list_is_singular(&td->UA_list));
	KUNIT_ASSERT_PTR_EQ(test, td->UA_list.next, &original->UA_list_entry);
	KUNIT_EXPECT_EQ(test, original->UA_sense_buffer[12], 0x29);
	KUNIT_EXPECT_TRUE(test, test_bit(SCST_TGT_DEV_UA_PENDING, &td->tgt_dev_flags));
	KUNIT_EXPECT_EQ(test, be16_to_cpu(f->slot[0].next_rem_ua_idx), 2);
	KUNIT_ASSERT_EQ(test, f->receiver.retries, 1);

	scst_retry_remote_uas(&f->receiver.dlm.retry_ua_work.work);
	KUNIT_ASSERT_PTR_EQ(test, td->UA_list.next, &original->UA_list_entry);
	spin_lock_bh(&td->tgt_dev_lock);
	scst_tgt_dev_del_free_UA(td, original);
	spin_unlock_bh(&td->tgt_dev_lock);
	dlm_check_delivery(test, td, true);
}

static void scst_dlm_ua_local_duplicate(struct kunit *test)
{
	struct dlm_nexus_fixture *f = dlm_nexus_init(test, false);
	struct scst_tgt_dev *td = &f->td;
	const struct list_head *original;
	u8 sense[SCST_STANDARD_SENSE_LEN];

	dlm_link_mapping(td);
	dlm_send_release(&f->sender, true);
	scst_set_sense(sense, sizeof(sense), false, scst_sense_reservation_released);
	scst_check_set_UA(td, sense, sizeof(sense), 0);
	KUNIT_ASSERT_TRUE(test, list_is_singular(&td->UA_list));
	original = td->UA_list.next;

	/* A local match acknowledges the first UA without replacing it. */
	dlm_import(&f->receiver);
	KUNIT_EXPECT_PTR_EQ(test, td->UA_list.next, original);
	KUNIT_EXPECT_EQ(test, f->receiver.retries, 0);
	dlm_check_delivery(test, td, true);
}

static void scst_dlm_ua_registration_isolation(struct kunit *test)
{
	struct scst_session *sess = kunit_kzalloc(test, sizeof(*sess), GFP_KERNEL);
	struct scst_tgt *tgt = kunit_kzalloc(test, sizeof(*tgt), GFP_KERNEL);
	struct dlm_nexus_fixture *f = dlm_nexus_init(test, false);
	struct scst_device *dev = &f->sender.dev;
	struct scst_dev_registrant *first, *second;
	struct scst_tgt_dev *other = &f->replacement;
	struct scst_tgt_dev_UA *ua;

	KUNIT_ASSERT_NOT_NULL(test, sess);
	KUNIT_ASSERT_NOT_NULL(test, tgt);
	sess->tgt = tgt;
	tgt->rel_tgt_id = 1;
	sess->init_phase = SCST_SESS_IPH_READY;
	sess->transport_id = f->tid;
	other->sess = sess;
	memset(f->slot, 0, sizeof(f->slot));
	memset(&f->data, 0, sizeof(f->data));

	/* Allocate both IDs and publish both index-zero UAs in one update. */
	scst_pr_write_lock(dev);
	first = scst_pr_add_registrant(dev, f->tid, 2, cpu_to_be64(11), false);
	second = scst_pr_add_registrant(dev, f->tid, 1, cpu_to_be64(22), false);
	if (first && second) {
		scst_pr_send_ua_reg(dev, first, scst_sense_reservation_released);
		scst_pr_send_ua_reg(dev, second, scst_sense_reservation_preempted);
	}
	scst_pr_write_unlock(dev);
	KUNIT_ASSERT_NOT_NULL(test, first);
	KUNIT_ASSERT_NOT_NULL(test, second);
	dlm_publish(&f->sender);
	KUNIT_EXPECT_EQ(test, be64_to_cpu(f->slot[0].reg_id), 1ULL);
	KUNIT_EXPECT_EQ(test, be64_to_cpu(f->slot[1].reg_id), 2ULL);
	KUNIT_EXPECT_EQ(test, be16_to_cpu(f->slot[0].next_rem_ua_idx), 1);
	KUNIT_EXPECT_EQ(test, be16_to_cpu(f->slot[1].next_rem_ua_idx), 1);

	dlm_link_mapping(&f->td);
	dlm_import(&f->receiver);
	dlm_check_delivery(test, &f->td, false);
	KUNIT_EXPECT_EQ(test, be16_to_cpu(f->slot[1].next_rem_ua_idx), 1);
	dlm_import(&f->sender);
	KUNIT_EXPECT_TRUE(test, list_empty(&first->sent_rem_ua_list));
	KUNIT_EXPECT_TRUE(test, list_is_singular(&second->sent_rem_ua_list));

	dlm_link_mapping(other);
	scst_retry_remote_uas(&f->receiver.dlm.retry_ua_work.work);
	KUNIT_ASSERT_TRUE(test, list_is_singular(&other->UA_list));
	ua = list_first_entry(&other->UA_list, struct scst_tgt_dev_UA, UA_list_entry);
	KUNIT_EXPECT_EQ(test, ua->UA_sense_buffer[12], 0x2a);
	KUNIT_EXPECT_EQ(test, ua->UA_sense_buffer[13], 0x03);
	KUNIT_EXPECT_TRUE(test, list_empty(&f->td.UA_list));
	KUNIT_EXPECT_EQ(test, be16_to_cpu(f->slot[1].next_rem_ua_idx), 0);
}

static void scst_dlm_rejoin_all_registrants(struct kunit *test)
{
	struct dlm_nexus_fixture *f = dlm_nexus_init(test, false);
	struct scst_device *dev = &f->receiver.dev;
	struct scst_cmd *cmd = kunit_kzalloc(test, sizeof(*cmd), GFP_KERNEL);
	struct scst_dev_registrant *reg;
	const struct pr_reg_lvb *lvb;

	KUNIT_ASSERT_NOT_NULL(test, cmd);
	f->data.pr_is_set = 1;
	f->data.pr_type = TYPE_WRITE_EXCLUSIVE_ALL_REG;

	/* The local key survives rejoining the lockspace, but its ID does not. */
	scst_pr_write_lock(dev);
	reg = scst_pr_add_registrant(dev, f->tid, 2, f->slot[0].key, false);
	scst_pr_write_unlock(dev);
	KUNIT_ASSERT_NOT_NULL(test, reg);
	lvb = (const void *)reg->lvb;
	KUNIT_ASSERT_EQ(test, be64_to_cpu(lvb->reg_id), 0ULL);

	reg = dlm_import(&f->receiver);
	lvb = (const void *)reg->lvb;
	KUNIT_EXPECT_EQ(test, be64_to_cpu(lvb->reg_id), 1ULL);
	KUNIT_EXPECT_TRUE(test, dev->pr_is_set);
	KUNIT_EXPECT_EQ(test, dev->pr_type, TYPE_WRITE_EXCLUSIVE_ALL_REG);
	KUNIT_EXPECT_NULL(test, dev->pr_holder);

	/* A different initiator on the same target port cannot write. */
	f->sess.transport_id = kunit_kzalloc(test, TID_COMMON_SIZE, GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, f->sess.transport_id);
	f->sess.transport_id[8] = 1;
	dlm_link_mapping(&f->td);
	KUNIT_ASSERT_NULL(test, f->td.registrant);
	cmd->dev = dev;
	cmd->sess = &f->sess;
	cmd->tgt_dev = &f->td;
	cmd->cdb = cmd->cdb_buf;
	cmd->cdb[0] = WRITE_10;
	cmd->data_direction = SCST_DATA_WRITE;
	KUNIT_EXPECT_FALSE(test, scst_pr_is_cmd_allowed(cmd));
}

/* A PR OUT that conflicts after locking still runs the normal write unlock. */
static void dlm_try_pr_write(struct dlm_ua_node *node, bool expected)
{
	struct kunit *test = kunit_get_current_test();
	struct dlm_nexus_fixture *f = test->priv;
	struct scst_device *dev = &node->dev;
	int writes = f->data_writes;
	struct scst_lksb lock;
	bool granted;

	f->command = true;
	dev->cl_ops->pr_write_lock(dev, &lock);
	granted = !!lock.pr_dlm;
	dev->cl_ops->pr_write_unlock(dev, &lock);
	f->command = false;
	KUNIT_EXPECT_EQ(test, granted, expected);
	KUNIT_EXPECT_EQ(test, f->data_writes, writes + expected);
	KUNIT_EXPECT_FALSE(test, f->outer_held);
	KUNIT_EXPECT_FALSE(test, f->pw);
}

static void scst_dlm_ua_reregister(struct kunit *test)
{
	struct dlm_nexus_fixture *f = dlm_nexus_init(test, false);
	struct scst_device *dev = &f->receiver.dev;
	struct list_head *regs = &f->sender.dev.dev_registrants_list;
	struct scst_dev_registrant *reg;
	const struct pr_reg_lvb *lvb;

	f->fail_read = UA_FIRST;
	dlm_send_release(&f->sender, false);
	KUNIT_ASSERT_EQ(test, f->sender.retries, 1);
	KUNIT_ASSERT_TRUE(test, list_is_singular(regs));
	reg = list_first_entry(regs, struct scst_dev_registrant, dev_registrants_list_entry);
	KUNIT_ASSERT_TRUE(test, list_is_singular(&reg->pending_rem_ua_list));
	KUNIT_ASSERT_EQ(test, be16_to_cpu(f->slot[0].next_rem_ua_idx), 0);

	/* Replace the registration with the same nexus and key before retry. */
	reg = dlm_import(&f->receiver);
	scst_pr_write_lock(dev);
	scst_pr_remove_registrant(dev, reg);
	reg = scst_pr_add_registrant(dev, f->tid, 2, f->slot[0].key, false);
	scst_pr_write_unlock(dev);
	KUNIT_ASSERT_NOT_NULL(test, reg);
	dlm_publish(&f->receiver);
	KUNIT_ASSERT_EQ(test, be64_to_cpu(f->slot[0].reg_id), 2ULL);
	KUNIT_ASSERT_EQ(test, be16_to_cpu(f->slot[0].next_rem_ua_idx), 0);

	/* A local PR OUT wins PR_LOCK before either POST or the UA retry. */
	dlm_try_pr_write(&f->sender, false);
	KUNIT_EXPECT_EQ(test, be64_to_cpu(f->slot[0].reg_id), 2ULL);
	KUNIT_EXPECT_EQ(test, be16_to_cpu(f->slot[0].next_rem_ua_idx), 0);
	KUNIT_EXPECT_EQ(test, f->refs[0], 0);
	scst_retry_remote_uas(&f->sender.dlm.retry_ua_work.work);
	KUNIT_EXPECT_EQ(test, f->handoffs, 2);
	KUNIT_EXPECT_EQ(test, f->sender.retries, 2);
	dlm_try_pr_write(&f->sender, true);
	KUNIT_ASSERT_TRUE(test, list_is_singular(regs));
	reg = list_first_entry(regs, struct scst_dev_registrant, dev_registrants_list_entry);
	lvb = (const void *)reg->lvb;
	KUNIT_EXPECT_EQ(test, be64_to_cpu(lvb->reg_id), 2ULL);
	KUNIT_EXPECT_TRUE(test, list_empty(&reg->pending_rem_ua_list));
	KUNIT_EXPECT_TRUE(test, list_empty(&reg->sent_rem_ua_list));
	KUNIT_EXPECT_EQ(test, be16_to_cpu(f->slot[0].next_rem_ua_idx), 0);
	KUNIT_EXPECT_EQ(test, f->refs[UA_OTHER_REG - UA_FIRST], 0);
	dlm_link_mapping(&f->td);
	reg = dlm_import(&f->receiver);
	KUNIT_EXPECT_PTR_EQ(test, f->td.registrant, reg);
	KUNIT_EXPECT_TRUE(test, list_empty(&f->td.UA_list));
}

static void dlm_unregister_before_retry(struct kunit *test, bool lose_pre)
{
	struct dlm_nexus_fixture *f = dlm_nexus_init(test, false);
	struct scst_cmd *cmd = kunit_kzalloc(test, sizeof(*cmd), GFP_KERNEL);
	struct scst_device *dev = &f->sender.dev;
	struct scst_dev_registrant *reg;
	struct scst_lksb lock;

	KUNIT_ASSERT_NOT_NULL(test, cmd);
	/* Node 23 has an unsent release when node 17 unregisters the nexus. */
	f->fail_read = UA_FIRST;
	dlm_send_release(&f->receiver, false);
	KUNIT_ASSERT_EQ(test, f->receiver.retries, 1);
	f->replacement.dev = dev;
	dlm_link_mapping(&f->replacement);
	reg = dlm_import(&f->sender);
	KUNIT_ASSERT_PTR_EQ(test, f->replacement.registrant, reg);
	cmd->dev = dev;
	cmd->sess = &f->sess;
	cmd->tgt_dev = &f->replacement;
	f->pre_ex = true;
	f->suppress_pre = lose_pre;
	f->fail_post = !lose_pre;
	f->command = true;
	dev->cl_ops->pr_write_lock(dev, &lock);
	if (lock.pr_dlm) {
		u8 params[24] = { [7] = 1 };

		scst_pr_register(cmd, params, sizeof(params));
	}
	dev->cl_ops->pr_write_unlock(dev, &lock);
	f->command = false;
	KUNIT_ASSERT_EQ(test, f->rereads, 1);
	KUNIT_ASSERT_EQ(test, f->post_ex, !lose_pre);
	KUNIT_ASSERT_EQ(test, f->imports, 0);
	KUNIT_ASSERT_EQ(test, be32_to_cpu(f->data.nr_registrants), 0U);
	KUNIT_ASSERT_EQ(test, be32_to_cpu(f->data.pr_generation), 1U);
	KUNIT_ASSERT_EQ(test, be64_to_cpu(f->data.last_reg_id), 1ULL);

	/* Node 23 wins PR_LOCK before either delayed retry runs. */
	dlm_try_pr_write(&f->receiver, false);
	KUNIT_EXPECT_EQ(test, f->receiver.retries, 2);
	KUNIT_EXPECT_EQ(test, be32_to_cpu(f->data.nr_registrants), 0U);
	KUNIT_EXPECT_EQ(test, f->refs[0], 0);
	dlm_link_mapping(&f->td);
	scst_retry_remote_uas(&f->receiver.dlm.retry_ua_work.work);
	KUNIT_EXPECT_NULL(test, f->td.registrant);
	KUNIT_EXPECT_TRUE(test, list_empty(&f->td.UA_list));
	dlm_try_pr_write(&f->receiver, true);
	KUNIT_EXPECT_EQ(test, be32_to_cpu(f->data.nr_registrants), 0U);
	KUNIT_EXPECT_EQ(test, be32_to_cpu(f->data.pr_generation), 1U);
	KUNIT_EXPECT_EQ(test, f->refs[0], 0);
}

static void scst_dlm_unregister_without_post(struct kunit *test)
{
	dlm_unregister_before_retry(test, false);
}

static void scst_dlm_unregister_without_pre(struct kunit *test)
{
	dlm_unregister_before_retry(test, true);
}

static void scst_dlm_move_local_registrant(struct kunit *test)
{
	struct dlm_nexus_fixture *f = dlm_nexus_init(test, true);
	struct scst_device *dev = &f->sender.dev;
	struct scst_dev_registrant *first, *reg;

	dlm_link_mapping(&f->td);
	dlm_send_release(&f->sender, false);
	KUNIT_EXPECT_EQ(test, be16_to_cpu(f->slot[1].next_rem_ua_idx), 1);
	f->fail_read = UA_FIRST;
	reg = dlm_import(&f->receiver);
	KUNIT_EXPECT_EQ(test, reg->dlm_idx, 1);
	KUNIT_EXPECT_EQ(test, f->receiver.retries, 1);

	/* Change the key in place while the original sender holds the UA. */
	reg->key = cpu_to_be64(42);
	dlm_publish(&f->receiver);
	reg = dlm_import(&f->sender);
	KUNIT_EXPECT_EQ(test, be64_to_cpu(reg->key), 42ULL);
	KUNIT_EXPECT_TRUE(test, list_is_singular(&reg->sent_rem_ua_list));
	KUNIT_EXPECT_EQ(test, f->refs[0], 1);

	scst_pr_write_lock(dev);
	first = scst_pr_find_reg(dev, f->tid, 1);
	if (first)
		scst_pr_remove_registrant(dev, first);
	scst_pr_write_unlock(dev);
	dlm_publish(&f->sender);
	KUNIT_ASSERT_EQ(test, be32_to_cpu(f->data.nr_registrants), 1U);
	KUNIT_EXPECT_EQ(test, be64_to_cpu(f->slot[0].reg_id), 1ULL);
	KUNIT_EXPECT_EQ(test, be16_to_cpu(f->slot[0].next_rem_ua_idx), 1);
	KUNIT_EXPECT_EQ(test, be32_to_cpu(f->slot[0].registered_by_nodeid), 23U);
	scst_retry_remote_uas(&f->receiver.dlm.retry_ua_work.work);
	dlm_check_delivery(test, &f->td, false);
}

/* Node 17 holds the reservation on port 1. Node 23 has a copy of both keys. */
static struct scst_dev_registrant *dlm_init_reservation(struct kunit *test,
							struct dlm_nexus_fixture *f,
							struct scst_cmd *cmd)
{
	struct scst_device *dev = &f->sender.dev;
	struct scst_dev_registrant *reg;

	KUNIT_ASSERT_NOT_NULL(test, cmd);
	f->data.pr_is_set = 1;
	f->data.pr_type = TYPE_WRITE_EXCLUSIVE_REGONLY;
	f->slot[0].is_holder = 1;
	f->slot[0].key = cpu_to_be64(2);
	/* Keep the old holder's slot alive on the disconnected peer. */
	dlm_import(&f->receiver);
	f->tgt.rel_tgt_id = 1;
	f->replacement.dev = dev;
	dlm_link_mapping(&f->replacement);
	reg = dlm_import(&f->sender);
	KUNIT_ASSERT_NOT_NULL(test, dev->pr_holder);
	KUNIT_ASSERT_PTR_EQ(test, dev->pr_holder, f->replacement.registrant);
	KUNIT_ASSERT_PTR_NE(test, dev->pr_holder, reg);

	cmd->dev = dev;
	cmd->sess = &f->sess;
	cmd->tgt_dev = &f->replacement;
	return reg;
}

static void scst_dlm_release_without_pre(struct kunit *test)
{
	struct dlm_nexus_fixture *f = dlm_nexus_init(test, true);
	struct scst_device *dev = &f->sender.dev;
	struct scst_cmd *cmd = kunit_kzalloc(test, sizeof(*cmd), GFP_KERNEL);
	struct scst_tgt_dev_UA *ua;
	struct scst_lksb lock;

	dlm_init_reservation(test, f, cmd);
	cmd->cdb = cmd->cdb_buf;
	cmd->cdb[2] = TYPE_WRITE_EXCLUSIVE_REGONLY;
	f->pre_ex = true;
	f->suppress_pre = true;
	f->command = true;
	dev->cl_ops->pr_write_lock(dev, &lock);
	if (lock.pr_dlm) {
		u8 params[24] = { [7] = 2 };

		scst_pr_release(cmd, params, sizeof(params));
	}
	dev->cl_ops->pr_write_unlock(dev, &lock);
	f->command = false;
	KUNIT_ASSERT_EQ(test, f->rereads, 1);
	KUNIT_ASSERT_EQ(test, f->imports, 0);
	KUNIT_ASSERT_FALSE(test, f->data.pr_is_set);
	KUNIT_ASSERT_FALSE(test, f->slot[0].is_holder);
	KUNIT_ASSERT_EQ(test, be32_to_cpu(f->data.pr_generation), 0U);
	KUNIT_ASSERT_EQ(test, be64_to_cpu(f->data.last_reg_id), 2ULL);
	KUNIT_ASSERT_EQ(test, be16_to_cpu(f->slot[1].next_rem_ua_idx), 1);

	/* Node 23 still sees the old holder and wins PR_LOCK before the retry. */
	KUNIT_ASSERT_NOT_NULL(test, f->receiver.dev.pr_holder);
	KUNIT_ASSERT_FALSE(test, f->receiver.dlm.import_pending);
	dlm_try_pr_write(&f->receiver, false);
	KUNIT_EXPECT_FALSE(test, f->data.pr_is_set);
	KUNIT_EXPECT_FALSE(test, f->slot[0].is_holder);
	KUNIT_ASSERT_EQ(test, f->receiver.retries, 1);

	list_del(&f->replacement.dev_tgt_dev_list_entry);
	f->tgt.rel_tgt_id = 2;
	dlm_link_mapping(&f->td);
	scst_retry_remote_uas(&f->receiver.dlm.retry_ua_work.work);
	KUNIT_EXPECT_FALSE(test, f->receiver.dev.pr_is_set);
	KUNIT_EXPECT_NULL(test, f->receiver.dev.pr_holder);
	KUNIT_EXPECT_EQ(test, be16_to_cpu(f->slot[1].next_rem_ua_idx), 0);
	KUNIT_ASSERT_TRUE(test, list_is_singular(&f->td.UA_list));
	ua = list_first_entry(&f->td.UA_list, struct scst_tgt_dev_UA, UA_list_entry);
	KUNIT_EXPECT_EQ(test, ua->UA_sense_buffer[12], 0x2a);
	KUNIT_EXPECT_EQ(test, ua->UA_sense_buffer[13], 0x04);
	dlm_drain_uas(&f->td);
	dlm_try_pr_write(&f->receiver, true);
	KUNIT_EXPECT_FALSE(test, f->data.pr_is_set);
	KUNIT_EXPECT_FALSE(test, f->slot[0].is_holder);
	dlm_import(&f->receiver);
	KUNIT_EXPECT_TRUE(test, list_empty(&f->td.UA_list));
}

static void dlm_change_spc2_reservation(struct dlm_nexus_fixture *f, bool reserve)
{
	struct scst_device *dev = &f->sender.dev;
	struct scst_lksb lock;

	f->command = true;
	scst_res_lock(dev, &lock);
	if (reserve)
		scst_reserve_dev(dev, &f->sess);
	else
		scst_clear_dev_reservation(dev);
	scst_res_unlock(dev, &lock);
	f->command = false;
}

static void scst_dlm_spc2_without_pre(struct kunit *test)
{
	struct dlm_nexus_fixture *f = dlm_nexus_init(test, false);
	struct dlm_ua_node *peer = &f->receiver;

	f->data.nr_registrants = 0;
	f->data.last_reg_id = 0;
	f->pre_ex = true;
	f->suppress_pre = true;
	dlm_change_spc2_reservation(f, true);
	KUNIT_ASSERT_EQ(test, f->rereads, 1);
	KUNIT_ASSERT_EQ(test, f->imports, 0);
	KUNIT_ASSERT_FALSE(test, scst_dev_reserved(&peer->dev));
	KUNIT_ASSERT_FALSE(test, peer->dlm.import_pending);
	KUNIT_ASSERT_EQ(test, be64_to_cpu(f->data.pr_revision), 0ULL);

	/* Node 23 must not clear node 17's reservation on PR OUT unlock. */
	dlm_try_pr_write(peer, false);
	KUNIT_EXPECT_EQ(test, be32_to_cpu(f->data.reserved_by_nodeid), 17U);
	KUNIT_EXPECT_EQ(test, be32_to_cpu(f->data.res_generation), 1U);
	KUNIT_ASSERT_EQ(test, peer->retries, 1);
	scst_retry_remote_uas(&peer->dlm.retry_ua_work.work);
	KUNIT_ASSERT_EQ(test, peer->dlm.reserved_by_nodeid, 17U);
	KUNIT_ASSERT_EQ(test, peer->dlm.res_generation, 1U);

	/* The reservation may also arrive between the initial check and PR_LOCK. */
	dlm_try_pr_write(peer, false);
	dlm_change_spc2_reservation(f, false);
	scst_retry_remote_uas(&peer->dlm.retry_ua_work.work);
	KUNIT_ASSERT_FALSE(test, scst_dev_reserved(&peer->dev));

	/* Miss both RESERVE and RELEASE. Only the generation changed. */
	dlm_change_spc2_reservation(f, true);
	dlm_change_spc2_reservation(f, false);
	KUNIT_ASSERT_EQ(test, f->imports, 0);
	KUNIT_ASSERT_EQ(test, be32_to_cpu(f->data.reserved_by_nodeid), 0U);
	dlm_try_pr_write(peer, false);
	KUNIT_EXPECT_EQ(test, be32_to_cpu(f->data.res_generation), 2U);
	KUNIT_ASSERT_EQ(test, peer->retries, 3);
	scst_retry_remote_uas(&peer->dlm.retry_ua_work.work);
	dlm_try_pr_write(peer, true);
	KUNIT_EXPECT_EQ(test, be32_to_cpu(f->data.res_generation), 2U);
}

static void dlm_nexus_done(struct scst_cmd *cmd, int next_state, enum scst_exec_context context)
{
	struct dlm_nexus_fixture *f = kunit_get_current_test()->priv;

	f->done++;
}

static void scst_dlm_register_without_pre(struct kunit *test)
{
	struct dlm_nexus_fixture *f = dlm_nexus_init(test, false);
	struct scst_cmd *cmd = kunit_kzalloc(test, sizeof(*cmd), GFP_KERNEL);
	struct scst_device *dev = &f->sender.dev;
	struct dlm_ua_node *peer = &f->receiver;
	struct scst_lksb lock;
	bool granted;

	KUNIT_ASSERT_NOT_NULL(test, cmd);
	f->data.nr_registrants = 0;
	f->data.last_reg_id = 0;
	f->replacement.dev = dev;
	dlm_link_mapping(&f->replacement);
	cmd->dev = dev;
	cmd->sess = &f->sess;
	cmd->tgt_dev = &f->replacement;
	f->pre_ex = true;
	f->suppress_pre = true;
	f->command = true;
	dev->cl_ops->pr_write_lock(dev, &lock);
	if (lock.pr_dlm) {
		u8 params[24] = { [15] = 7 };

		scst_pr_register(cmd, params, sizeof(params));
	}
	dev->cl_ops->pr_write_unlock(dev, &lock);
	KUNIT_ASSERT_EQ(test, f->rereads, 1);
	KUNIT_ASSERT_EQ(test, f->imports, 0);
	KUNIT_ASSERT_TRUE(test, list_empty(&peer->dev.dev_registrants_list));
	KUNIT_ASSERT_EQ(test, be32_to_cpu(f->data.nr_registrants), 1U);

	/* Node 23 sees no registrations until it takes PR_LOCK. */
	cmd->dev = &peer->dev;
	cmd->tgt_dev = &f->td;
	cmd->cdb = cmd->cdb_buf;
	cmd->cdb[0] = RESERVE_6;
	cmd->scst_cmd_done = dlm_nexus_done;
	KUNIT_EXPECT_EQ(test, scst_reserve_local(cmd), SCST_EXEC_COMPLETED);
	f->command = false;
	KUNIT_EXPECT_EQ(test, cmd->status, SAM_STAT_BUSY);
	KUNIT_EXPECT_EQ(test, f->done, 1);
	KUNIT_EXPECT_FALSE(test, scst_dev_reserved(&peer->dev));
	KUNIT_ASSERT_EQ(test, peer->retries, 1);
	scst_retry_remote_uas(&peer->dlm.retry_ua_work.work);
	KUNIT_ASSERT_TRUE(test, list_is_singular(&peer->dev.dev_registrants_list));

	/* An import can also finish between the list check and PR_LOCK. */
	f->command = true;
	scst_res_lock(&peer->dev, &lock);
	granted = !!lock.pr_dlm;
	scst_res_unlock(&peer->dev, &lock);
	KUNIT_EXPECT_FALSE(test, granted);
	KUNIT_EXPECT_EQ(test, peer->retries, 1);
	KUNIT_EXPECT_EQ(test, f->data_writes, 1);
	KUNIT_EXPECT_EQ(test, be64_to_cpu(f->slot[0].key), 7ULL);
	KUNIT_EXPECT_EQ(test, be32_to_cpu(f->data.reserved_by_nodeid), 0U);
	KUNIT_EXPECT_EQ(test, be32_to_cpu(f->data.res_generation), 0U);
}

static void dlm_expect_pr_hardware_error(struct kunit *test)
{
	struct dlm_nexus_fixture *f = test->priv;
	struct scst_cmd *cmd = kunit_kzalloc(test, sizeof(*cmd), GFP_KERNEL);
	struct dlm_ua_node *peer = &f->receiver;
	u8 *buf = kunit_kzalloc(test, 24, GFP_KERNEL);
	struct scatterlist sg;
	int probes = f->probes;
	int done = f->done;
	int reg_writes = f->reg_writes;
	int data_writes = f->data_writes;

	KUNIT_ASSERT_NOT_NULL(test, cmd);
	KUNIT_ASSERT_NOT_NULL(test, buf);
	cmd->sense = kunit_kzalloc(test, SCST_SENSE_BUFFERSIZE, GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, cmd->sense);
	cmd->sense_buflen = SCST_SENSE_BUFFERSIZE;
	cmd->dev = &peer->dev;
	cmd->sess = &f->sess;
	cmd->tgt_dev = &f->td;
	cmd->scst_cmd_done = dlm_nexus_done;
	cmd->cdb = cmd->cdb_buf;
	cmd->cdb[0] = PERSISTENT_RESERVE_OUT;
	cmd->cdb[1] = PR_RESERVE;
	sg_init_one(&sg, buf, 24);
	cmd->sg = &sg;
	cmd->sg_cnt = 1;
	cmd->bufflen = 24;
	cmd->data_direction = SCST_DATA_WRITE;

	f->command = true;
	KUNIT_EXPECT_EQ(test, scst_persistent_reserve_out_local(cmd), SCST_EXEC_COMPLETED);
	f->command = false;
	KUNIT_EXPECT_EQ(test, f->done, done + 1);
	KUNIT_EXPECT_EQ(test, cmd->status, SAM_STAT_CHECK_CONDITION);
	KUNIT_EXPECT_TRUE(test, scst_analyze_sense(cmd->sense, cmd->sense_valid_len,
						   SCST_SENSE_ALL_VALID,
						   SCST_LOAD_SENSE(scst_sense_hardw_error)));
	KUNIT_EXPECT_EQ(test, f->probes, probes + f->invalid_data);
	KUNIT_EXPECT_EQ(test, peer->retries, 1);
	KUNIT_EXPECT_EQ(test, f->data_writes, data_writes);
	KUNIT_EXPECT_EQ(test, f->reg_writes, reg_writes);
	KUNIT_EXPECT_FALSE(test, f->outer_held);
	KUNIT_EXPECT_FALSE(test, f->pw);
}

static int dlm_join_receiver(struct dlm_nexus_fixture *f)
{
	struct scst_pr_dlm_data *dlm = &f->receiver.dlm;
	dlm_lockspace_t *ls = (void *)dlm;
	int res;

	dlm->ls = NULL;
	dlm->data_lksb.lksb.sb_lkid = 0;
	f->outer_held = true;
	mutex_lock(&dlm->ls_mutex);
	res = scst_dlm_join_data(dlm->dev, ls);
	if (!res)
		dlm->ls = ls;
	mutex_unlock(&dlm->ls_mutex);
	f->outer_held = false;
	return res;
}

static void scst_dlm_join_after_departure(struct kunit *test)
{
	struct dlm_nexus_fixture *f = dlm_nexus_init(test, false);
	struct scst_device *dev = &f->receiver.dev;
	int writes;

	/* The surviving node retains CR and the recovered bytes are nonzero. */
	f->data.pr_is_set = 1;
	f->data.pr_type = TYPE_WRITE_EXCLUSIVE_ALL_REG;
	dlm_import(&f->sender);
	writes = f->reg_writes;
	f->invalid_data = true;
	KUNIT_EXPECT_EQ(test, dlm_join_receiver(f), -ENOTRECOVERABLE);
	KUNIT_EXPECT_FALSE(test, f->pw);
	KUNIT_EXPECT_TRUE(test, list_empty(&dev->dev_registrants_list));
	KUNIT_EXPECT_EQ(test, f->data_writes, 0);
	KUNIT_EXPECT_EQ(test, f->reg_writes, writes);
	KUNIT_EXPECT_EQ(test, be32_to_cpu(f->data.nr_registrants), 1U);
	KUNIT_EXPECT_TRUE(test, f->data.pr_is_set);

	/* Repair of the data alone cannot make an invalid slot readable. */
	f->invalid_data = false;
	f->invalid_reg = REG_FIRST;
	KUNIT_EXPECT_EQ(test, dlm_join_receiver(f), -ENOTRECOVERABLE);
	KUNIT_EXPECT_FALSE(test, f->pw);
	KUNIT_EXPECT_EQ(test, f->data_writes, 0);
	KUNIT_EXPECT_EQ(test, f->reg_writes, writes);
	f->invalid_reg = 0;
	KUNIT_ASSERT_EQ(test, dlm_join_receiver(f), 0);
	KUNIT_EXPECT_TRUE(test, dev->pr_is_set);
	KUNIT_EXPECT_TRUE(test, list_is_singular(&dev->dev_registrants_list));
	KUNIT_EXPECT_FALSE(test, f->receiver.dlm.import_pending);
	KUNIT_EXPECT_FALSE(test, f->pw);
}

static void scst_dlm_join_empty_data(struct kunit *test)
{
	struct dlm_nexus_fixture *f = dlm_nexus_init(test, false);

	memset(&f->data, 0, sizeof(f->data));
	KUNIT_EXPECT_EQ(test, dlm_join_receiver(f), -EAGAIN);
	KUNIT_EXPECT_EQ(test, f->probes, 1);
	KUNIT_EXPECT_EQ(test, f->data_writes, 0);
	KUNIT_EXPECT_FALSE(test, f->pw);

	f->peer_gone = true;
	KUNIT_ASSERT_EQ(test, dlm_join_receiver(f), 0);
	KUNIT_EXPECT_EQ(test, f->probes, 2);
	KUNIT_EXPECT_EQ(test, f->data_writes, 1);
	KUNIT_EXPECT_EQ(test, f->data.version, SCST_PR_LVB_VERSION);
	KUNIT_EXPECT_FALSE(test, f->pw);
}

static void scst_dlm_invalid_data_after_departure(struct kunit *test)
{
	struct dlm_nexus_fixture *f = dlm_nexus_init(test, false);
	struct dlm_ua_node *peer = &f->receiver;

	/* A failed EX probe leaves open the possibility of peer repair. */
	dlm_import(peer);
	f->invalid_data = true;
	dlm_try_pr_write(peer, false);
	KUNIT_ASSERT_EQ(test, f->probes, 1);
	KUNIT_ASSERT_EQ(test, peer->retries, 1);

	/* The master leaves before the retry. The bytes still match our cache. */
	f->peer_gone = true;
	scst_retry_remote_uas(&peer->dlm.retry_ua_work.work);
	KUNIT_EXPECT_EQ(test, f->probes, 2);
	KUNIT_EXPECT_EQ(test, peer->retries, 1);
	dlm_expect_pr_hardware_error(test);

	/* A valid LVB allows commands to resume without recreating the device. */
	f->invalid_data = false;
	dlm_try_pr_write(peer, true);
}

static void scst_dlm_invalid_reg_after_departure(struct kunit *test)
{
	struct dlm_nexus_fixture *f = dlm_nexus_init(test, false);
	struct dlm_ua_node *peer = &f->receiver;

	/* Both nodes retain the UA while the recipient is disconnected. */
	dlm_send_release(&f->sender, false);
	dlm_send_release(peer, false);
	dlm_drop_regs(&f->sender);
	f->peer_gone = true;
	f->invalid_reg = REG_FIRST;
	dlm_link_mapping(&f->td);
	KUNIT_ASSERT_EQ(test, peer->retries, 1);
	scst_retry_remote_uas(&peer->dlm.retry_ua_work.work);
	KUNIT_ASSERT_EQ(test, f->probes, 0);
	KUNIT_EXPECT_EQ(test, peer->retries, 1);

	/* A valid data LVB alone cannot make the table writable. */
	dlm_expect_pr_hardware_error(test);
	KUNIT_EXPECT_EQ(test, be16_to_cpu(f->slot[0].next_rem_ua_idx), 1);
	KUNIT_EXPECT_TRUE(test, list_empty(&f->td.UA_list));

	/* A returning peer cannot certify a cached tail. Require a full import. */
	f->peer_gone = false;
	dlm_expect_pr_hardware_error(test);
	f->invalid_reg = 0;
	scst_retry_remote_uas(&peer->dlm.retry_ua_work.work);
	dlm_check_delivery(test, &f->td, false);
	dlm_try_pr_write(peer, true);
}

static void dlm_ack_before_departure(struct kunit *test)
{
	struct dlm_nexus_fixture *f = test->priv;

	/* The departing node acknowledges the UA before notifying its sender. */
	dlm_send_release(&f->receiver, false);
	KUNIT_ASSERT_EQ(test, be16_to_cpu(f->slot[1].next_rem_ua_idx), 1);
	f->replacement.dev = &f->sender.dev;
	dlm_link_mapping(&f->replacement);
	dlm_import(&f->sender);
	KUNIT_ASSERT_TRUE(test, list_is_singular(&f->replacement.UA_list));
	KUNIT_ASSERT_EQ(test, be16_to_cpu(f->slot[1].next_rem_ua_idx), 0);
	dlm_drain_uas(&f->replacement);
	dlm_drop_regs(&f->sender);
	KUNIT_ASSERT_EQ(test, f->refs[0], 1);
	f->invalid_reg = REG_SECOND;
}

static void scst_dlm_invalid_reg_before_retry(struct kunit *test)
{
	struct dlm_nexus_fixture *f = dlm_nexus_init(test, true);
	struct dlm_ua_node *peer = &f->receiver;

	/* PR OUT wins PR_LOCK before the reconnect worker reads the second slot. */
	dlm_ack_before_departure(test);
	f->peer_gone = true;
	dlm_link_mapping(&f->td);
	KUNIT_ASSERT_EQ(test, peer->retries, 1);
	KUNIT_ASSERT_FALSE(test, peer->dlm.invalid_reg_lvb);
	dlm_expect_pr_hardware_error(test);
	KUNIT_EXPECT_EQ(test, f->reg_drops, 2);
	KUNIT_EXPECT_TRUE(test, peer->dlm.invalid_reg_lvb);
	KUNIT_EXPECT_EQ(test, be16_to_cpu(f->slot[1].next_rem_ua_idx), 0);

	/* Importing the repaired slot must not replay the acknowledged UA. */
	f->invalid_reg = 0;
	scst_retry_remote_uas(&peer->dlm.retry_ua_work.work);
	KUNIT_EXPECT_TRUE(test, list_empty(&f->td.UA_list));
	KUNIT_EXPECT_EQ(test, f->refs[0], 0);
	dlm_try_pr_write(peer, true);
}

static void scst_dlm_retry_slot_after_unregister(struct kunit *test)
{
	struct dlm_nexus_fixture *f = dlm_nexus_init(test, true);
	struct scst_device *dev = &f->sender.dev;
	struct scst_cmd *cmd = kunit_kzalloc(test, sizeof(*cmd), GFP_KERNEL);
	struct scst_dev_registrant *reg;
	u8 params[24] = { [7] = 2 };

	reg = dlm_init_reservation(test, f, cmd);
	scst_pr_write_lock(dev);
	scst_pr_register(cmd, params, sizeof(params));
	scst_pr_write_unlock(dev);
	KUNIT_ASSERT_FALSE(test, dev->pr_is_set);
	KUNIT_ASSERT_TRUE(test, list_is_singular(&reg->pending_rem_ua_list));

	/* Fail each destination request once, then force a real UA retry. */
	f->fail_reg_nl = true;
	f->fail_reg_pw = true;
	f->fail_read = UA_FIRST;
	dlm_publish(&f->sender);
	KUNIT_EXPECT_FALSE(test, f->fail_reg_nl);
	KUNIT_EXPECT_FALSE(test, f->fail_reg_pw);
	KUNIT_EXPECT_EQ(test, f->fail_read, 0U);
	KUNIT_ASSERT_EQ(test, be32_to_cpu(f->data.nr_registrants), 1U);
	KUNIT_EXPECT_FALSE(test, f->data.pr_is_set);
	KUNIT_EXPECT_FALSE(test, f->slot[0].is_holder);
	KUNIT_EXPECT_EQ(test, be64_to_cpu(f->slot[0].reg_id), 1ULL);
	KUNIT_ASSERT_EQ(test, f->sender.retries, 1);
	scst_retry_remote_uas(&f->sender.dlm.retry_ua_work.work);
	KUNIT_EXPECT_FALSE(test, dev->pr_is_set);
	KUNIT_EXPECT_NULL(test, dev->pr_holder);
	KUNIT_ASSERT_TRUE(test, list_is_singular(&dev->dev_registrants_list));
	reg = list_first_entry(&dev->dev_registrants_list, struct scst_dev_registrant,
			       dev_registrants_list_entry);
	KUNIT_EXPECT_EQ(test, be64_to_cpu(reg->key), 1ULL);
	KUNIT_EXPECT_TRUE(test, list_is_singular(&reg->sent_rem_ua_list));
	KUNIT_EXPECT_EQ(test, be16_to_cpu(f->slot[0].next_rem_ua_idx), 1);

	reg = dlm_import(&f->receiver);
	KUNIT_EXPECT_FALSE(test, f->receiver.dev.pr_is_set);
	KUNIT_EXPECT_EQ(test, be64_to_cpu(reg->key), 1ULL);
	KUNIT_EXPECT_EQ(test, reg->dlm_idx, 0);
	list_del(&f->replacement.dev_tgt_dev_list_entry);
	f->tgt.rel_tgt_id = 2;
	dlm_link_mapping(&f->td);
	KUNIT_ASSERT_EQ(test, f->receiver.retries, 1);
	scst_retry_remote_uas(&f->receiver.dlm.retry_ua_work.work);
	dlm_check_delivery(test, &f->td, false);
}

static void scst_dlm_move_before_notification(struct kunit *test)
{
	struct dlm_nexus_fixture *f = dlm_nexus_init(test, true);
	struct scst_device *dev = &f->receiver.dev;
	struct scst_dev_registrant *first, *reg;

	/* Fail the first send while the recipient is disconnected. */
	f->fail_read = UA_FIRST;
	dlm_send_release(&f->sender, false);
	KUNIT_ASSERT_EQ(test, f->sender.retries, 1);
	reg = dlm_import(&f->receiver);
	KUNIT_ASSERT_EQ(test, reg->dlm_idx, 1);
	KUNIT_ASSERT_EQ(test, reg->next_rem_ua_idx, 0);

	/* The sender publishes during import but has not notified us yet. */
	dlm_import(&f->sender);
	KUNIT_ASSERT_EQ(test, be16_to_cpu(f->slot[1].next_rem_ua_idx), 1);
	KUNIT_ASSERT_EQ(test, f->refs[0], 1);
	KUNIT_EXPECT_EQ(test, reg->next_rem_ua_idx, 0);
	scst_pr_write_lock(dev);
	first = scst_pr_find_reg(dev, f->tid, 1);
	if (first)
		scst_pr_remove_registrant(dev, first);
	scst_pr_write_unlock(dev);
	dlm_publish(&f->receiver);
	KUNIT_ASSERT_EQ(test, be64_to_cpu(f->slot[0].reg_id), 1ULL);
	KUNIT_EXPECT_EQ(test, be16_to_cpu(f->slot[0].next_rem_ua_idx), 1);
	dlm_import(&f->sender);
	KUNIT_EXPECT_EQ(test, f->refs[0], 1);

	dlm_link_mapping(&f->td);
	KUNIT_EXPECT_EQ(test, f->receiver.retries, 1);
	scst_retry_remote_uas(&f->receiver.dlm.retry_ua_work.work);
	dlm_check_delivery(test, &f->td, false);
	dlm_import(&f->sender);
	KUNIT_EXPECT_EQ(test, f->refs[0], 0);
}

static void scst_dlm_ua_reconnect(struct kunit *test)
{
	struct dlm_nexus_fixture *f = dlm_nexus_init(test, false);
	struct scst_dev_registrant *reg;

	dlm_link_mapping(&f->td);
	dlm_send_release(&f->sender, false);
	f->fail_read = UA_FIRST;
	reg = dlm_import(&f->receiver);
	mutex_lock(&scst_mutex);
	list_del(&f->td.dev_tgt_dev_list_entry);
	scst_pr_clear_tgt_dev(&f->td);
	mutex_unlock(&scst_mutex);
	scst_retry_remote_uas(&f->receiver.dlm.retry_ua_work.work);
	KUNIT_EXPECT_NULL(test, reg->tgt_dev);
	KUNIT_EXPECT_EQ(test, f->receiver.retries, 1);

	/* The early association alone must not acknowledge before attach. */
	mutex_lock(&scst_mutex);
	KUNIT_EXPECT_EQ(test, scst_pr_init_tgt_dev(&f->td), 0);
	mutex_unlock(&scst_mutex);
	dlm_import(&f->receiver);
	KUNIT_EXPECT_EQ(test, be16_to_cpu(f->slot[0].next_rem_ua_idx), 1);
	KUNIT_EXPECT_TRUE(test, list_empty(&f->td.UA_list));
	f->sess.init_phase = SCST_SESS_IPH_INITING;
	dlm_link_mapping(&f->td);
	KUNIT_EXPECT_EQ(test, f->receiver.retries, 2);
	scst_retry_remote_uas(&f->receiver.dlm.retry_ua_work.work);
	KUNIT_EXPECT_EQ(test, f->receiver.retries, 3);
	KUNIT_EXPECT_EQ(test, be16_to_cpu(f->slot[0].next_rem_ua_idx), 1);
	f->sess.init_phase = SCST_SESS_IPH_READY;
	scst_retry_remote_uas(&f->receiver.dlm.retry_ua_work.work);
	dlm_check_delivery(test, &f->td, false);
}

static void scst_dlm_ua_after_lun_replace(struct kunit *test)
{
	struct dlm_nexus_fixture *f = dlm_nexus_init(test, false);

	dlm_link_mapping(&f->td);
	dlm_send_release(&f->sender, false);
	f->fail_read = UA_FIRST;
	dlm_import(&f->receiver);
	list_del(&f->td.dev_tgt_dev_list_entry);
	set_bit(SCST_TGT_DEV_UNLINKED, &f->td.tgt_dev_flags);
	scst_retry_remote_uas(&f->receiver.dlm.retry_ua_work.work);
	KUNIT_EXPECT_EQ(test, be16_to_cpu(f->slot[0].next_rem_ua_idx), 1);
	dlm_link_mapping(&f->replacement);
	KUNIT_EXPECT_EQ(test, f->receiver.retries, 2);
	scst_retry_remote_uas(&f->receiver.dlm.retry_ua_work.work);
	KUNIT_EXPECT_TRUE(test, list_empty(&f->td.UA_list));
	dlm_check_delivery(test, &f->replacement, false);
}

static void scst_dlm_login_after_sender_exit(struct kunit *test)
{
	struct dlm_nexus_fixture *f = dlm_nexus_init(test, false);

	dlm_send_release(&f->sender, false);
	dlm_send_release(&f->receiver, false);
	KUNIT_EXPECT_EQ(test, f->refs[0], 2);
	KUNIT_EXPECT_NULL(test, f->ua_writer[0]);
	KUNIT_EXPECT_EQ(test, be16_to_cpu(f->slot[0].next_rem_ua_idx), 1);
	dlm_drop_regs(&f->sender);
	KUNIT_EXPECT_EQ(test, f->refs[0], 1);
	KUNIT_EXPECT_NULL(test, f->ua_writer[0]);
	dlm_link_mapping(&f->td);
	KUNIT_EXPECT_EQ(test, f->receiver.retries, 1);
	scst_retry_remote_uas(&f->receiver.dlm.retry_ua_work.work);
	dlm_check_delivery(test, &f->td, false);
	KUNIT_EXPECT_EQ(test, f->refs[0], 0);
}

static void scst_dlm_ua_after_gap(struct kunit *test)
{
	struct dlm_nexus_fixture *f = dlm_nexus_init(test, false);
	struct scst_device *dev = &f->receiver.dev;
	struct scst_dev_registrant *reg;
	struct scst_tgt_dev_UA *ua;

	/* Only the second UA has another publisher when the sender exits. */
	dlm_send_release(&f->sender, true);
	reg = dlm_import(&f->receiver);
	scst_pr_write_lock(dev);
	scst_pr_send_ua_reg(dev, reg, scst_sense_reservation_preempted);
	scst_pr_write_unlock(dev);
	dlm_publish(&f->receiver);
	dlm_drop_regs(&f->sender);
	KUNIT_ASSERT_EQ(test, f->refs[0], 0);
	KUNIT_ASSERT_EQ(test, f->refs[1], 1);
	KUNIT_ASSERT_EQ(test, be16_to_cpu(f->slot[0].next_rem_ua_idx), 2);

	dlm_link_mapping(&f->td);
	scst_retry_remote_uas(&f->receiver.dlm.retry_ua_work.work);
	KUNIT_ASSERT_TRUE(test, list_is_singular(&f->td.UA_list));
	ua = list_first_entry(&f->td.UA_list, struct scst_tgt_dev_UA, UA_list_entry);
	KUNIT_EXPECT_EQ(test, ua->UA_sense_buffer[12], 0x2a);
	KUNIT_EXPECT_EQ(test, ua->UA_sense_buffer[13], 0x03);
	KUNIT_EXPECT_EQ(test, be16_to_cpu(f->slot[0].next_rem_ua_idx), 0);
	KUNIT_EXPECT_EQ(test, f->refs[1], 0);
	dlm_drain_uas(&f->td);
	dlm_import(&f->receiver);
	KUNIT_EXPECT_TRUE(test, list_empty(&f->td.UA_list));
}

static int dlm_keep_membership(char **entries)
{
	return -EAGAIN;
}

static void scst_dlm_invalid_reg_peer_repair(struct kunit *test)
{
	struct dlm_nexus_fixture *f = dlm_nexus_init(test, true);
	struct dlm_ua_node *observer = kunit_kzalloc(test, sizeof(*observer), GFP_KERNEL);
	struct scst_pr_dlm_data *dlm = &f->receiver.dlm;
	int writes;

	KUNIT_ASSERT_NOT_NULL(test, observer);
	mutex_init(&observer->dlm.ls_mutex);
	dlm_init_node(observer, 31, 23);
	KUNIT_ASSERT_EQ(test, kunit_add_action_or_reset(test, dlm_node_cleanup, observer), 0);
	kunit_activate_static_stub(test, scst_dlm_read_nodeids, dlm_keep_membership);
	dlm_assert_stub(test, scst_dlm_read_nodeids, dlm_keep_membership);
	dlm_import(observer);
	dlm_ack_before_departure(test);
	writes = f->reg_writes;

	/* Node 31 sees the invalid slot while node 23 still holds the UA. */
	scst_retry_remote_uas(&observer->dlm.retry_ua_work.work);
	KUNIT_EXPECT_TRUE(test, observer->dlm.invalid_reg_lvb);
	KUNIT_EXPECT_EQ(test, observer->retries, 0);
	KUNIT_EXPECT_EQ(test, f->toggles, 0);
	KUNIT_EXPECT_EQ(test, f->probes, 0);

	/* A delayed repair request reaches node 23 with a valid data LVB. */
	f->outer_held = true;
	dlm->post_join_armed = true;
	scst_copy_to_dlm_work(&dlm->copy_to_dlm_work);
	KUNIT_EXPECT_FALSE(test, dlm->post_join_armed);
	KUNIT_EXPECT_EQ(test, f->reg_writes, writes);
	KUNIT_EXPECT_EQ(test, f->data_writes, 0);
	KUNIT_EXPECT_EQ(test, be16_to_cpu(f->slot[1].next_rem_ua_idx), 0);

	/* Even a data repair must unwind both slots without writing either. */
	f->invalid_data = true;
	dlm->post_join_armed = true;
	scst_copy_to_dlm_work(&dlm->copy_to_dlm_work);
	f->outer_held = false;
	KUNIT_EXPECT_FALSE(test, dlm->post_join_armed);
	KUNIT_EXPECT_TRUE(test, dlm->invalid_reg_lvb);
	KUNIT_EXPECT_EQ(test, f->reg_drops, 2);
	KUNIT_EXPECT_EQ(test, f->reg_writes, writes);
	KUNIT_EXPECT_EQ(test, f->data_writes, 0);
	KUNIT_EXPECT_EQ(test, f->invalid_reg, (u32)REG_SECOND);
	KUNIT_EXPECT_EQ(test, be16_to_cpu(f->slot[1].next_rem_ua_idx), 0);

	f->invalid_data = false;
	dlm_link_mapping(&f->td);
	KUNIT_ASSERT_EQ(test, f->receiver.retries, 1);
	scst_retry_remote_uas(&dlm->retry_ua_work.work);
	dlm_expect_pr_hardware_error(test);
	KUNIT_EXPECT_TRUE(test, list_empty(&f->td.UA_list));
	f->invalid_reg = 0;
	scst_retry_remote_uas(&dlm->retry_ua_work.work);
	KUNIT_EXPECT_TRUE(test, list_empty(&f->td.UA_list));
	KUNIT_EXPECT_EQ(test, f->refs[0], 0);
	dlm_try_pr_write(&f->receiver, true);
}

static struct dlm_nexus_fixture *dlm_prepare_ua_retry(struct kunit *test)
{
	struct dlm_nexus_fixture *f = dlm_nexus_init(test, false);

	/* The departed publisher left a gap. Fail its first duplicate scan. */
	f->slot[0].next_rem_ua_idx = cpu_to_be16(1);
	f->fail_read = UA_FIRST;
	dlm_send_release(&f->sender, false);
	KUNIT_EXPECT_EQ(test, f->sender.retries, 1);
	KUNIT_EXPECT_EQ(test, f->refs[0], 0);
	dlm_link_mapping(&f->td);
	dlm_import(&f->receiver);
	KUNIT_EXPECT_EQ(test, be16_to_cpu(f->slot[0].next_rem_ua_idx), 0);
	KUNIT_EXPECT_TRUE(test, list_empty(&f->td.UA_list));

	kunit_activate_static_stub(test, scst_dlm_read_nodeids, dlm_keep_membership);
	dlm_assert_stub(test, scst_dlm_read_nodeids, dlm_keep_membership);
	f->pre_ex = true;
	return f;
}

static void scst_dlm_ua_retry_publication(struct kunit *test)
{
	struct dlm_nexus_fixture *f = dlm_prepare_ua_retry(test);
	struct scst_dev_registrant *reg;

	/* Publish successfully, but lose the final POST after PRE. */
	f->fail_post = true;
	scst_retry_remote_uas(&f->sender.dlm.retry_ua_work.work);
	KUNIT_EXPECT_EQ(test, f->toggles, 3);
	KUNIT_EXPECT_TRUE(test, f->post_ex);
	KUNIT_EXPECT_EQ(test, f->imports, 0);
	KUNIT_EXPECT_EQ(test, be16_to_cpu(f->slot[0].next_rem_ua_idx), 1);
	/* PRE alone invalidates the cache even when the revision is unchanged. */
	dlm_try_pr_write(&f->receiver, false);
	KUNIT_EXPECT_EQ(test, f->receiver.retries, 1);
	reg = dlm_import(&f->sender);
	KUNIT_EXPECT_TRUE(test, list_empty(&reg->pending_rem_ua_list));
	KUNIT_EXPECT_TRUE(test, list_is_singular(&reg->sent_rem_ua_list));

	/* Even a failure to acquire PR_LOCK must retain the notification. */
	KUNIT_ASSERT_EQ(test, f->rereads, 1);
	f->busy = true;
	scst_reread_lvb_work(&f->sender.dlm.reread_lvb_work.work);
	KUNIT_EXPECT_EQ(test, f->imports, 0);
	KUNIT_ASSERT_EQ(test, f->rereads, 2);
	f->busy = false;
	scst_reread_lvb_work(&f->sender.dlm.reread_lvb_work.work);
	KUNIT_EXPECT_EQ(test, f->toggles, 9);
	KUNIT_EXPECT_EQ(test, f->rereads, 2);
	KUNIT_EXPECT_EQ(test, f->sender.retries, 1);

	/* The first POST completes the old handshake, the last one the new. */
	KUNIT_EXPECT_EQ(test, f->imports, 2);
	dlm_check_delivery(test, &f->td, false);
}

static void scst_dlm_lost_update_bast(struct kunit *test)
{
	struct dlm_nexus_fixture *f = dlm_prepare_ua_retry(test);
	struct scst_pr_dlm_data *sender = &f->sender.dlm;
	struct scst_pr_dlm_data *receiver = &f->receiver.dlm;
	struct scst_lksb lock;

	kunit_activate_static_stub(test, scst_dlm_schedule_rearm, dlm_nexus_rearm);
	dlm_assert_stub(test, scst_dlm_schedule_rearm, dlm_nexus_rearm);

	/* A lost PRE suppresses even the next request on the same grant. */
	f->suppress_pre = true;
	scst_retry_remote_uas(&sender->retry_ua_work.work);
	KUNIT_ASSERT_TRUE(test, sender->reread_pending);
	KUNIT_ASSERT_FALSE(test, scst_dlm_try_cleanup(sender, &lock));
	KUNIT_EXPECT_FALSE(test, f->outer_held);
	KUNIT_EXPECT_FALSE(test, mutex_is_locked(&sender->ls_mutex));
	KUNIT_EXPECT_EQ(test, f->imports, 0);
	receiver->post_join_armed = true;
	scst_dlm_rearm_work(&receiver->rearm_work.work);
	KUNIT_EXPECT_FALSE(test, f->suppress_pre);
	KUNIT_EXPECT_PTR_EQ(test, f->rearmed_join, &receiver->post_join_lksb);
	KUNIT_EXPECT_FALSE(test, f->post_ex);

	/* Lose POST as well. Rearm the other grant without repeating PRE. */
	f->suppress_post = true;
	receiver->post_join_armed = false;
	KUNIT_ASSERT_FALSE(test, scst_dlm_try_cleanup(sender, &lock));
	KUNIT_EXPECT_FALSE(test, f->outer_held);
	KUNIT_EXPECT_TRUE(test, sender->reread_pending);
	KUNIT_EXPECT_TRUE(test, f->post_ex);
	scst_dlm_rearm_work(&receiver->rearm_work.work);
	KUNIT_EXPECT_FALSE(test, f->suppress_post);
	KUNIT_EXPECT_FALSE(test, f->pre_ex);
	KUNIT_EXPECT_EQ(test, f->rearms, 2);
	KUNIT_EXPECT_PTR_EQ(test, f->rearmed_join, &receiver->pre_join_lksb);
	KUNIT_EXPECT_EQ(test, f->imports, 0);
	KUNIT_ASSERT_TRUE(test, scst_dlm_try_cleanup(sender, &lock));
	KUNIT_EXPECT_FALSE(test, sender->reread_pending);
	mutex_unlock(&sender->ls_mutex);
	scst_dlm_unlock_temp(sender, sender->ls, &lock, PR_LOCK);
	dlm_check_delivery(test, &f->td, false);
}

static void scst_dlm_ua_retry_handoff(struct kunit *test)
{
	struct dlm_nexus_fixture *f = dlm_prepare_ua_retry(test);

	/* Reject each receiver conversion once during a single handshake. */
	f->fail_post_ex = true;
	f->fail_pre_nl = true;
	f->fail_pre_ex = true;
	f->fail_post_nl = true;
	scst_retry_remote_uas(&f->sender.dlm.retry_ua_work.work);
	KUNIT_EXPECT_FALSE(test, f->fail_post_ex);
	KUNIT_EXPECT_FALSE(test, f->fail_pre_nl);
	KUNIT_EXPECT_FALSE(test, f->fail_pre_ex);
	KUNIT_EXPECT_FALSE(test, f->fail_post_nl);
	KUNIT_EXPECT_TRUE(test, f->pre_ex);
	KUNIT_EXPECT_FALSE(test, f->post_ex);
	KUNIT_EXPECT_EQ(test, f->toggles, 3);
	KUNIT_EXPECT_EQ(test, f->imports, 1);
	KUNIT_EXPECT_EQ(test, f->rereads, 0);
	KUNIT_EXPECT_EQ(test, f->receiver.retries, 0);
	dlm_check_delivery(test, &f->td, false);
}

static void scst_dlm_ua_retry_import(struct kunit *test)
{
	struct dlm_nexus_fixture *f = dlm_prepare_ua_retry(test);

	/* POST succeeds, but the receiver cannot acquire PW on its first try. */
	f->fail_data_pw = true;
	scst_retry_remote_uas(&f->sender.dlm.retry_ua_work.work);
	KUNIT_EXPECT_EQ(test, f->imports, 1);
	KUNIT_EXPECT_FALSE(test, f->fail_data_pw);
	KUNIT_EXPECT_FALSE(test, f->post_ex);
	KUNIT_EXPECT_TRUE(test, list_empty(&f->td.UA_list));
	KUNIT_EXPECT_EQ(test, be16_to_cpu(f->slot[0].next_rem_ua_idx), 1);
	KUNIT_ASSERT_EQ(test, f->receiver.retries, 1);
	/* A missed import also blocks writeback with an unchanged ID. */
	dlm_try_pr_write(&f->receiver, false);
	KUNIT_EXPECT_EQ(test, be16_to_cpu(f->slot[0].next_rem_ua_idx), 1);
	scst_retry_remote_uas(&f->receiver.dlm.retry_ua_work.work);
	dlm_try_pr_write(&f->receiver, true);
	dlm_check_delivery(test, &f->td, false);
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
	dlm->pre_upd_lksb.lksb.sb_lkid = 40;
	dlm->post_upd_lksb.lksb.sb_lkid = 42;
	f->nodes[0] = 17;
	f->nodes[1] = 23;
	dlm->nodeid = f->nodes;
	dlm->local_nodeid = 23;
	dlm->participants = ARRAY_SIZE(f->nodes);
	kunit_activate_static_stub(test, scst_dlm_lock_wait, dlm_peer_lock);
	dlm_assert_stub(test, scst_dlm_lock_wait, dlm_peer_lock);
	kunit_activate_static_stub(test, scst_dlm_remove_lock, dlm_test_unlock);
	dlm_assert_stub(test, scst_dlm_remove_lock, dlm_test_unlock);

	scst_reread_lvb_work(&dlm->reread_lvb_work.work);
	KUNIT_EXPECT_EQ(test, f->toggles, 3);

	/* Teardown won PR_LOCK. Do not notify peers after detachment. */
	f->detach = true;
	f->downgraded = false;
	f->toggles = 0;
	scst_reread_lvb_work(&dlm->reread_lvb_work.work);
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
	KUNIT_EXPECT_EQ(test, lksb.lksb.sb_lkid, 42U);

	dev->cl_ops->pr_write_lock(dev, &lksb);
	KUNIT_EXPECT_FALSE(test, mutex_is_locked(&dlm->ls_mutex));
	dev->cl_ops->pr_write_unlock(dev, &lksb);
	KUNIT_EXPECT_NULL(test, lksb.pr_dlm);
	KUNIT_EXPECT_EQ(test, lksb.lksb.sb_lkid, 42U);
	mutex_destroy(&dlm->ls_mutex);
}

struct dlm_grant_fixture {
	struct dlm_grant_fixture *remote;
	dlm_lockspace_t *drop_ls;
	bool fail_post;
	bool awaiting_post;
	bool awaiting_repair;
	bool repaired;
	struct scst_device dev;
	struct scst_session sess;
	struct scst_pr_dlm_data dlm;
	int cancels;
	int downgrades;
	int publishes;
	int retries;
	int toggles;
	int unlocks;
	int done;
	u32 peer;
	bool pw;
	bool cancel;
	bool cancel_pw;
	bool outer_held;
	bool pinned;
	bool drained;
};

static void dlm_schedule_release(struct scst_pr_dlm_data *pr_dlm, unsigned long delay)
{
	struct dlm_grant_fixture *f = kunit_get_current_test()->priv;

	f->retries++;
}

static int dlm_complete_cancel(dlm_lockspace_t *ls, struct scst_lksb *lksb, int flags)
{
	struct dlm_grant_fixture *f = kunit_get_current_test()->priv;

	f->cancels++;
	lksb->lksb.sb_status = f->cancel ? -DLM_ECANCEL : 0;
	complete(&lksb->completion);
	return 0;
}

static int dlm_notify_remote(struct dlm_grant_fixture *f, const char *name)
{
	struct dlm_grant_fixture *remote = f->remote;
	bool modified = false;
	int res;

	if (!strcmp(name, "pr_pre_join_17")) {
		f->awaiting_repair = true;
		return 0;
	}
	if (!strcmp(name, "pr_post_join_17")) {
		if (!f->awaiting_repair)
			return 0;
		mutex_lock_nested(&remote->dlm.ls_mutex, SINGLE_DEPTH_NESTING);
		scst_copy_to_dlm(&remote->dev, remote->dlm.ls);
		mutex_unlock(&remote->dlm.ls_mutex);
		f->awaiting_repair = false;
		f->repaired = true;
		return 0;
	}
	if (!strcmp(name, "pr_pre_17")) {
		f->awaiting_post = true;
		return 0;
	}
	if (!f->awaiting_post)
		return 0;
	KUNIT_EXPECT_STREQ(kunit_get_current_test(), name, "pr_post_17");
	if (f->fail_post) {
		f->fail_post = false;
		return -ENOBUFS;
	}
	f->awaiting_post = false;
	mutex_lock_nested(&remote->dlm.ls_mutex, SINGLE_DEPTH_NESTING);
	memcpy(remote->dlm.lvb, f->dlm.lvb, sizeof(struct pr_lvb));
	res = scst_copy_from_dlm(&remote->dev, remote->dlm.ls, &modified);
	mutex_unlock(&remote->dlm.ls_mutex);
	return res;
}

static int dlm_late_lock(dlm_lockspace_t *ls, int mode, struct scst_lksb *lksb, int flags,
			 const char *name, void (*bast)(void *, int))
{
	struct kunit *test = kunit_get_current_test();
	struct dlm_grant_fixture *f = test->priv;
	int res;

	lksb->lksb.sb_lkid = 42;
	if (mode == DLM_LOCK_PR) {
		KUNIT_EXPECT_FALSE(test, f->pw);
		f->toggles++;
		if (f->remote)
			return dlm_notify_remote(f, name);
		return 0;
	}
	if (mode == DLM_LOCK_CR) {
		KUNIT_EXPECT_TRUE(test, f->pw);
		f->pw = false;
		f->downgrades++;
		if (flags & DLM_LKF_VALBLK)
			f->publishes++;
		return 0;
	}

	if (mode == DLM_LOCK_EX && lksb == &f->dlm.data_lksb) {
		KUNIT_EXPECT_STREQ(test, name, PR_DATA_LOCK);
		KUNIT_EXPECT_FALSE(test, f->pw);
		KUNIT_EXPECT_EQ(test, flags, DLM_LKF_CONVERT | DLM_LKF_NOQUEUE);
		return f->remote ? -EAGAIN : 0;
	}
	if (f->cancel_pw) {
		if (mode == DLM_LOCK_EX) {
			KUNIT_EXPECT_STREQ(test, name, PR_LOCK);
			return 0;
		}
		KUNIT_EXPECT_EQ(test, mode, DLM_LOCK_PW);
		KUNIT_EXPECT_PTR_EQ(test, lksb, &f->dlm.data_lksb);
		KUNIT_EXPECT_TRUE(test, mutex_is_locked(&f->dlm.ls_mutex));
		f->cancel_pw = false;
		return -DLM_ECANCEL;
	}

	/* Both the initial grant and the conversion race cancellation. */
	init_completion(&lksb->completion);
	res = scst_dlm_wait_for_grant(ls, mode, lksb, flags, name, bast, 0);
	if (!res && mode == DLM_LOCK_PW) {
		f->pw = true;
		if (f->repaired && (flags & DLM_LKF_VALBLK)) {
			memcpy(f->dlm.lvb, f->remote->dlm.lvb, sizeof(struct pr_lvb));
			lksb->lksb.sb_flags &= ~DLM_SBF_VALNOTVALID;
			f->repaired = false;
		}
	}
	return res;
}

static void dlm_grant_unlock(dlm_lockspace_t *ls, struct scst_lksb *lksb, const char *name)
{
	struct kunit *test = kunit_get_current_test();
	struct dlm_grant_fixture *f = test->priv;

	if (name && !strcmp(name, PR_LOCK)) {
		KUNIT_EXPECT_FALSE(test, mutex_is_locked(&f->dlm.ls_mutex));
		KUNIT_EXPECT_EQ(test, lksb->lksb.sb_lkid, 42U);
		f->outer_held = false;
		f->unlocks++;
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
	kunit_activate_static_stub(test, scst_dlm_lock_wait, dlm_late_lock);
	dlm_assert_stub(test, scst_dlm_lock_wait, dlm_late_lock);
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

static void scst_dlm_late_grants(struct kunit *test)
{
	struct dlm_grant_fixture *f = kunit_kzalloc(test, sizeof(*f), GFP_KERNEL);
	struct scst_lksb lksb = {};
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

	/* Cancellation leaves the original grant for the caller to release. */
	f->cancel = true;
	lksb.lksb.sb_lkid = 42;
	init_completion(&lksb.completion);
	KUNIT_EXPECT_EQ(test, scst_dlm_wait_for_grant(NULL, DLM_LOCK_PW, &lksb,
						      DLM_LKF_CONVERT, PR_DATA_LOCK, NULL, 0),
			-DLM_ECANCEL);
	KUNIT_EXPECT_EQ(test, lksb.lksb.sb_lkid, 42U);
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

	/* A second reset still sees the same reservation at retry time. */
	dlm_cancel_reset(b);
	scst_dlm_release_work(&b->dlm.release_work.work);
	KUNIT_EXPECT_EQ(test, be32_to_cpu(lvb->reserved_by_nodeid), 0U);
	KUNIT_EXPECT_FALSE(test, scst_is_not_reservation_holder(&b->dev, &b->sess));
	KUNIT_EXPECT_EQ(test, b->toggles, 3);
	mutex_destroy(&a->dlm.ls_mutex);
	mutex_destroy(&b->dlm.ls_mutex);
}

static bool dlm_cleanup_attempt(struct kunit *test, struct dlm_grant_fixture *f)
{
	struct scst_lksb lksb;
	int unlocks = f->unlocks;
	bool done = scst_dlm_try_cleanup(&f->dlm, &lksb);

	KUNIT_EXPECT_EQ(test, mutex_is_locked(&f->dlm.ls_mutex), done);
	KUNIT_EXPECT_FALSE(test, f->pw);
	if (done) {
		KUNIT_EXPECT_NOT_NULL(test, lksb.temp);
		mutex_unlock(&f->dlm.ls_mutex);
		scst_dlm_unlock_temp(&f->dlm, f->dlm.ls, &lksb, PR_LOCK);
	}
	KUNIT_EXPECT_NULL(test, lksb.temp);
	KUNIT_EXPECT_EQ(test, f->unlocks, unlocks + 1);
	return done;
}

static void scst_dlm_release_at_cleanup(struct kunit *test)
{
	struct dlm_grant_fixture *f = kunit_kzalloc(test, sizeof(*f), GFP_KERNEL);
	struct dlm_grant_fixture *peer = kunit_kzalloc(test, sizeof(*peer), GFP_KERNEL);
	struct scst_lksb lksb;
	struct pr_lvb *lvb;

	KUNIT_ASSERT_NOT_NULL(test, f);
	KUNIT_ASSERT_NOT_NULL(test, peer);
	dlm_grant_init(test, peer, 17, 23);
	dlm_grant_init(test, f, 23, 17);
	f->remote = peer;
	lvb = (void *)f->dlm.lvb;
	scst_res_lock(&f->dev, &lksb);
	scst_reserve_dev(&f->dev, &f->sess);
	scst_res_unlock(&f->dev, &lksb);
	KUNIT_EXPECT_TRUE(test, scst_is_not_reservation_holder(&peer->dev, &peer->sess));
	f->cancel = true;
	scst_res_lock(&f->dev, &lksb);
	scst_clear_dev_reservation(&f->dev);
	scst_res_unlock(&f->dev, &lksb);
	scst_dlm_release_work(&f->dlm.release_work.work);
	KUNIT_EXPECT_EQ(test, f->retries, 2);
	KUNIT_EXPECT_EQ(test, be32_to_cpu(lvb->reserved_by_nodeid), 23U);

	f->cancel = false;
	f->cancel_pw = true;
	KUNIT_ASSERT_FALSE(test, dlm_cleanup_attempt(test, f));
	KUNIT_EXPECT_EQ(test, f->dlm.release_nodeid, 23U);
	KUNIT_EXPECT_FALSE(test, f->cancel_pw);

	/* The peer repairs the LVB from its cache, still naming our node. */
	f->dlm.data_lksb.lksb.sb_flags = DLM_SBF_VALNOTVALID;
	lvb->reserved_by_nodeid = 0;
	KUNIT_ASSERT_FALSE(test, dlm_cleanup_attempt(test, f));
	KUNIT_EXPECT_TRUE(test, f->repaired);
	KUNIT_EXPECT_EQ(test, f->dlm.release_nodeid, 23U);
	KUNIT_EXPECT_EQ(test, f->dlm.release_generation, peer->dlm.res_generation);
	KUNIT_EXPECT_EQ(test, f->publishes, 1);
	KUNIT_EXPECT_FALSE(test, f->dlm.reread_pending);
	KUNIT_EXPECT_TRUE(test, scst_is_not_reservation_holder(&peer->dev, &peer->sess));

	f->fail_post = true;
	KUNIT_ASSERT_FALSE(test, dlm_cleanup_attempt(test, f));
	KUNIT_EXPECT_FALSE(test, f->repaired);
	KUNIT_EXPECT_TRUE(test, f->dlm.reread_pending);
	KUNIT_EXPECT_TRUE(test, scst_is_not_reservation_holder(&peer->dev, &peer->sess));
	KUNIT_ASSERT_TRUE(test, dlm_cleanup_attempt(test, f));
	KUNIT_EXPECT_EQ(test, be32_to_cpu(lvb->reserved_by_nodeid), 0U);
	KUNIT_EXPECT_EQ(test, f->dlm.release_nodeid, 0U);
	KUNIT_EXPECT_EQ(test, f->publishes, 2);
	KUNIT_EXPECT_EQ(test, f->toggles, 11);
	KUNIT_EXPECT_FALSE(test, f->fail_post);
	KUNIT_EXPECT_FALSE(test, f->awaiting_post);
	KUNIT_EXPECT_FALSE(test, f->dlm.reread_pending);
	KUNIT_EXPECT_FALSE(test, scst_is_not_reservation_holder(&peer->dev, &peer->sess));
	mutex_destroy(&f->dlm.ls_mutex);
	mutex_destroy(&peer->dlm.ls_mutex);
}

static void scst_dlm_cleanup_after_repair(struct kunit *test)
{
	struct dlm_grant_fixture *f = kunit_kzalloc(test, sizeof(*f), GFP_KERNEL);
	struct dlm_grant_fixture *peer = kunit_kzalloc(test, sizeof(*peer), GFP_KERNEL);
	struct pr_lvb *lvb;

	KUNIT_ASSERT_NOT_NULL(test, f);
	KUNIT_ASSERT_NOT_NULL(test, peer);
	dlm_grant_init(test, peer, 17, 23);
	dlm_grant_init(test, f, 23, 17);
	f->remote = peer;
	lvb = (void *)f->dlm.lvb;
	f->dlm.release_nodeid = 17;
	f->dlm.release_generation = 3;
	peer->dev.reserved_by = &peer->sess;
	peer->dlm.reserved_by_nodeid = 17;
	peer->dlm.res_generation = 4;
	f->dlm.data_lksb.lksb.sb_flags = DLM_SBF_VALNOTVALID;
	KUNIT_ASSERT_FALSE(test, dlm_cleanup_attempt(test, f));
	KUNIT_ASSERT_TRUE(test, dlm_cleanup_attempt(test, f));
	KUNIT_EXPECT_EQ(test, f->dlm.release_nodeid, 0U);
	KUNIT_EXPECT_EQ(test, be32_to_cpu(lvb->reserved_by_nodeid), 17U);
	KUNIT_EXPECT_EQ(test, be32_to_cpu(lvb->res_generation), 4U);
	KUNIT_EXPECT_EQ(test, f->publishes, 0);

	/* The last node must be able to leave even with stale membership. */
	f->remote = NULL;
	f->dlm.release_nodeid = 17;
	f->dlm.release_generation = 4;
	f->dlm.data_lksb.lksb.sb_flags = DLM_SBF_VALNOTVALID;
	KUNIT_EXPECT_TRUE(test, dlm_cleanup_attempt(test, f));
	KUNIT_EXPECT_EQ(test, f->publishes, 0);
	mutex_destroy(&f->dlm.ls_mutex);
	mutex_destroy(&peer->dlm.ls_mutex);
}

static void dlm_cmd_done(struct scst_cmd *cmd, int next_state, enum scst_exec_context context)
{
	struct dlm_grant_fixture *f = kunit_get_current_test()->priv;

	f->done++;
}

static void scst_dlm_reserve_after_missed_reset(struct kunit *test)
{
	struct dlm_grant_fixture *a = kunit_kzalloc(test, sizeof(*a), GFP_KERNEL);
	struct dlm_grant_fixture *b = kunit_kzalloc(test, sizeof(*b), GFP_KERNEL);
	struct dlm_grant_fixture *c = kunit_kzalloc(test, sizeof(*c), GFP_KERNEL);
	struct scst_cmd *cmd = kunit_kzalloc(test, sizeof(*cmd), GFP_KERNEL);
	struct scst_lksb lksb;
	struct pr_lvb *lvb;

	KUNIT_ASSERT_NOT_NULL(test, a);
	KUNIT_ASSERT_NOT_NULL(test, b);
	KUNIT_ASSERT_NOT_NULL(test, c);
	KUNIT_ASSERT_NOT_NULL(test, cmd);
	dlm_grant_init(test, a, 17, 23);
	cmd->dev = &a->dev;
	cmd->sess = &a->sess;
	cmd->cdb = cmd->cdb_buf;
	cmd->cdb[0] = RESERVE_6;
	cmd->scst_cmd_done = dlm_cmd_done;
	KUNIT_ASSERT_EQ(test, scst_reserve_local(cmd), SCST_EXEC_NOT_COMPLETED);
	KUNIT_ASSERT_EQ(test, scst_reserve_local(cmd), SCST_EXEC_NOT_COMPLETED);
	KUNIT_ASSERT_EQ(test, a->dlm.res_generation, 1U);

	/* B defers a reset of A's first reservation. */
	dlm_grant_init(test, b, 23, 17);
	lvb = (void *)b->dlm.lvb;
	memcpy(lvb, a->dlm.lvb, sizeof(*lvb));
	scst_res_lock(&b->dev, &lksb);
	scst_res_unlock(&b->dev, &lksb);
	dlm_cancel_reset(b);
	KUNIT_ASSERT_EQ(test, b->dlm.release_nodeid, 17U);
	KUNIT_ASSERT_EQ(test, b->dlm.release_generation, 1U);

	/* C resets the device without notifying A. Only the LVB changes. */
	dlm_grant_init(test, c, 31, 17);
	memcpy(c->dlm.lvb, lvb, sizeof(*lvb));
	scst_res_lock(&c->dev, &lksb);
	scst_process_reset(&c->dev, NULL, NULL, NULL, false);
	scst_res_unlock(&c->dev, &lksb);
	test->priv = a;
	lvb = (void *)a->dlm.lvb;
	memcpy(lvb, c->dlm.lvb, sizeof(*lvb));
	KUNIT_ASSERT_EQ(test, be32_to_cpu(lvb->reserved_by_nodeid), 0U);
	KUNIT_ASSERT_PTR_EQ(test, a->dev.reserved_by, &a->sess);
	KUNIT_ASSERT_EQ(test, scst_reserve_local(cmd), SCST_EXEC_NOT_COMPLETED);
	KUNIT_EXPECT_EQ(test, be32_to_cpu(lvb->reserved_by_nodeid), 17U);
	KUNIT_EXPECT_EQ(test, be32_to_cpu(lvb->res_generation), 2U);

	test->priv = b;
	lvb = (void *)b->dlm.lvb;
	memcpy(lvb, a->dlm.lvb, sizeof(*lvb));
	scst_dlm_release_work(&b->dlm.release_work.work);
	KUNIT_EXPECT_EQ(test, b->dlm.release_nodeid, 0U);
	KUNIT_EXPECT_EQ(test, be32_to_cpu(lvb->reserved_by_nodeid), 17U);
	KUNIT_EXPECT_EQ(test, b->dlm.res_generation, 2U);
	KUNIT_EXPECT_TRUE(test, scst_is_not_reservation_holder(&b->dev, &b->sess));
	mutex_destroy(&a->dlm.ls_mutex);
	mutex_destroy(&b->dlm.ls_mutex);
	mutex_destroy(&c->dlm.ls_mutex);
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
	for (i = 0; i < ARRAY_SIZE(cases); i++) {
		bool held = cases[i].opcode == RELEASE_6;

		f->cancel_pw = true;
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

/* Lose the first node's PW completion and the peer's publishing downgrade. */
static int dlm_recovery_lock(dlm_lockspace_t *ls, int mode, struct scst_lksb *lksb, int flags,
			     const char *name, void (*bast)(void *, int))
{
	struct kunit *test = kunit_get_current_test();
	struct dlm_grant_fixture *f = test->priv;
	struct scst_pr_dlm_data *dlm = (void *)ls;

	KUNIT_EXPECT_NULL(test, bast);
	if (mode == DLM_LOCK_EX) {
		KUNIT_EXPECT_STREQ(test, name, PR_LOCK);
		KUNIT_EXPECT_FALSE(test, f->outer_held);
		KUNIT_EXPECT_FALSE(test, f->pw);
		f->outer_held = true;
		lksb->lksb.sb_lkid = 42;
		return 0;
	}
	KUNIT_EXPECT_TRUE(test, f->outer_held);
	if (mode == DLM_LOCK_PR) {
		KUNIT_EXPECT_FALSE(test, f->pw);
		lksb->lksb.sb_lkid = 41;
		return 0;
	}
	KUNIT_EXPECT_STREQ(test, name, PR_DATA_LOCK);
	if (lksb != &dlm->data_lksb) {
		KUNIT_EXPECT_EQ(test, mode, DLM_LOCK_CR);
		KUNIT_EXPECT_FALSE(test, f->pinned);
		KUNIT_EXPECT_EQ(test, flags, 0);
		f->pinned = true;
		lksb->lksb.sb_lkid = 43;
		return 0;
	}
	if (!flags) {
		KUNIT_EXPECT_EQ(test, mode, DLM_LOCK_CR);
		KUNIT_EXPECT_TRUE(test, f->pinned);
		KUNIT_EXPECT_TRUE(test, f->drained);
		KUNIT_EXPECT_EQ(test, lksb->lksb.sb_lkid, 0U);
		lksb->lksb.sb_lkid = 44;
		return 0;
	}
	KUNIT_EXPECT_EQ(test, flags, DLM_LKF_CONVERT | DLM_LKF_VALBLK);
	if (mode == DLM_LOCK_PW) {
		f->pw = true;
		if (dlm != &f->dlm)
			return 0;
	}
	init_completion(&lksb->completion);
	return scst_dlm_wait_for_grant(ls, mode, lksb, flags, name, bast, 0);
}

static int dlm_recovery_drop(dlm_lockspace_t *ls, int mode, struct scst_lksb *lksb, int flags,
			     void (*bast)(void *, int))
{
	struct kunit *test = kunit_get_current_test();
	struct dlm_grant_fixture *f = test->priv;

	KUNIT_EXPECT_NULL(test, bast);
	KUNIT_EXPECT_EQ(test, mode, DLM_LOCK_CR);
	KUNIT_EXPECT_TRUE(test, f->pw);
	KUNIT_EXPECT_EQ(test, flags, DLM_LKF_CONVERT |
			(ls == f->dlm.ls ? 0 : DLM_LKF_VALBLK));
	f->drop_ls = ls;
	if (flags & DLM_LKF_VALBLK)
		f->publishes++;
	f->pw = false;
	return 0;
}

static int dlm_recovery_unlock(dlm_lockspace_t *ls, struct scst_lksb *lksb, int flags)
{
	struct kunit *test = kunit_get_current_test();
	struct dlm_grant_fixture *f = test->priv;
	struct scst_pr_dlm_data *dlm = (void *)ls;

	if (flags & DLM_LKF_CANCEL)
		return 0;
	KUNIT_EXPECT_EQ(test, flags, DLM_LKF_FORCEUNLOCK);
	KUNIT_EXPECT_TRUE(test, f->pinned);
	if (lksb == &dlm->data_lksb) {
		/* A delayed success must not release the original status block. */
		lksb->lksb.sb_status = 0;
		scst_dlm_ast(lksb);
		KUNIT_EXPECT_FALSE(test, completion_done(&lksb->drained));
		f->drained = true;
	} else {
		KUNIT_EXPECT_EQ(test, lksb->lksb.sb_lkid, 43U);
		KUNIT_EXPECT_EQ(test, dlm->data_lksb.lksb.sb_lkid, 44U);
		f->pinned = false;
	}
	lksb->lksb.sb_status = -DLM_EUNLOCK;
	scst_dlm_ast(lksb);
	return 0;
}

static void scst_dlm_missing_conversion(struct kunit *test)
{
	struct dlm_grant_fixture *f = kunit_kzalloc(test, sizeof(*f), GFP_KERNEL);
	struct dlm_grant_fixture *peer = kunit_kzalloc(test, sizeof(*peer), GFP_KERNEL);
	struct scst_tgt_dev *td = kunit_kzalloc(test, sizeof(*td), GFP_KERNEL);
	struct scst_cmd *cmd = kunit_kzalloc(test, sizeof(*cmd), GFP_KERNEL);
	u8 *buf = kunit_kzalloc(test, 24, GFP_KERNEL);
	struct scst_lksb handle;
	struct scatterlist sg;

	KUNIT_ASSERT_NOT_NULL(test, f);
	KUNIT_ASSERT_NOT_NULL(test, peer);
	KUNIT_ASSERT_NOT_NULL(test, td);
	KUNIT_ASSERT_NOT_NULL(test, cmd);
	KUNIT_ASSERT_NOT_NULL(test, buf);
	dlm_grant_init(test, peer, 17, 23);
	dlm_grant_init(test, f, 23, 17);
	kunit_activate_static_stub(test, scst_dlm_lock_wait, dlm_recovery_lock);
	dlm_assert_stub(test, scst_dlm_lock_wait, dlm_recovery_lock);
	kunit_activate_static_stub(test, scst_dlm_unlock, dlm_recovery_unlock);
	dlm_assert_stub(test, scst_dlm_unlock, dlm_recovery_unlock);
	kunit_activate_static_stub(test, scst_dlm_drop_grant, dlm_recovery_drop);
	dlm_assert_stub(test, scst_dlm_drop_grant, dlm_recovery_drop);
	f->dlm.data_lksb.lksb.sb_lkid = 40;
	peer->dlm.data_lksb.lksb.sb_lkid = 40;

	cmd->cdb = cmd->cdb_buf;
	cmd->cdb[0] = PERSISTENT_RESERVE_OUT;
	cmd->cdb[1] = PR_RESERVE;
	cmd->sess = &f->sess;
	cmd->dev = &f->dev;
	cmd->tgt_dev = td;
	cmd->scst_cmd_done = dlm_cmd_done;
	sg_init_one(&sg, buf, 24);
	cmd->sg = &sg;
	cmd->sg_cnt = 1;
	cmd->bufflen = 24;
	cmd->data_direction = SCST_DATA_WRITE;
	KUNIT_EXPECT_EQ(test, scst_persistent_reserve_out_local(cmd), SCST_EXEC_COMPLETED);
	KUNIT_EXPECT_EQ(test, cmd->status, SAM_STAT_BUSY);
	KUNIT_EXPECT_EQ(test, f->done, 1);
	KUNIT_EXPECT_FALSE(test, f->outer_held);
	KUNIT_EXPECT_FALSE(test, f->pinned);
	KUNIT_EXPECT_FALSE(test, mutex_is_locked(&f->dlm.ls_mutex));
	KUNIT_EXPECT_FALSE(test, mutex_is_locked(&f->dev.dev_pr_mutex));
	KUNIT_EXPECT_EQ(test, f->dlm.data_lksb.lksb.sb_lkid, 44U);
	KUNIT_EXPECT_PTR_EQ(test, f->drop_ls, f->dlm.ls);
	KUNIT_EXPECT_EQ(test, f->publishes, 0);

	f->drained = false;
	peer->dev.cl_ops->pr_write_lock(&peer->dev, &handle);
	KUNIT_EXPECT_PTR_EQ(test, handle.pr_dlm, &peer->dlm);
	peer->dev.cl_ops->pr_write_unlock(&peer->dev, &handle);
	KUNIT_EXPECT_FALSE(test, f->outer_held);
	KUNIT_EXPECT_FALSE(test, f->pinned);
	KUNIT_EXPECT_EQ(test, peer->dlm.data_lksb.lksb.sb_lkid, 44U);
	KUNIT_EXPECT_PTR_EQ(test, f->drop_ls, peer->dlm.ls);
	KUNIT_EXPECT_EQ(test, f->publishes, 1);
	KUNIT_EXPECT_EQ(test, f->unlocks, 2);

	/* A missing EX completion cannot prove the peer has left. */
	f->drained = false;
	f->outer_held = true;
	f->pw = true;
	init_completion(&f->dlm.data_lksb.completion);
	KUNIT_EXPECT_EQ(test, scst_dlm_wait_for_grant(f->dlm.ls, DLM_LOCK_EX,
						      &f->dlm.data_lksb,
						      DLM_LKF_CONVERT | DLM_LKF_NOQUEUE,
						      PR_DATA_LOCK, NULL, 0), -ETIMEDOUT);
	KUNIT_EXPECT_TRUE(test, f->drained);
	KUNIT_EXPECT_FALSE(test, f->pinned);
	KUNIT_EXPECT_EQ(test, f->publishes, 1);
	mutex_destroy(&f->dlm.ls_mutex);
	mutex_destroy(&peer->dlm.ls_mutex);
}

struct dlm_missing_fixture {
	struct scst_lksb *late_unlock;
	bool omit_unlock;
	void (*bast)(void *arg, int mode);
	int nl_grants;
	int requests;
	bool fail_cancel;
	bool noqueue;
	bool released_pre;
	int cancels;
	int probes;
	int unlocks;
	bool busy;
	bool fail_force;
	bool force_failed;
};

static int dlm_missing_submit(dlm_lockspace_t *ls, int mode, struct scst_lksb *lksb, int flags,
			      const char *name, void (*bast)(void *, int))
{
	struct kunit *test = kunit_get_current_test();
	struct dlm_missing_fixture *f = test->priv;

	init_completion(&lksb->completion);
	if (mode == DLM_LOCK_NL) {
		KUNIT_EXPECT_STREQ(test, name, PR_LOCK);
		KUNIT_EXPECT_EQ(test, flags, DLM_LKF_EXPEDITE);
		f->nl_grants++;
		lksb->lksb.sb_lkid = 42;
		lksb->lksb.sb_status = 0;
		scst_dlm_ast(lksb);
	} else {
		KUNIT_EXPECT_EQ(test, mode, DLM_LOCK_EX);
		KUNIT_EXPECT_EQ(test, flags, DLM_LKF_CONVERT | (f->noqueue ? DLM_LKF_NOQUEUE : 0));
		KUNIT_EXPECT_EQ(test, lksb->lksb.sb_lkid, 42U);
		f->requests++;
	}
	return 0;
}

static int dlm_missing_unlock(dlm_lockspace_t *ls, struct scst_lksb *lksb, int flags)
{
	struct kunit *test = kunit_get_current_test();
	struct dlm_missing_fixture *f = test->priv;

	KUNIT_EXPECT_EQ(test, lksb->lksb.sb_lkid, 42U);
	if (flags & DLM_LKF_CANCEL) {
		/* An idle grant has nothing to cancel, even after rejection. */
		f->cancels++;
		if (f->omit_unlock) {
			lksb->lksb.sb_status = -DLM_ECANCEL;
			scst_dlm_ast(lksb);
		}
		return f->fail_cancel ? -ENOBUFS : 0;
	}

	if (f->fail_force && !f->force_failed) {
		KUNIT_EXPECT_EQ(test, flags, DLM_LKF_FORCEUNLOCK);
		f->force_failed = true;
		return -ENOBUFS;
	}
	KUNIT_EXPECT_EQ(test, flags, f->force_failed ? 0 : DLM_LKF_FORCEUNLOCK);
	f->unlocks++;
	if (f->omit_unlock) {
		f->late_unlock = lksb;
		return 0;
	}
	/* A stale grant or NL downgrade cannot complete the destruction wait. */
	lksb->lksb.sb_status = 0;
	scst_dlm_ast(lksb);
	KUNIT_EXPECT_FALSE(test, completion_done(&lksb->drained));
	lksb->lksb.sb_status = -DLM_EUNLOCK;
	scst_dlm_ast(lksb);
	return 0;
}

static int dlm_probe_grant(dlm_lockspace_t *ls, int mode, struct scst_lksb *lksb, int flags,
			   void (*bast)(void *, int))
{
	struct dlm_missing_fixture *f = kunit_get_current_test()->priv;

	KUNIT_EXPECT_EQ(kunit_get_current_test(), mode, DLM_LOCK_NL);
	KUNIT_EXPECT_EQ(kunit_get_current_test(), flags, DLM_LKF_CONVERT);
	f->probes++;
	if (f->busy) {
		lksb->lksb.sb_status = -DLM_ECANCEL;
		scst_dlm_ast(lksb);
		return -EBUSY;
	}
	return 0;
}

static int dlm_immediate_timeout(dlm_lockspace_t *ls, int mode, struct scst_lksb *lksb, int flags,
				 const char *name, void (*bast)(void *, int))
{
	return scst_dlm_acquire(ls, mode, lksb, flags, name, bast, 0);
}

static void dlm_finish_callbacks(void *arg)
{
	struct scst_pr_dlm_data *dlm = arg;

	scst_dlm_reap_locks(dlm, dlm->ls);
	mutex_destroy(&dlm->ls_mutex);
}

static void scst_dlm_missing_unlock(struct kunit *test)
{
	struct dlm_missing_fixture *f = kunit_kzalloc(test, sizeof(*f), GFP_KERNEL);
	struct scst_pr_dlm_data *dlm = kunit_kzalloc(test, sizeof(*dlm), GFP_KERNEL);
	struct scst_device *dev = kunit_kzalloc(test, sizeof(*dev), GFP_KERNEL);
	struct scst_lksb handle;

	KUNIT_ASSERT_NOT_NULL(test, f);
	KUNIT_ASSERT_NOT_NULL(test, dlm);
	KUNIT_ASSERT_NOT_NULL(test, dev);
	test->priv = f;
	f->omit_unlock = true;
	dev->cl_ops = &scst_dlm_cl_ops;
	dev->pr_dlm = dlm;
	spin_lock_init(&dev->dev_lock);
	dlm->ls = (void *)dlm;
	mutex_init(&dlm->ls_mutex);
	init_llist_head(&dlm->retired);
	KUNIT_ASSERT_EQ(test, kunit_add_action_or_reset(test, dlm_finish_callbacks, dlm), 0);
	kunit_activate_static_stub(test, scst_dlm_lock_wait, dlm_immediate_timeout);
	dlm_assert_stub(test, scst_dlm_lock_wait, dlm_immediate_timeout);
	kunit_activate_static_stub(test, scst_dlm_submit_lock, dlm_missing_submit);
	dlm_assert_stub(test, scst_dlm_submit_lock, dlm_missing_submit);
	kunit_activate_static_stub(test, scst_dlm_unlock, dlm_missing_unlock);
	dlm_assert_stub(test, scst_dlm_unlock, dlm_missing_unlock);

	/* CANCEL completes, but the final unlock callback is delayed. */
	scst_res_lock(dev, &handle);
	scst_res_unlock(dev, &handle);
	KUNIT_EXPECT_NULL(test, handle.pr_dlm);
	KUNIT_EXPECT_NULL(test, handle.temp);
	KUNIT_EXPECT_EQ(test, f->cancels, 1);
	KUNIT_EXPECT_EQ(test, f->unlocks, 1);
	KUNIT_EXPECT_FALSE(test, mutex_is_locked(&dlm->ls_mutex));
	KUNIT_ASSERT_NOT_NULL(test, f->late_unlock);
	KUNIT_ASSERT_PTR_NE(test, f->late_unlock, &handle);
	scst_dlm_reap_locks(dlm, NULL);
	KUNIT_ASSERT_FALSE(test, llist_empty(&dlm->retired));
	f->late_unlock->lksb.sb_status = -DLM_EUNLOCK;
	scst_dlm_ast(f->late_unlock);
	scst_dlm_reap_locks(dlm, NULL);
	KUNIT_EXPECT_TRUE(test, llist_empty(&dlm->retired));

	/* A lost callback can only be forgotten once DLM has stopped. */
	scst_res_lock(dev, &handle);
	scst_res_unlock(dev, &handle);
	KUNIT_EXPECT_EQ(test, f->unlocks, 2);
	KUNIT_EXPECT_FALSE(test, llist_empty(&dlm->retired));
	scst_dlm_reap_locks(dlm, dlm->ls);
	KUNIT_EXPECT_TRUE(test, llist_empty(&dlm->retired));
}

static void scst_dlm_cancel_recovery(struct kunit *test)
{
	struct dlm_missing_fixture *f = kunit_kzalloc(test, sizeof(*f), GFP_KERNEL);
	struct scst_lksb lksb = {};

	KUNIT_ASSERT_NOT_NULL(test, f);
	test->priv = f;
	kunit_activate_static_stub(test, scst_dlm_submit_lock, dlm_missing_submit);
	dlm_assert_stub(test, scst_dlm_submit_lock, dlm_missing_submit);
	kunit_activate_static_stub(test, scst_dlm_unlock, dlm_missing_unlock);
	dlm_assert_stub(test, scst_dlm_unlock, dlm_missing_unlock);
	kunit_activate_static_stub(test, scst_dlm_drop_grant, dlm_probe_grant);
	dlm_assert_stub(test, scst_dlm_drop_grant, dlm_probe_grant);

	/* The master cancelled EX but the cancellation callback was lost. */
	KUNIT_EXPECT_EQ(test, scst_dlm_acquire(NULL, DLM_LOCK_EX, &lksb, 0, PR_LOCK, NULL, 0),
			-ETIMEDOUT);
	KUNIT_EXPECT_EQ(test, f->nl_grants, 1);
	KUNIT_EXPECT_EQ(test, f->requests, 1);
	KUNIT_EXPECT_EQ(test, f->cancels, 1);
	KUNIT_EXPECT_EQ(test, f->probes, 1);
	KUNIT_EXPECT_EQ(test, f->unlocks, 1);
	KUNIT_EXPECT_EQ(test, lksb.lksb.sb_lkid, 0U);

	/* A failed send leaves EX queued. Do not retry CANCEL or wait for EX. */
	f->fail_cancel = true;
	KUNIT_EXPECT_EQ(test, scst_dlm_acquire(NULL, DLM_LOCK_EX, &lksb, 0, PR_LOCK, NULL, 0),
			-ETIMEDOUT);
	KUNIT_EXPECT_EQ(test, f->cancels, 2);
	KUNIT_EXPECT_EQ(test, f->probes, 1);
	KUNIT_EXPECT_EQ(test, f->unlocks, 2);
	KUNIT_EXPECT_EQ(test, lksb.lksb.sb_lkid, 0U);

	/* The cancellation callback arrives while the probe is in progress. */
	f->fail_cancel = false;
	f->busy = true;
	KUNIT_EXPECT_EQ(test, scst_dlm_acquire(NULL, DLM_LOCK_EX, &lksb, 0, PR_LOCK, NULL, 0),
			-DLM_ECANCEL);
	KUNIT_EXPECT_EQ(test, f->unlocks, 3);
	KUNIT_EXPECT_EQ(test, lksb.lksb.sb_lkid, 0U);

	/* NOQUEUE rejection also leaves a recoverable lock. */
	f->busy = false;
	f->noqueue = true;
	KUNIT_EXPECT_EQ(test, scst_dlm_acquire(NULL, DLM_LOCK_EX, &lksb, DLM_LKF_NOQUEUE,
					       PR_LOCK, NULL, 0), -ETIMEDOUT);
	KUNIT_EXPECT_EQ(test, f->nl_grants, 4);
	KUNIT_EXPECT_EQ(test, f->requests, 4);
	KUNIT_EXPECT_EQ(test, f->probes, 3);
	KUNIT_EXPECT_EQ(test, f->unlocks, 4);
	KUNIT_EXPECT_EQ(test, lksb.lksb.sb_lkid, 0U);
	KUNIT_EXPECT_FALSE(test, completion_done(&lksb.drained));
}

static int dlm_missing_post(dlm_lockspace_t *ls, int mode, struct scst_lksb *lksb, int flags,
			    const char *name, void (*bast)(void *, int))
{
	struct kunit *test = kunit_get_current_test();
	struct dlm_missing_fixture *f = test->priv;
	struct scst_pr_dlm_data *dlm = (void *)ls;

	KUNIT_EXPECT_NOT_NULL(test, bast);
	if (lksb == &dlm->post_upd_lksb) {
		KUNIT_EXPECT_EQ(test, mode, DLM_LOCK_EX);
		if (!flags) {
			KUNIT_EXPECT_STREQ(test, name, "pr_post_23");
			KUNIT_EXPECT_EQ(test, f->unlocks, 1);
			KUNIT_EXPECT_FALSE(test, f->released_pre);
			KUNIT_EXPECT_TRUE(test, bast == f->bast);
			KUNIT_EXPECT_EQ(test, lksb->lksb.sb_lkid, 0U);
			lksb->lksb.sb_lkid = 43;
			return 0;
		}
		KUNIT_EXPECT_EQ(test, flags, DLM_LKF_CONVERT);
		f->bast = bast;
		init_completion(&lksb->completion);
		return scst_dlm_wait_for_grant(ls, mode, lksb, flags, name, bast, 0);
	}
	KUNIT_EXPECT_PTR_EQ(test, lksb, &dlm->pre_upd_lksb);
	KUNIT_EXPECT_EQ(test, mode, DLM_LOCK_NL);
	KUNIT_EXPECT_EQ(test, flags, DLM_LKF_CONVERT);
	KUNIT_EXPECT_EQ(test, dlm->post_upd_lksb.lksb.sb_lkid, 43U);
	f->released_pre = true;
	return 0;
}

static void scst_dlm_missing_grant(struct kunit *test)
{
	struct dlm_missing_fixture *f = kunit_kzalloc(test, sizeof(*f), GFP_KERNEL);
	struct scst_lksb lksb = {};

	KUNIT_ASSERT_NOT_NULL(test, f);
	f->fail_force = true;
	test->priv = f;
	kunit_activate_static_stub(test, scst_dlm_unlock, dlm_missing_unlock);
	dlm_assert_stub(test, scst_dlm_unlock, dlm_missing_unlock);
	kunit_activate_static_stub(test, scst_dlm_drop_grant, dlm_probe_grant);
	dlm_assert_stub(test, scst_dlm_drop_grant, dlm_probe_grant);
	lksb.lksb.sb_lkid = 42;
	init_completion(&lksb.completion);
	KUNIT_EXPECT_EQ(test, scst_dlm_wait_for_grant(NULL, DLM_LOCK_EX, &lksb, 0, PR_LOCK,
						      NULL, 0),
			-ETIMEDOUT);
	KUNIT_EXPECT_EQ(test, f->cancels, 1);
	KUNIT_EXPECT_TRUE(test, f->force_failed);
	KUNIT_EXPECT_EQ(test, f->probes, 1);
	KUNIT_EXPECT_EQ(test, f->unlocks, 1);
	KUNIT_EXPECT_EQ(test, lksb.lksb.sb_lkid, 0U);
	KUNIT_EXPECT_FALSE(test, completion_done(&lksb.drained));

	/* A pending cancellation can win. The temporary NL grant survives. */
	f->busy = true;
	lksb.lksb.sb_lkid = 42;
	init_completion(&lksb.completion);
	KUNIT_EXPECT_EQ(test, scst_dlm_wait_for_grant(NULL, DLM_LOCK_EX, &lksb, 0, PR_LOCK,
						      NULL, 0),
			-DLM_ECANCEL);
	KUNIT_EXPECT_EQ(test, f->cancels, 2);
	KUNIT_EXPECT_EQ(test, f->probes, 2);
	KUNIT_EXPECT_EQ(test, f->unlocks, 1);
	KUNIT_EXPECT_EQ(test, lksb.lksb.sb_lkid, 42U);

	/* A lost NL downgrade must let removal proceed to destruction. */
	lksb.lksb.sb_lkid = 42;
	init_completion(&lksb.completion);
	KUNIT_EXPECT_EQ(test, scst_dlm_wait_for_grant(NULL, DLM_LOCK_NL, &lksb,
						      DLM_LKF_CONVERT, PR_LOCK, NULL, 0),
			-ETIMEDOUT);
	KUNIT_EXPECT_EQ(test, lksb.lksb.sb_lkid, 42U);

	/* A delayed original grant must drain before POST is rearmed. */
	{
		struct scst_pr_dlm_data *dlm = kunit_kzalloc(test, sizeof(*dlm), GFP_KERNEL);

		KUNIT_ASSERT_NOT_NULL(test, dlm);
		memset(f, 0, sizeof(*f));
		kunit_activate_static_stub(test, scst_dlm_lock_wait, dlm_missing_post);
		dlm_assert_stub(test, scst_dlm_lock_wait, dlm_missing_post);
		mutex_init(&dlm->ls_mutex);
		dlm->ls = (void *)dlm;
		dlm->local_nodeid = 23;
		dlm->pre_upd_lksb.lksb.sb_lkid = 40;
		dlm->post_upd_lksb.lksb.sb_lkid = 42;
		dlm->post_upd_lksb.pr_dlm = dlm;
		scst_pre_upd_work(&dlm->pre_upd_work);
		KUNIT_EXPECT_TRUE(test, f->released_pre);
		KUNIT_EXPECT_EQ(test, f->unlocks, 1);
		KUNIT_EXPECT_EQ(test, dlm->post_upd_lksb.lksb.sb_lkid, 43U);
		mutex_destroy(&dlm->ls_mutex);
	}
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
	for (i = 0; i < 2; i++)
		list_add_tail(&regs[i].dev_registrants_list_entry, &dev->dev_registrants_list);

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
	KUNIT_CASE(scst_dlm_move_remote_registrant),
	KUNIT_CASE(scst_dlm_move_local_registrant),
	KUNIT_CASE(scst_dlm_retry_slot_after_unregister),
	KUNIT_CASE(scst_dlm_move_before_notification),
	KUNIT_CASE(scst_dlm_ua_reconnect),
	KUNIT_CASE(scst_dlm_login_after_sender_exit),
	KUNIT_CASE(scst_dlm_ua_after_gap),
	KUNIT_CASE(scst_dlm_remote_ua_batch_retry),
	KUNIT_CASE(scst_dlm_ua_unknown_version),
	KUNIT_CASE(scst_dlm_ua_rollback),
	KUNIT_CASE(scst_dlm_ua_local_duplicate),
	KUNIT_CASE(scst_dlm_ua_registration_isolation),
	KUNIT_CASE(scst_dlm_rejoin_all_registrants),
	KUNIT_CASE(scst_dlm_ua_reregister),
	KUNIT_CASE(scst_dlm_unregister_without_post),
	KUNIT_CASE(scst_dlm_unregister_without_pre),
	KUNIT_CASE(scst_dlm_release_without_pre),
	KUNIT_CASE(scst_dlm_spc2_without_pre),
	KUNIT_CASE(scst_dlm_register_without_pre),
	KUNIT_CASE(scst_dlm_join_after_departure),
	KUNIT_CASE(scst_dlm_join_empty_data),
	KUNIT_CASE(scst_dlm_invalid_data_after_departure),
	KUNIT_CASE(scst_dlm_invalid_reg_after_departure),
	KUNIT_CASE(scst_dlm_invalid_reg_before_retry),
	KUNIT_CASE(scst_dlm_invalid_reg_peer_repair),
	KUNIT_CASE(scst_dlm_ua_after_lun_replace),
	KUNIT_CASE(scst_dlm_ua_retry_publication),
	KUNIT_CASE(scst_dlm_lost_update_bast),
	KUNIT_CASE(scst_dlm_ua_retry_handoff),
	KUNIT_CASE(scst_dlm_ua_retry_import),
	KUNIT_CASE(scst_dlm_cancelled_command),
	KUNIT_CASE(scst_dlm_late_grants),
	KUNIT_CASE(scst_dlm_remote_reset),
	KUNIT_CASE(scst_dlm_reserve_after_missed_reset),
	KUNIT_CASE(scst_dlm_release_at_cleanup),
	KUNIT_CASE(scst_dlm_cleanup_after_repair),
	KUNIT_CASE(scst_dlm_cancelled_pw_commands),
	KUNIT_CASE(scst_dlm_missing_grant),
	KUNIT_CASE(scst_dlm_missing_conversion),
	KUNIT_CASE(scst_dlm_cancel_recovery),
	KUNIT_CASE(scst_dlm_missing_unlock),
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
