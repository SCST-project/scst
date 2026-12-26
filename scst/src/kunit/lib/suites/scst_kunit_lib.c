// SPDX-License-Identifier: GPL-2.0-only
#include "../../scst_kunit.h"

#ifdef INSIDE_KERNEL_TREE
#include <scst/scst.h>
#else
#include "scst.h"
#endif

#include "../../../scst_priv.h"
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

#if (defined(CONFIG_DLM) || defined(CONFIG_DLM_MODULE)) && !defined(CONFIG_SCST_NO_DLM)
static int dlm_test_lock(dlm_lockspace_t *ls, int mode, struct scst_lksb *lksb, int flags,
			 const char *name, void (*bast)(void *, int))
{
	struct dlm_ua_lvb *ua = kunit_get_current_test()->priv;

	lksb->lksb.sb_lkid = 1;
	if (mode == DLM_LOCK_CR && !strcmp(name, "pr_reg_00_ua_00"))
		memcpy(ua, lksb->lksb.sb_lvbptr, sizeof(*ua));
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
	kunit_activate_static_stub(test, scst_dlm_remove_lock, dlm_test_unlock);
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

	/* Send another UA before the receiving node acknowledges the first. */
	scst_pr_write_lock(dev);
	scst_pr_send_ua_reg(dev, reg, scst_sense_reservation_released);
	scst_pr_write_unlock(dev);
	mutex_lock(&dlm->ls_mutex);
	scst_copy_to_dlm(dev, NULL);
	mutex_unlock(&dlm->ls_mutex);
	KUNIT_EXPECT_EQ(test, list_count_nodes(&reg->sent_rem_ua_list), 2U);

	/* An acknowledgment resets the slot index and retires both UAs. */
	reg->next_rem_ua_idx = 0;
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
	kunit_activate_static_stub(test, scst_dlm_remove_lock, dlm_test_unlock);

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

struct dlm_nexus_fixture {
	struct scst_pr_dlm_data dlm;
	struct scst_device dev;
	struct scst_tgt tgt;
	struct scst_tgt_dev td;
	struct scst_session sess;
	struct pr_reg_lvb slot;
};

static int dlm_nexus_lock(dlm_lockspace_t *ls, int mode, struct scst_lksb *lksb, int flags,
			  const char *name, void (*bast)(void *, int))
{
	const struct dlm_nexus_fixture *f = kunit_get_current_test()->priv;
	const struct dlm_ua_lvb ua = {
		.version = 1, .key = UNIT_ATTENTION, .asc = 0x2a, .ascq = 0x04,
	};

	lksb->lksb.sb_lkid = 1;
	if (mode == DLM_LOCK_PW && !(flags & DLM_LKF_CONVERT)) {
		if (!strcmp(name, "pr_reg_00"))
			memcpy(lksb->lksb.sb_lvbptr, &f->slot, sizeof(f->slot));
		else if (!strcmp(name, "pr_reg_00_ua_00"))
			memcpy(lksb->lksb.sb_lvbptr, &ua, sizeof(ua));
	}
	return 0;
}

static void dlm_move_nexus(struct kunit *test, bool late_login)
{
	struct scst_dev_registrant *reg;
	struct dlm_nexus_fixture *f = kunit_kzalloc(test, sizeof(*f), GFP_KERNEL);
	struct scst_tgt_dev_UA *ua, *tmp;
	struct scst_device *dev;
	struct pr_lvb *lvb;
	bool modified = false;
	int res;

	KUNIT_ASSERT_NOT_NULL(test, f);
	test->priv = f;
	kunit_activate_static_stub(test, scst_dlm_lock_wait, dlm_nexus_lock);
	kunit_activate_static_stub(test, scst_dlm_remove_lock, dlm_test_unlock);

	dev = &f->dev;
	scst_pr_init(dev);
	spin_lock_init(&dev->dev_lock);
	INIT_LIST_HEAD(&dev->dev_tgt_dev_list);
	dev->cl_ops = &scst_dlm_cl_ops;
	dev->pr_dlm = &f->dlm;
	mutex_init(&f->dlm.ls_mutex);
	f->dlm.local_nodeid = 23;
	f->td.dev = dev;
	f->td.sess = &f->sess;
	f->sess.tgt = &f->tgt;
	f->sess.transport_id = f->slot.tid;
	f->tgt.rel_tgt_id = 2;
	spin_lock_init(&f->td.tgt_dev_lock);
	INIT_LIST_HEAD(&f->td.UA_list);
	if (!late_login)
		list_add(&f->td.dev_tgt_dev_list_entry, &dev->dev_tgt_dev_list);

	/* Node 17 created both registrations. Node 23 serves port 2. */
	lvb = (void *)f->dlm.lvb;
	lvb->nr_registrants = cpu_to_be32(1);
	f->slot.version = 1;
	f->slot.registered_by_nodeid = cpu_to_be32(17);
	f->slot.rel_tgt_id = cpu_to_be16(2);
	f->slot.key = cpu_to_be64(1);
	mutex_lock(&scst_mutex);
	mutex_lock(&f->dlm.ls_mutex);
	res = scst_copy_from_dlm(dev, NULL, &modified);
	KUNIT_EXPECT_EQ(test, res, 0);
	scst_pr_write_lock(dev);
	reg = scst_pr_find_reg(dev, f->slot.tid, 2);
	scst_pr_write_unlock(dev);
	KUNIT_EXPECT_NOT_NULL(test, reg);
	if (!reg)
		goto out;

	/* Removing a different port moves this registration from slot 3 to 0. */
	reg->dlm_idx = 3;
	scst_copy_to_dlm(dev, NULL);
	memcpy(&f->slot, reg->lvb, sizeof(f->slot));
	if (late_login) {
		KUNIT_EXPECT_EQ(test, be32_to_cpu(f->slot.registered_by_nodeid), 17U);
		KUNIT_EXPECT_NULL(test, reg->tgt_dev);
		list_add(&f->td.dev_tgt_dev_list_entry, &dev->dev_tgt_dev_list);
		KUNIT_EXPECT_EQ(test, scst_pr_init_tgt_dev(&f->td), 0);
	} else {
		KUNIT_EXPECT_EQ(test, be32_to_cpu(f->slot.registered_by_nodeid), 23U);
	}
	KUNIT_EXPECT_PTR_EQ(test, f->td.registrant, reg);

	/* Import RESERVATIONS RELEASED from node 17 at the new slot. */
	f->slot.next_rem_ua_idx = cpu_to_be16(1);
	res = scst_copy_from_dlm(dev, NULL, &modified);
	KUNIT_EXPECT_EQ(test, res, 0);
	KUNIT_EXPECT_EQ(test, reg->registered_by_nodeid, 23U);
	KUNIT_EXPECT_EQ(test, reg->next_rem_ua_idx, 0);
	KUNIT_EXPECT_TRUE(test, modified);
	KUNIT_EXPECT_TRUE(test, list_is_singular(&f->td.UA_list));
	list_for_each_entry_safe(ua, tmp, &f->td.UA_list, UA_list_entry) {
		KUNIT_EXPECT_EQ(test, ua->UA_sense_buffer[12], 0x2a);
		KUNIT_EXPECT_EQ(test, ua->UA_sense_buffer[13], 0x04);
		spin_lock_bh(&f->td.tgt_dev_lock);
		scst_tgt_dev_del_free_UA(&f->td, ua);
		spin_unlock_bh(&f->td.tgt_dev_lock);
	}
out:
	scst_pr_write_lock(dev);
	scst_pr_clear_dev(dev);
	scst_pr_write_unlock(dev);
	mutex_unlock(&f->dlm.ls_mutex);
	mutex_unlock(&scst_mutex);
	mutex_destroy(&f->dlm.ls_mutex);
}

static void scst_dlm_move_local_registrant(struct kunit *test)
{
	dlm_move_nexus(test, false);
}

static void scst_dlm_login_after_move(struct kunit *test)
{
	dlm_move_nexus(test, true);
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
	kunit_activate_static_stub(test, scst_dlm_remove_lock, dlm_test_unlock);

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

struct dlm_join_fixture {
	struct scst_device dev;
	struct scst_pr_dlm_data dlm;
	int toggles;
	int imports;
	bool repaired;
};

static int dlm_join_lock(dlm_lockspace_t *ls, int mode, struct scst_lksb *lksb, int flags,
			 const char *name, void (*bast)(void *, int))
{
	struct kunit *test = kunit_get_current_test();
	struct dlm_join_fixture *f = test->priv;

	lksb->lksb.sb_lkid = 1;
	if (mode == DLM_LOCK_PR) {
		KUNIT_EXPECT_STREQ(test, name, f->toggles == 1 ? "pr_pre_join_17" :
				   "pr_post_join_17");
		f->toggles++;
	} else if (mode == DLM_LOCK_PW && (flags & DLM_LKF_CONVERT)) {
		/* The responder has now dropped the post-join lock and may leave. */
		KUNIT_EXPECT_EQ(test, f->toggles, 3);
		KUNIT_EXPECT_PTR_EQ(test, lksb, &f->dlm.data_lksb);
		f->repaired = true;
	} else if (mode == DLM_LOCK_PW) {
		struct pr_reg_lvb *slot = (void *)lksb->lksb.sb_lvbptr;

		KUNIT_EXPECT_STREQ(test, name, "pr_reg_00");
		f->imports++;
		if (!f->repaired) {
			lksb->lksb.sb_flags = DLM_SBF_VALNOTVALID;
			return 0;
		}
		slot->version = 1;
		slot->key = cpu_to_be64(11);
		slot->rel_tgt_id = cpu_to_be16(2);
		slot->is_holder = 1;
	}
	return 0;
}

static void scst_dlm_join_after_repair(struct kunit *test)
{
	struct dlm_join_fixture *f = kunit_kzalloc(test, sizeof(*f), GFP_KERNEL);
	struct scst_device *dev;
	struct pr_lvb *lvb;
	u32 peer = 17;
	int res;

	KUNIT_ASSERT_NOT_NULL(test, f);
	test->priv = f;
	kunit_activate_static_stub(test, scst_dlm_lock_wait, dlm_join_lock);
	kunit_activate_static_stub(test, scst_dlm_remove_lock, dlm_test_unlock);
	dev = &f->dev;
	scst_pr_init(dev);
	spin_lock_init(&dev->dev_lock);
	INIT_LIST_HEAD(&dev->dev_tgt_dev_list);
	dev->virt_name = "join-test";
	dev->cl_ops = &scst_dlm_cl_ops;
	dev->pr_dlm = &f->dlm;
	f->dlm.dev = dev;
	f->dlm.local_nodeid = 23;
	f->dlm.participants = 1;
	f->dlm.nodeid = &peer;
	mutex_init(&f->dlm.ls_mutex);
	lvb = (void *)f->dlm.lvb;
	lvb->version = 1;
	lvb->nr_registrants = cpu_to_be32(1);
	lvb->pr_is_set = 1;
	lvb->pr_type = TYPE_EXCLUSIVE_ACCESS;
	mutex_lock(&f->dlm.ls_mutex);
	res = scst_dlm_join_data(dev, NULL);
	KUNIT_EXPECT_EQ(test, res, 0);
	KUNIT_EXPECT_EQ(test, f->imports, 2);
	KUNIT_EXPECT_TRUE(test, dev->cl_ops->pr_is_set(dev));
	KUNIT_EXPECT_EQ(test, dev->pr_type, TYPE_EXCLUSIVE_ACCESS);
	KUNIT_EXPECT_NOT_NULL(test, dev->pr_holder);
	if (dev->pr_holder)
		KUNIT_EXPECT_EQ(test, be64_to_cpu(dev->pr_holder->key), 11ULL);
	scst_pr_write_lock(dev);
	scst_pr_clear_dev(dev);
	scst_pr_write_unlock(dev);
	mutex_unlock(&f->dlm.ls_mutex);
	mutex_destroy(&f->dlm.ls_mutex);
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
	kunit_activate_static_stub(test, scst_dlm_read_nodeids, dlm_unexpected_join);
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
#if (defined(CONFIG_DLM) || defined(CONFIG_DLM_MODULE)) && !defined(CONFIG_SCST_NO_DLM)
	KUNIT_CASE(scst_dlm_move_remote_registrant),
	KUNIT_CASE(scst_dlm_move_local_registrant),
	KUNIT_CASE(scst_dlm_login_after_move),
	KUNIT_CASE(scst_dlm_cancelled_command),
	KUNIT_CASE(scst_dlm_join_after_repair),
	KUNIT_CASE(scst_dlm_workqueue_failures),
	KUNIT_CASE(scst_dlm_reread_after_peer_update),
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
