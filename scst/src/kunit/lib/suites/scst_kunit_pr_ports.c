// SPDX-License-Identifier: GPL-2.0-only
#include "../../scst_kunit.h"
#include "scst.h"
#include "../../../scst_priv.h"
#include "../../../scst_lib_test.h"
#include "../../../scst_pres.h"
#include "../../../scst_dlm.h"
#include "../../../scst_dlm_test.h"

struct pr_ports_fixture {
	struct scst_device dev;
	struct scst_tgt tgt;
	struct scst_session sess;
	struct scst_tgt_dev td;
	struct scst_cmd cmd;
	u8 tid[TID_COMMON_SIZE];
	struct scst_session peer_sess;
	struct scst_tgt_dev peer;
	u8 peer_tid[TID_COMMON_SIZE];
	struct pr_ports_fixture *creator;
	struct pr_lvb data;
	struct pr_reg_lvb slots[4];
	struct dlm_ua_lvb ua[8];
	unsigned int ua_reads;
	unsigned int ua_writes;
	unsigned int ua_unlocks;
	unsigned int sysfs_creates;
	u8 login_action;
	bool release_first;
	bool import_release;
	bool fail_move_send;
	bool fail_move_ack;
	bool republish;
	bool move_again;
	bool fail_second_send;
	bool sender_updates;
	int fail_ua_mode;
	bool fail_slot_pw;
};

static void pr_ports_add_nexus(struct pr_ports_fixture *f, struct scst_tgt_dev *td,
			       struct scst_session *sess, u8 *tid)
{
	sess->tgt = &f->tgt;
	sess->transport_id = tid;
	td->sess = sess;
	td->dev = &f->dev;
	spin_lock_init(&td->tgt_dev_lock);
	INIT_LIST_HEAD(&td->UA_list);
	list_add(&td->dev_tgt_dev_list_entry, &f->dev.dev_tgt_dev_list);
}

static void pr_ports_init_node(struct pr_ports_fixture *f, u16 port)
{
	scst_pr_init(&f->dev);
	spin_lock_init(&f->dev.dev_lock);
	INIT_LIST_HEAD(&f->dev.dev_tgt_dev_list);
	f->dev.virt_name = "pr-ports-test";
	f->tgt.rel_tgt_id = port;
	f->peer_tid[8] = 1;
	pr_ports_add_nexus(f, &f->td, &f->sess, f->tid);
	pr_ports_add_nexus(f, &f->peer, &f->peer_sess, f->peer_tid);
	f->cmd.dev = &f->dev;
	f->cmd.tgt_dev = &f->td;
	f->cmd.sess = &f->sess;
	f->cmd.tgt = &f->tgt;
	f->cmd.cdb = f->cmd.cdb_buf;
}

static int pr_ports_init(struct kunit *test)
{
	struct pr_ports_fixture *f = kunit_kzalloc(test, sizeof(*f), GFP_KERNEL);

	if (!f)
		return -ENOMEM;
	pr_ports_init_node(f, 1);
	test->priv = f;
	return 0;
}

static void pr_ports_cleanup_node(struct pr_ports_fixture *f)
{
	struct scst_dev_registrant *reg, *next;
	struct scst_tgt_dev *td;

	/* Release simulated locks and UAs while KUnit still owns the DLM data. */
	scst_pr_write_lock(&f->dev);
	list_for_each_entry_safe(reg, next, &f->dev.dev_registrants_list,
				 dev_registrants_list_entry)
		scst_pr_remove_registrant(&f->dev, reg);
	scst_pr_write_unlock(&f->dev);
	if (f->dev.pr_dlm)
		mutex_destroy(&f->dev.pr_dlm->ls_mutex);
	mutex_destroy(&f->dev.dev_pr_mutex);

	/* Also clean up any UA misdirected to the old mapping on a failure. */
	if (test_bit(SCST_TGT_DEV_UNLINKED, &f->peer.tgt_dev_flags))
		list_add(&f->peer.dev_tgt_dev_list_entry, &f->dev.dev_tgt_dev_list);
	list_for_each_entry(td, &f->dev.dev_tgt_dev_list, dev_tgt_dev_list_entry) {
		struct scst_tgt_dev_UA *ua, *tmp;

		spin_lock_bh(&td->tgt_dev_lock);
		list_for_each_entry_safe(ua, tmp, &td->UA_list, UA_list_entry)
			scst_tgt_dev_del_free_UA(td, ua);
		spin_unlock_bh(&td->tgt_dev_lock);
	}
}

/* The KUnit suite exit callback requires a mutable test parameter. */
/* cppcheck-suppress constParameterCallback symbolName=test */
static void pr_ports_exit(struct kunit *test)
{
	struct pr_ports_fixture *f = test->priv;

	if (!f)
		return;
	if (f->creator)
		pr_ports_cleanup_node(f->creator);
	pr_ports_cleanup_node(f);
}

static void pr_ports_register(struct pr_ports_fixture *f)
{
	u8 params[24] = {};

	put_unaligned_be64(1, params + 8);
	params[20] = 1;
	mutex_lock(&f->dev.dev_pr_mutex);
	scst_pr_register(&f->cmd, params, sizeof(params));
	mutex_unlock(&f->dev.dev_pr_mutex);
}

static void pr_ports_unregister(struct pr_ports_fixture *f)
{
	u8 params[24] = { [20] = BIT(2) | BIT(0) };

	put_unaligned_be64(1, params);
	mutex_lock(&f->dev.dev_pr_mutex);
	scst_pr_register(&f->cmd, params, sizeof(params));
	mutex_unlock(&f->dev.dev_pr_mutex);
}

static void pr_ports_unregister_all_ports(struct kunit *test)
{
	struct pr_ports_fixture *f = test->priv;
	struct scst_dev_registrant *remote;

	pr_ports_register(f);
	KUNIT_ASSERT_NOT_NULL(test, f->td.registrant);

	/* Port 2 has a registration but no local target or session. */
	mutex_lock(&f->dev.dev_pr_mutex);
	remote = scst_pr_add_registrant(&f->dev, f->tid, 2, cpu_to_be64(1), false);
	scst_pr_set_holder(&f->dev, NULL, SCOPE_LU, TYPE_EXCLUSIVE_ACCESS_ALL_REG);
	mutex_unlock(&f->dev.dev_pr_mutex);
	KUNIT_ASSERT_NOT_NULL(test, remote);

	pr_ports_unregister(f);

	KUNIT_EXPECT_EQ(test, f->cmd.status, SAM_STAT_GOOD);
	KUNIT_EXPECT_TRUE(test, f->dev.pr_aptpl);
	KUNIT_EXPECT_NULL(test, f->td.registrant);
	KUNIT_EXPECT_TRUE(test, list_empty(&f->dev.dev_registrants_list));
	KUNIT_EXPECT_FALSE(test, f->dev.pr_is_set);
}

static void pr_ports_unregister_other_initiator(struct kunit *test)
{
	struct pr_ports_fixture *f = test->priv;
	struct scst_dev_registrant *other, *remote;
	u8 params[24] = { [20] = BIT(2) | BIT(0) };

	pr_ports_register(f);
	KUNIT_ASSERT_NOT_NULL(test, f->td.registrant);

	/* Another initiator can share the key and the remote target port. */
	mutex_lock(&f->dev.dev_pr_mutex);
	remote = scst_pr_add_registrant(&f->dev, f->tid, 2, cpu_to_be64(1), false);
	other = scst_pr_add_registrant(&f->dev, f->peer_tid, 2, cpu_to_be64(1), false);
	scst_pr_set_holder(&f->dev, NULL, SCOPE_LU, TYPE_WRITE_EXCLUSIVE_ALL_REG);
	mutex_unlock(&f->dev.dev_pr_mutex);
	KUNIT_ASSERT_NOT_NULL(test, remote);
	KUNIT_ASSERT_NOT_NULL(test, other);

	mutex_lock(&f->dev.dev_pr_mutex);
	scst_pr_register_and_ignore(&f->cmd, params, sizeof(params));
	mutex_unlock(&f->dev.dev_pr_mutex);

	KUNIT_EXPECT_EQ(test, f->cmd.status, SAM_STAT_GOOD);
	KUNIT_EXPECT_NULL(test, f->td.registrant);
	KUNIT_ASSERT_TRUE(test, list_is_singular(&f->dev.dev_registrants_list));
	KUNIT_EXPECT_PTR_EQ(test, f->dev.dev_registrants_list.next,
			    &other->dev_registrants_list_entry);
	KUNIT_EXPECT_TRUE(test, f->dev.pr_is_set);
}

static void pr_ports_expect_release(struct kunit *test)
{
	struct pr_ports_fixture *f = test->priv;
	const struct scst_tgt_dev_UA *ua;
	bool released;

	KUNIT_ASSERT_TRUE(test, list_is_singular(&f->peer.UA_list));
	ua = list_first_entry(&f->peer.UA_list, struct scst_tgt_dev_UA, UA_list_entry);
	released = scst_analyze_sense(ua->UA_sense_buffer, ua->UA_valid_sense_len,
				      SCST_SENSE_ALL_VALID,
				      SCST_LOAD_SENSE(scst_sense_reservation_released));
	KUNIT_EXPECT_TRUE(test, released);
}

static void pr_ports_release(struct kunit *test, bool holder_first)
{
	struct pr_ports_fixture *f = test->priv;
	struct scst_dev_registrant *holder;

	pr_ports_register(f);
	KUNIT_ASSERT_NOT_NULL(test, f->td.registrant);

	mutex_lock(&f->dev.dev_pr_mutex);
	holder = scst_pr_add_registrant(&f->dev, f->tid, 2, cpu_to_be64(1), false);
	scst_pr_add_registrant(&f->dev, f->peer_tid, 1, cpu_to_be64(2), false);
	if (holder) {
		if (holder_first)
			list_move(&holder->dev_registrants_list_entry,
				  &f->dev.dev_registrants_list);
		scst_pr_set_holder(&f->dev, holder, SCOPE_LU, TYPE_WRITE_EXCLUSIVE_REGONLY);
	}
	mutex_unlock(&f->dev.dev_pr_mutex);
	KUNIT_ASSERT_NOT_NULL(test, holder);
	KUNIT_ASSERT_NOT_NULL(test, f->peer.registrant);

	pr_ports_unregister(f);

	KUNIT_EXPECT_EQ(test, f->cmd.status, SAM_STAT_GOOD);
	KUNIT_EXPECT_FALSE(test, f->dev.pr_is_set);
	KUNIT_EXPECT_NULL(test, f->td.registrant);
	KUNIT_EXPECT_TRUE(test, list_empty(&f->td.UA_list));
	KUNIT_EXPECT_NOT_NULL(test, f->peer.registrant);
	KUNIT_EXPECT_TRUE(test, list_is_singular(&f->dev.dev_registrants_list));
	pr_ports_expect_release(test);
}

static void pr_ports_holder_first(struct kunit *test)
{
	pr_ports_release(test, true);
}

static void pr_ports_issuer_first(struct kunit *test)
{
	pr_ports_release(test, false);
}

static int pr_ports_transport_id(struct scst_tgt *tgt __maybe_unused,
				 struct scst_session *sess __maybe_unused,
				 u8 **tid __maybe_unused)
{
	/* The fixture already supplies the session transport ID. */
	return -EOPNOTSUPP;
}

#if (defined(CONFIG_DLM) || defined(CONFIG_DLM_MODULE)) && !defined(CONFIG_SCST_NO_DLM)
static int pr_ports_lock(dlm_lockspace_t *ls, int mode, struct scst_lksb *lksb, int flags,
			 const char *name, void (*bast)(void *, int))
{
	struct pr_ports_fixture *f = kunit_get_current_test()->priv;
	static const char * const names[] = {
		"pr_reg_00", "pr_reg_01", "pr_reg_02", "pr_reg_03",
		"pr_reg_00_ua_00", "pr_reg_00_ua_01", "pr_reg_01_ua_00", "pr_reg_01_ua_01",
		"pr_reg_02_ua_00", "pr_reg_02_ua_01", "pr_reg_03_ua_00", "pr_reg_03_ua_01"
	};
	unsigned int i;
	void *lvb;
	size_t len;

	if (name && !strcmp(name, PR_LOCK)) {
		lksb->lksb.sb_lkid = U32_MAX;
		return 0;
	}
	/* Teardown checks the SPC-2 reservation, which is unset in this fixture. */
	if (name && !strcmp(name, PR_DATA_LOCK))
		return 0;

	/* Use the lock ID to identify a shared LVB on unnamed conversions. */
	if (flags & DLM_LKF_CONVERT) {
		i = lksb->lksb.sb_lkid - 1;
	} else {
		for (i = 0; i < ARRAY_SIZE(names); i++)
			if (!strcmp(name, names[i]))
				break;
		lksb->lksb.sb_lkid = i + 1;
	}
	if (i < ARRAY_SIZE(f->slots)) {
		if (f->fail_slot_pw && i == 1 && mode == DLM_LOCK_PW && (flags & DLM_LKF_CONVERT))
			return -EIO;
		if (f->fail_move_ack && mode == DLM_LOCK_CR &&
		    ((struct pr_reg_lvb *)lksb->lksb.sb_lvbptr)->move_ack)
			return -EIO;
		lvb = &f->slots[i];
		len = sizeof(f->slots[i]);
	} else {
		i -= ARRAY_SIZE(f->slots);
		if (i >= ARRAY_SIZE(f->ua))
			return -EINVAL;
		if (mode == f->fail_ua_mode) {
			if (!(flags & DLM_LKF_CONVERT))
				lksb->lksb.sb_lkid = 0;
			return -EIO;
		}
		lvb = &f->ua[i];
		len = sizeof(f->ua[i]);
		if (mode == DLM_LOCK_PW && !(flags & DLM_LKF_CONVERT))
			f->ua_reads++;
		if (mode == DLM_LOCK_CR)
			f->ua_writes++;
	}
	if (mode == DLM_LOCK_PW || mode == DLM_LOCK_PR)
		memcpy(lksb->lksb.sb_lvbptr, lvb, len);
	else if (mode == DLM_LOCK_CR)
		memcpy(lvb, lksb->lksb.sb_lvbptr, len);
	return 0;
}

static void pr_ports_unlock(dlm_lockspace_t *ls, struct scst_lksb *lksb, const char *name)
{
	struct pr_ports_fixture *f = kunit_get_current_test()->priv;

	if (lksb->lksb.sb_lkid != U32_MAX && lksb->lksb.sb_lkid > ARRAY_SIZE(f->slots))
		f->ua_unlocks++;
	lksb->lksb.sb_lkid = 0;
}

static void pr_ports_set_dlm(struct kunit *test, struct pr_ports_fixture *f, u32 node)
{
	struct scst_pr_dlm_data *dlm;

	dlm = kunit_kzalloc(test, sizeof(*dlm), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, dlm);
	mutex_init(&dlm->ls_mutex);
	dlm->local_nodeid = node;
	f->dev.pr_dlm = dlm;
	f->dev.cl_ops = &scst_dlm_cl_ops;
}

static void pr_ports_init_dlm(struct kunit *test)
{
	struct pr_ports_fixture *f = test->priv;

	f->fail_ua_mode = DLM_LOCK_IV;
	pr_ports_set_dlm(test, f, 1);
	kunit_activate_static_stub(test, scst_dlm_lock_wait, pr_ports_lock);
	kunit_activate_static_stub(test, scst_dlm_remove_lock, pr_ports_unlock);
	KUNIT_ASSERT_PTR_EQ(test, kunit_hooks.get_static_stub_address(test, scst_dlm_lock_wait),
			    &pr_ports_lock);
	KUNIT_ASSERT_PTR_EQ(test, kunit_hooks.get_static_stub_address(test, scst_dlm_remove_lock),
			    &pr_ports_unlock);
	f->dev.pr_dlm->ls = (dlm_lockspace_t *)f;
}

static void pr_ports_publish(struct pr_ports_fixture *node)
{
	struct pr_ports_fixture *f = kunit_get_current_test()->priv;
	struct scst_pr_dlm_data *dlm = node->dev.pr_dlm;

	mutex_lock(&dlm->ls_mutex);
	scst_copy_to_dlm(&node->dev, NULL);
	memcpy(&f->data, dlm->lvb, sizeof(f->data));
	mutex_unlock(&dlm->ls_mutex);
}

static void pr_ports_publish_move(struct pr_ports_fixture *node, bool fail_send)
{
	struct pr_ports_fixture *f = kunit_get_current_test()->priv;

	if (fail_send)
		f->fail_ua_mode = DLM_LOCK_NL;
	pr_ports_publish(node);
	f->fail_ua_mode = DLM_LOCK_IV;
}

static int pr_ports_read_update(struct pr_ports_fixture *node, bool *modified)
{
	const struct pr_ports_fixture *f = kunit_get_current_test()->priv;
	struct scst_pr_dlm_data *dlm = node->dev.pr_dlm;
	int res;

	if (f->data.pr_aptpl)
		return -EINVAL;
	mutex_lock(&dlm->ls_mutex);
	memcpy(dlm->lvb, &f->data, sizeof(f->data));
	res = scst_copy_from_dlm(&node->dev, NULL, modified);
	mutex_unlock(&dlm->ls_mutex);
	return res;
}

static void pr_ports_import(struct kunit *test, struct pr_ports_fixture *node, bool ack)
{
	bool modified = false;

	KUNIT_ASSERT_EQ(test, pr_ports_read_update(node, &modified), 0);
	KUNIT_EXPECT_EQ(test, modified, ack);
}

static void pr_ports_move_recipient(struct kunit *test, bool local)
{
	struct pr_ports_fixture *f = test->priv;
	struct scst_dev_registrant *other, *remote;
	const struct pr_reg_lvb *lvb;
	u16 peer_port = local ? f->tgt.rel_tgt_id : 2;

	pr_ports_init_dlm(test);

	/* Local holder, peer and remote port of the holder, in slot order. */
	pr_ports_register(f);
	KUNIT_ASSERT_NOT_NULL(test, f->td.registrant);
	mutex_lock(&f->dev.dev_pr_mutex);
	other = scst_pr_add_registrant(&f->dev, f->peer_tid, peer_port, cpu_to_be64(2), false);
	remote = scst_pr_add_registrant(&f->dev, f->tid, 2, cpu_to_be64(1), false);
	scst_pr_set_holder(&f->dev, f->td.registrant, SCOPE_LU, TYPE_EXCLUSIVE_ACCESS_REGONLY);
	mutex_unlock(&f->dev.dev_pr_mutex);
	KUNIT_ASSERT_NOT_NULL(test, other);
	KUNIT_ASSERT_NOT_NULL(test, remote);
	KUNIT_ASSERT_PTR_EQ(test, other->tgt_dev, local ? &f->peer : NULL);

	pr_ports_publish(f);
	KUNIT_ASSERT_EQ(test, f->td.registrant->registered_by_nodeid, 1U);
	KUNIT_ASSERT_EQ(test, other->dlm_idx, 1);
	KUNIT_ASSERT_EQ(test, remote->dlm_idx, 2);

	/* The surviving registration was imported from node 2. */
	other->registered_by_nodeid = 2;
	pr_ports_unregister(f);
	KUNIT_ASSERT_TRUE(test, list_is_singular(&f->dev.dev_registrants_list));
	KUNIT_ASSERT_PTR_EQ(test, list_first_entry(&f->dev.dev_registrants_list,
						   struct scst_dev_registrant,
						   dev_registrants_list_entry), other);
	if (local) {
		KUNIT_EXPECT_TRUE(test, list_is_singular(&f->peer.UA_list));
		KUNIT_EXPECT_TRUE(test, list_empty(&other->pending_rem_ua_list));
	} else {
		KUNIT_ASSERT_TRUE(test, list_is_singular(&other->pending_rem_ua_list));
	}

	pr_ports_publish(f);
	lvb = (const struct pr_reg_lvb *)other->lvb;
	KUNIT_EXPECT_EQ(test, other->dlm_idx, 0);
	KUNIT_EXPECT_EQ(test, be32_to_cpu(lvb->registered_by_nodeid), local ? 1U : 2U);
	KUNIT_EXPECT_EQ(test, be16_to_cpu(lvb->next_rem_ua_idx), local ? 0 : 1);
}

static void pr_ports_init_nodes(struct kunit *test)
{
	struct pr_ports_fixture *f = test->priv;

	pr_ports_init_dlm(test);
	f->creator = kunit_kzalloc(test, sizeof(*f->creator), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, f->creator);
	pr_ports_init_node(f->creator, 2);
	pr_ports_set_dlm(test, f->creator, 2);
}

static void pr_ports_move_disconnected(struct kunit *test)
{
	struct pr_ports_fixture *f = test->priv;
	struct scst_dev_registrant *other;

	pr_ports_init_nodes(test);

	/* Node 2 registered our port before the peer connected. */
	list_del_init(&f->peer.dev_tgt_dev_list_entry);
	pr_ports_register(f);
	KUNIT_ASSERT_NOT_NULL(test, f->td.registrant);
	scst_pr_write_lock(&f->dev);
	other = scst_pr_add_registrant(&f->dev, f->peer_tid, f->tgt.rel_tgt_id,
				       cpu_to_be64(2), false);
	scst_pr_write_unlock(&f->dev);
	KUNIT_ASSERT_NOT_NULL(test, other);
	KUNIT_ASSERT_NULL(test, other->tgt_dev);
	other->registered_by_nodeid = 2;

	pr_ports_publish(f);
	KUNIT_ASSERT_EQ(test, other->dlm_idx, 1);

	pr_ports_unregister(f);
	f->dev.pr_aptpl = 0; /* Keep the import off the filesystem. */
	pr_ports_publish(f);
	KUNIT_ASSERT_EQ(test, other->dlm_idx, 0);
	KUNIT_ASSERT_EQ(test, be32_to_cpu(f->slots[0].registered_by_nodeid), 2U);
}

static void pr_ports_login(struct kunit *test, int slot)
{
	struct pr_ports_fixture *f = test->priv;

	list_add(&f->peer.dev_tgt_dev_list_entry, &f->dev.dev_tgt_dev_list);
	KUNIT_ASSERT_EQ(test, scst_pr_init_tgt_dev(&f->peer), 0);
	scst_pr_finish_tgt_dev(&f->peer);
	KUNIT_ASSERT_NOT_NULL(test, f->peer.registrant);
	KUNIT_ASSERT_EQ(test, f->peer.registrant->dlm_idx, slot);
}

static void pr_ports_late_recipient(struct kunit *test, bool creator_first)
{
	struct pr_ports_fixture *f = test->priv;
	const struct scst_dev_registrant *other;

	pr_ports_move_disconnected(test);
	pr_ports_login(test, 0);
	other = f->peer.registrant;

	/* A third node publishes the release and notifies both peers. */
	f->ua[0] = (struct dlm_ua_lvb){ 1, SCST_LOAD_SENSE(scst_sense_reservation_released) };
	f->slots[0].next_rem_ua_idx = cpu_to_be16(1);
	if (creator_first) {
		pr_ports_import(test, f->creator, false);
		KUNIT_ASSERT_EQ(test, be16_to_cpu(f->slots[0].next_rem_ua_idx), 1);
		KUNIT_EXPECT_EQ(test, f->ua_reads, 0U);
	}
	pr_ports_import(test, f, true);
	if (!creator_first)
		pr_ports_import(test, f->creator, false);

	KUNIT_ASSERT_PTR_EQ(test, f->peer.registrant, other);
	pr_ports_expect_release(test);
	KUNIT_EXPECT_TRUE(test, list_empty(&f->creator->peer.UA_list));
	KUNIT_EXPECT_EQ(test, f->ua_reads, 1U);
	KUNIT_EXPECT_EQ(test, be16_to_cpu(f->slots[0].next_rem_ua_idx), 0);
}

static void pr_ports_creator_first(struct kunit *test)
{
	pr_ports_late_recipient(test, true);
}

static void pr_ports_creator_last(struct kunit *test)
{
	pr_ports_late_recipient(test, false);
}

static void pr_ports_publish_release(struct kunit *test, struct pr_ports_fixture *node)
{
	u8 params[24] = {};

	put_unaligned_be64(1, params);
	node->cmd.cdb[2] = TYPE_WRITE_EXCLUSIVE_REGONLY;
	scst_pr_write_lock(&node->dev);
	scst_pr_reserve(&node->cmd, params, sizeof(params));
	scst_pr_write_unlock(&node->dev);
	KUNIT_ASSERT_TRUE(test, node->dev.pr_is_set);
	pr_ports_publish(node);
	scst_pr_write_lock(&node->dev);
	scst_pr_release(&node->cmd, params, sizeof(params));
	scst_pr_write_unlock(&node->dev);
	KUNIT_ASSERT_EQ(test, node->cmd.status, SAM_STAT_GOOD);
	KUNIT_ASSERT_FALSE(test, node->dev.pr_is_set);
	pr_ports_publish(node);
}

static void pr_ports_repeated_release(struct kunit *test)
{
	struct pr_ports_fixture *f = test->priv;
	struct pr_ports_fixture *creator;
	struct scst_dev_registrant *remote;
	int i;

	pr_ports_move_disconnected(test);
	creator = f->creator;
	pr_ports_import(test, creator, false);
	scst_pr_write_lock(&creator->dev);
	remote = scst_pr_find_reg(&creator->dev, f->peer_tid, f->tgt.rel_tgt_id);
	scst_pr_write_unlock(&creator->dev);
	KUNIT_ASSERT_NOT_NULL(test, remote);
	KUNIT_ASSERT_NULL(test, remote->tgt_dev);
	pr_ports_register(creator);
	KUNIT_ASSERT_NOT_NULL(test, creator->td.registrant);
	creator->dev.pr_aptpl = 0;

	for (i = 0; i < 3; i++) {
		pr_ports_publish_release(test, creator);
		pr_ports_import(test, f, false);
		KUNIT_EXPECT_TRUE(test, list_empty(&remote->pending_rem_ua_list));
		KUNIT_ASSERT_TRUE(test, list_is_singular(&remote->sent_rem_ua_list));
		KUNIT_ASSERT_EQ(test, be16_to_cpu(f->slots[0].next_rem_ua_idx), 1);
	}
	KUNIT_EXPECT_EQ(test, f->ua_writes, 1U);
	KUNIT_EXPECT_EQ(test, f->ua_reads, 0U);

	pr_ports_login(test, 0);
	pr_ports_expect_release(test);
	pr_ports_import(test, f, false);
	KUNIT_EXPECT_EQ(test, f->ua_reads, 1U);
	KUNIT_EXPECT_EQ(test, be16_to_cpu(f->slots[0].next_rem_ua_idx), 0);

	/* A new release may precede the sender's reread of the acknowledgment. */
	pr_ports_publish_release(test, creator);
	KUNIT_EXPECT_EQ(test, f->ua_writes, 2U);
	KUNIT_EXPECT_TRUE(test, list_is_singular(&remote->sent_rem_ua_list));
	pr_ports_import(test, f, true);
	pr_ports_import(test, creator, false);
	KUNIT_EXPECT_TRUE(test, list_empty(&remote->sent_rem_ua_list));
	KUNIT_EXPECT_EQ(test, remote->next_rem_ua_idx, 0);

	/* Within one update only identical sense codes may be combined. */
	scst_pr_write_lock(&creator->dev);
	scst_pr_send_ua_reg(&creator->dev, remote,
			    SCST_LOAD_SENSE(scst_sense_reservation_released));
	scst_pr_send_ua_reg(&creator->dev, remote,
			    SCST_LOAD_SENSE(scst_sense_reservation_preempted));
	scst_pr_send_ua_reg(&creator->dev, remote,
			    SCST_LOAD_SENSE(scst_sense_reservation_released));
	scst_pr_write_unlock(&creator->dev);
	pr_ports_publish(creator);
	KUNIT_EXPECT_EQ(test, be16_to_cpu(f->slots[0].next_rem_ua_idx), 2);
	KUNIT_EXPECT_NE(test, f->ua[0].ascq, f->ua[1].ascq);
}

static void pr_ports_compact_queue(struct kunit *test, bool login_first, bool local, u16 login_idx)
{
	struct pr_ports_fixture *f = test->priv;
	struct pr_ports_fixture *writer;
	struct scst_dev_registrant *other, *remote;

	pr_ports_init_nodes(test);
	writer = local ? f : f->creator;

	/* X/A, disconnected Y/A, X/B. Both nodes know the old queue. */
	list_del_init(&f->peer.dev_tgt_dev_list_entry);
	pr_ports_register(f);
	KUNIT_ASSERT_NOT_NULL(test, f->td.registrant);
	f->dev.pr_aptpl = 0;
	scst_pr_write_lock(&f->dev);
	other = scst_pr_add_registrant(&f->dev, f->peer_tid, 1, cpu_to_be64(2), false);
	remote = scst_pr_add_registrant(&f->dev, f->tid, 2, cpu_to_be64(1), false);
	scst_pr_write_unlock(&f->dev);
	KUNIT_ASSERT_NOT_NULL(test, other);
	KUNIT_ASSERT_NOT_NULL(test, remote);
	KUNIT_ASSERT_NULL(test, other->tgt_dev);
	pr_ports_publish_release(test, f);
	KUNIT_ASSERT_EQ(test, other->dlm_idx, 1);
	KUNIT_ASSERT_EQ(test, be16_to_cpu(f->slots[1].next_rem_ua_idx), 1);
	/* A republished copy can be first here but second in the original queue. */
	if (login_idx)
		f->ua[2].move_idx = cpu_to_be16(login_idx);
	/* X/B acknowledges its own UA. Y/A remains disconnected. */
	pr_ports_import(test, f->creator, true);
	KUNIT_ASSERT_NOT_NULL(test, f->creator->td.registrant);
	KUNIT_ASSERT_EQ(test, f->ua_reads, 1U);

	if (login_first) {
		/* The writer has not reread the acknowledgment yet. */
		pr_ports_login(test, 1);
		pr_ports_expect_release(test);
		KUNIT_ASSERT_EQ(test, be16_to_cpu(f->slots[1].next_rem_ua_idx), 0);
	}

	if (!local && !login_first) {
		u32 generation = writer->dev.pr_generation;

		/* A failed read must leave both X ports and the old queue intact. */
		f->fail_ua_mode = DLM_LOCK_PW;
		pr_ports_unregister(writer);
		KUNIT_ASSERT_EQ(test, writer->cmd.status, SAM_STAT_BUSY);
		KUNIT_EXPECT_EQ(test, writer->dev.pr_generation, generation);
		KUNIT_ASSERT_NOT_NULL(test, writer->td.registrant);
		pr_ports_publish(writer);
		KUNIT_ASSERT_EQ(test, be32_to_cpu(f->data.nr_registrants), 3U);
		KUNIT_ASSERT_EQ(test, be16_to_cpu(f->slots[1].next_rem_ua_idx), 1);
		writer->cmd.status = SAM_STAT_GOOD;
		writer->cmd.completed = 0;
		f->fail_ua_mode = DLM_LOCK_IV;
	}
	pr_ports_unregister(writer);
	KUNIT_ASSERT_EQ(test, writer->cmd.status, SAM_STAT_GOOD);
	writer->dev.pr_aptpl = 0;
	pr_ports_publish_move(writer, f->fail_second_send);
	KUNIT_ASSERT_EQ(test, be32_to_cpu(f->data.nr_registrants), 1U);
	KUNIT_ASSERT_EQ(test, be16_to_cpu(f->slots[0].next_rem_ua_idx),
			!login_first && !f->fail_second_send);
	if (!local)
		pr_ports_import(test, f, false);
	KUNIT_ASSERT_EQ(test, other->dlm_idx, 0);
	if (f->fail_second_send) {
		/* Reread our own acknowledgment before all LUNs finish attaching. */
		list_add(&f->peer.dev_tgt_dev_list_entry, &f->dev.dev_tgt_dev_list);
		KUNIT_ASSERT_EQ(test, scst_pr_init_tgt_dev(&f->peer), 0);
		KUNIT_EXPECT_EQ(test, be16_to_cpu(f->slots[0].move_ack), login_idx);
		pr_ports_import(test, f, false);
		KUNIT_EXPECT_TRUE(test, list_empty(&f->peer.UA_list));
		scst_pr_finish_tgt_dev(&f->peer);
	} else if (!login_first) {
		pr_ports_login(test, 0);
	}
	pr_ports_import(test, f, false);
	pr_ports_expect_release(test);
	KUNIT_EXPECT_EQ(test, be16_to_cpu(f->slots[0].next_rem_ua_idx), 0);
	KUNIT_EXPECT_EQ(test, be16_to_cpu(f->slots[0].move_ack), login_idx);
	KUNIT_EXPECT_EQ(test, f->ua_reads, login_first || f->fail_second_send ? 2U : 3U);
}

static void pr_ports_move_published(struct kunit *test)
{
	pr_ports_compact_queue(test, false, false, 0);
}

static void pr_ports_move_saved_index(struct kunit *test)
{
	pr_ports_compact_queue(test, false, false, 2);
}

static void pr_ports_move_private_index(struct kunit *test)
{
	struct pr_ports_fixture *f = test->priv;

	f->fail_second_send = true;
	pr_ports_compact_queue(test, false, true, 2);
}

static void pr_ports_move_sent(struct kunit *test)
{
	pr_ports_compact_queue(test, false, true, 0);
}

static void pr_ports_move_acknowledged(struct kunit *test)
{
	pr_ports_compact_queue(test, true, false, 0);
}

static void pr_ports_register_sender(struct kunit *test)
{
	struct pr_ports_fixture *f = test->priv;

	pr_ports_import(test, f->creator, false);
	pr_ports_register(f->creator);
	KUNIT_ASSERT_NOT_NULL(test, f->creator->td.registrant);
	f->creator->dev.pr_aptpl = 0;
}

static void pr_ports_publish_peer_release(struct kunit *test)
{
	struct pr_ports_fixture *f = test->priv;

	pr_ports_register_sender(test);
	pr_ports_publish_release(test, f->creator);
}

static void pr_ports_peer_release(struct kunit *test)
{
	pr_ports_move_disconnected(test);
	pr_ports_publish_peer_release(test);
	pr_ports_import(test, test->priv, false);
}

static int pr_ports_fail_threads(struct scst_tgt_dev *td)
{
	struct kunit *test = kunit_get_current_test();
	struct pr_ports_fixture *f = test->priv;
	bool ack = false;

	KUNIT_EXPECT_NULL(test, td->registrant);
	if (f->import_release) {
		KUNIT_EXPECT_EQ(test, pr_ports_read_update(f, &ack), 0);
		KUNIT_EXPECT_FALSE(test, ack);
	}
	return -ENOMEM;
}

static void pr_ports_check_failed_setup(struct kunit *test, bool import)
{
	static struct scst_tgt_template tgtt = {
		.get_initiator_port_transport_id = pr_ports_transport_id,
	};
	struct pr_ports_fixture *f = test->priv;
	struct scst_acg_dev ad = { .dev = &f->dev };
	struct scst_tgt_dev *td = NULL;
	void *stub;
	int res;

	pr_ports_peer_release(test);
	KUNIT_ASSERT_EQ(test, be16_to_cpu(f->slots[0].next_rem_ua_idx), 1);
	ad.acg = kunit_kzalloc(test, sizeof(*ad.acg), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, ad.acg);
	f->dev.handler = kunit_kzalloc(test, sizeof(*f->dev.handler), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, f->dev.handler);
	f->tgt.tgtt = &tgtt;
	f->import_release = import;
	kunit_activate_static_stub(test, scst_tgt_dev_setup_threads, pr_ports_fail_threads);
	stub = kunit_hooks.get_static_stub_address(test, scst_tgt_dev_setup_threads);
	KUNIT_ASSERT_PTR_EQ(test, stub, &pr_ports_fail_threads);

	mutex_lock(&scst_mutex);
	res = scst_alloc_add_tgt_dev(&f->peer_sess, &ad, &td);
	mutex_unlock(&scst_mutex);
	KUNIT_ASSERT_EQ(test, res, -ENOMEM);
	KUNIT_EXPECT_NULL(test, td);
	KUNIT_EXPECT_NULL(test, f->dev.pr_dlm->login_tgt_dev);
	KUNIT_EXPECT_TRUE(test, list_empty(&f->dev.pr_dlm->login_uas));
	KUNIT_EXPECT_EQ(test, f->ua_reads, import ? 1U : 0U);
	KUNIT_ASSERT_EQ(test, be16_to_cpu(f->slots[0].next_rem_ua_idx), 1);

	pr_ports_login(test, 0);
	pr_ports_expect_release(test);
	KUNIT_EXPECT_EQ(test, f->ua_reads, import ? 2U : 1U);
	KUNIT_EXPECT_EQ(test, be16_to_cpu(f->slots[0].next_rem_ua_idx), 0);
}

static void pr_ports_failed_setup(struct kunit *test)
{
	pr_ports_check_failed_setup(test, false);
}

static void pr_ports_failed_setup_after_import(struct kunit *test)
{
	pr_ports_check_failed_setup(test, true);
}

/* The second LUN is attaching with scst_mutex held. Return errors to the caller. */
static int pr_ports_change_reservation(struct pr_ports_fixture *f)
{
	struct pr_ports_fixture *sender = f->creator;
	u8 params[24] = {};
	bool ack = false;

	put_unaligned_be64(1, params);
	scst_pr_write_lock(&sender->dev);
	scst_pr_release(&sender->cmd, params, sizeof(params));
	scst_pr_write_unlock(&sender->dev);
	if (sender->cmd.status || sender->dev.pr_is_set)
		return -EIO;
	pr_ports_publish(sender);
	if (pr_ports_read_update(f, &ack) || !ack)
		return -EIO;

	/* The receiver becomes a holder without issuing a command. */
	sender->cmd.cdb[2] = TYPE_EXCLUSIVE_ACCESS_ALL_REG;
	scst_pr_write_lock(&sender->dev);
	scst_pr_reserve(&sender->cmd, params, sizeof(params));
	scst_pr_write_unlock(&sender->dev);
	if (sender->cmd.status || !sender->dev.pr_is_set)
		return -EIO;
	pr_ports_publish(sender);
	if (pr_ports_read_update(f, &ack) || ack)
		return -EIO;
	return 0;
}

static void pr_ports_remove_peer(struct pr_ports_fixture *f, u8 action)
{
	u8 params[24] = {};

	put_unaligned_be64(1, params);
	scst_pr_write_lock(&f->dev);
	if (action == PR_CLEAR) {
		scst_pr_clear(&f->cmd, params, sizeof(params));
	} else {
		put_unaligned_be64(2, params + 8);
		scst_pr_preempt(&f->cmd, params, sizeof(params));
	}
	scst_pr_write_unlock(&f->dev);
}

static int pr_ports_sysfs_create(struct scst_tgt_dev *td __maybe_unused)
{
	struct pr_ports_fixture *f = kunit_get_current_test()->priv;

	f->sysfs_creates++;
	if (f->sysfs_creates != 2)
		return 0;
	if (!f->login_action)
		return -ENOMEM;
	if (f->login_action == PR_RESERVE)
		return pr_ports_change_reservation(f);

	/* Remove the first LUN's registration while the second is attaching. */
	pr_ports_remove_peer(f, f->login_action);
	return 0;
}
#endif

static void pr_ports_sysfs_remove(struct scst_tgt_dev *td __maybe_unused)
{
	/* The create stub never publishes a kobject. */
}

static void pr_ports_ref_release(struct percpu_ref *ref __maybe_unused)
{
	/* The fixture retains the initial reference. */
}

#if (defined(CONFIG_DLM) || defined(CONFIG_DLM_MODULE)) && !defined(CONFIG_SCST_NO_DLM)
static void pr_ports_sender_update(struct kunit *test, const struct scst_tgt_dev *td)
{
	struct pr_ports_fixture *f = test->priv;
	struct pr_ports_fixture *sender = f->creator;
	bool ack = false;
	int res;

	/* X can publish before its reread of Y's acknowledgment. */
	if (f->login_action == PR_REGISTER_AND_MOVE) {
		pr_ports_register(sender);
		sender->dev.pr_aptpl = 0;
		KUNIT_EXPECT_NOT_NULL(test, sender->td.registrant);
	} else {
		u8 params[24] = {};

		put_unaligned_be64(1, params);
		scst_pr_write_lock(&sender->dev);
		scst_pr_reserve(&sender->cmd, params, sizeof(params));
		scst_pr_write_unlock(&sender->dev);
		KUNIT_EXPECT_PTR_EQ(test, sender->dev.pr_holder, sender->td.registrant);
	}
	KUNIT_EXPECT_EQ(test, sender->cmd.status, SAM_STAT_GOOD);
	pr_ports_publish(sender);

	/* A fatal assertion here would skip the caller's scst_mutex unlock. */
	res = pr_ports_read_update(f, &ack);
	KUNIT_EXPECT_EQ(test, res, 0);
	if (res)
		return;
	KUNIT_EXPECT_FALSE(test, ack);
	KUNIT_EXPECT_TRUE(test, list_empty(&td->UA_list));
	KUNIT_EXPECT_FALSE(test, test_bit(SCST_TGT_DEV_UA_PENDING, &td->tgt_dev_flags));
}

/* The first LUN is still linked and the fixture holds scst_mutex. */
static void pr_ports_reserve_moved(struct kunit *test, struct scst_tgt_dev *td)
{
	struct pr_ports_fixture *f = test->priv;
	u8 sense[SCST_SENSE_BUFFERSIZE] = {};
	int len = sizeof(sense);
	u8 params[24] = {};
	bool reset, released;

	f->cmd.tgt_dev = td;
	f->cmd.sess = td->sess;
	f->cmd.cdb[2] = TYPE_WRITE_EXCLUSIVE_REGONLY;
	put_unaligned_be64(3, params);
	KUNIT_EXPECT_EQ(test, scst_set_pending_UA(&f->cmd, sense, &len), 0);
	reset = scst_analyze_sense(sense, len, SCST_SENSE_ALL_VALID,
				   SCST_LOAD_SENSE(scst_sense_reset_UA));
	KUNIT_EXPECT_TRUE(test, reset);

	if (!f->sender_updates) {
		/* Consuming RESET alone must not allow RESERVE to cancel the release. */
		scst_pr_write_lock(&f->dev);
		scst_pr_reserve(&f->cmd, params, sizeof(params));
		scst_pr_write_unlock(&f->dev);
		KUNIT_EXPECT_EQ(test, f->cmd.status, SAM_STAT_BUSY);
		KUNIT_EXPECT_FALSE(test, f->dev.pr_is_set);
		f->cmd.status = SAM_STAT_GOOD;
		f->cmd.completed = 0;
	}

	len = sizeof(sense);
	KUNIT_EXPECT_EQ(test, scst_set_pending_UA(&f->cmd, sense, &len), 0);
	released = scst_analyze_sense(sense, len, SCST_SENSE_ALL_VALID,
				      SCST_LOAD_SENSE(scst_sense_reservation_released));
	KUNIT_EXPECT_TRUE(test, released);
	KUNIT_EXPECT_TRUE(test, list_empty(&td->UA_list));
	if (f->sender_updates) {
		pr_ports_sender_update(test, td);
	} else {
		scst_pr_write_lock(&f->dev);
		scst_pr_reserve(&f->cmd, params, sizeof(params));
		scst_pr_write_unlock(&f->dev);
		KUNIT_EXPECT_EQ(test, f->cmd.status, SAM_STAT_GOOD);
		KUNIT_EXPECT_PTR_EQ(test, f->dev.pr_holder, td->registrant);
	}
	f->cmd.tgt_dev = &f->td;
	f->cmd.sess = &f->sess;
}

static int pr_ports_republish_saved(struct kunit *test, struct pr_ports_fixture *f)
{
	unsigned int slot = f->move_again ? 2 : 1;
	u8 params[24] = {};
	bool ack = false;

	/* An unrelated REGISTER publishes Y's saved copy while Y is detached. */
	if (f->move_again) {
		u8 sense[SCST_SENSE_BUFFERSIZE] = {};
		int len = sizeof(sense);

		/* W consumes its own release before changing its key. */
		if (scst_set_pending_UA(&f->cmd, sense, &len) ||
		    !scst_analyze_sense(sense, len, SCST_SENSE_ALL_VALID,
					SCST_LOAD_SENSE(scst_sense_reservation_released)))
			return -EIO;
		put_unaligned_be64(4, params);
		put_unaligned_be64(5, params + 8);
		scst_pr_write_lock(&f->dev);
		scst_pr_register(&f->cmd, params, sizeof(params));
		scst_pr_write_unlock(&f->dev);
	} else {
		pr_ports_register(f);
	}
	if (f->cmd.status || !f->td.registrant)
		return -EIO;
	f->dev.pr_aptpl = 0;
	pr_ports_publish(f);
	KUNIT_EXPECT_EQ(test, be16_to_cpu(f->slots[slot].next_rem_ua_idx), 1);
	KUNIT_EXPECT_EQ(test, be16_to_cpu(f->slots[slot].move_ack), 0);
	if (pr_ports_read_update(f->creator, &ack) || ack)
		return -EIO;
	if (!f->move_again)
		return 0;

	/* Unregister W. Y's saved copy moves from slot 2 to slot 1. */
	put_unaligned_be64(5, params);
	put_unaligned_be64(0, params + 8);
	scst_pr_write_lock(&f->dev);
	scst_pr_register(&f->cmd, params, sizeof(params));
	scst_pr_write_unlock(&f->dev);
	if (f->cmd.status || f->td.registrant)
		return -EIO;
	pr_ports_publish_move(f, f->fail_second_send);
	KUNIT_EXPECT_EQ(test, be16_to_cpu(f->slots[1].next_rem_ua_idx), !f->fail_second_send);
	if (!f->fail_second_send)
		KUNIT_EXPECT_EQ(test, be16_to_cpu(f->ua[2].move_idx), 1);
	if (pr_ports_read_update(f->creator, &ack) || ack)
		return -EIO;
	return 0;
}
#endif

static void pr_ports_check_login(struct kunit *test, u8 action, bool single_lun,
				 int (*create)(struct scst_tgt_dev *))
{
	static struct scst_tgt_template tgtt = {
		.get_initiator_port_transport_id = pr_ports_transport_id,
	};
	struct pr_ports_fixture *f = test->priv;
	struct scst_session *sess = &f->peer_sess;
	struct scst_acg_dev ad[2] = {};
	struct scst_device *second;
	struct scst_tgt_dev *td;
	struct scst_tgt_dev_UA *ua;
	unsigned int releases = 0;
	unsigned int preemptions = 0;
	bool rekey = action == PR_REGISTER_AND_MOVE;
	bool peer_move = rekey || (action == PR_PREEMPT && f->import_release);
	bool remove = action == PR_CLEAR || (action == PR_PREEMPT && !peer_move);
	bool local = action == PR_RELEASE;
	bool peer_clear = action == PR_CLEAR && f->import_release;
	unsigned int expected_releases = !single_lun || f->release_first || f->import_release;
	unsigned int reads = peer_clear || (!local && !single_lun);
	unsigned int first_creates = local || single_lun ? 1 : 2;
	unsigned int nr_luns = single_lun ? 1 : ARRAY_SIZE(ad);
	unsigned int i;
	void *stub;
	int res;

	/* A failed send leaves no queue to read on the second import or at login. */
	if (rekey)
		reads = 3; /* RELEASE and RESERVE imports, then staging for the move. */
	else if (peer_move)
		reads = f->fail_move_send ? 2 : 4;
	if (f->move_again)
		reads++; /* W also imports the release. */
	f->login_action = action;
	second = kunit_kzalloc(test, sizeof(*second), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, second);
	sess->acg = kunit_kzalloc(test, sizeof(*sess->acg), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, sess->acg);
	f->dev.handler = kunit_kzalloc(test, sizeof(*f->dev.handler), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, f->dev.handler);
	kunit_activate_static_stub(test, scst_tgt_dev_sysfs_create, *create);
	kunit_activate_static_stub(test, scst_tgt_dev_sysfs_remove, pr_ports_sysfs_remove);
	stub = kunit_hooks.get_static_stub_address(test, scst_tgt_dev_sysfs_create);
	KUNIT_ASSERT_PTR_EQ(test, stub, create);
	stub = kunit_hooks.get_static_stub_address(test, scst_tgt_dev_sysfs_remove);
	KUNIT_ASSERT_PTR_EQ(test, stub, &pr_ports_sysfs_remove);

	res = percpu_ref_init(&f->dev.refcnt, pr_ports_ref_release, PERCPU_REF_INIT_ATOMIC,
			      GFP_KERNEL);
	KUNIT_ASSERT_EQ(test, res, 0);
	res = percpu_ref_init(&second->refcnt, pr_ports_ref_release, PERCPU_REF_INIT_ATOMIC,
			      GFP_KERNEL);
	KUNIT_EXPECT_EQ(test, res, 0);
	if (res)
		goto free_first;
	scst_pr_init(second);
	spin_lock_init(&second->dev_lock);
	INIT_LIST_HEAD(&second->dev_tgt_dev_list);
	second->virt_name = "pr-ports-second";
	second->handler = f->dev.handler;
	f->dev.threads_num = -1;
	second->threads_num = -1;
	f->tgt.tgtt = &tgtt;
	sess->acg->tgt = &f->tgt;
	mutex_init(&sess->tgt_dev_list_mutex);
	for (i = 0; i < SESS_TGT_DEV_LIST_HASH_SIZE; i++)
		INIT_LIST_HEAD(&sess->sess_tgt_dev_list[i]);
	INIT_LIST_HEAD(&sess->acg->acg_dev_list);
	ad[0].dev = &f->dev;
	ad[1].dev = second;
	for (i = 0; i < nr_luns; i++) {
		ad[i].acg = sess->acg;
		ad[i].lun = i;
		list_add_tail(&ad[i].acg_dev_list_entry, &sess->acg->acg_dev_list);
	}

	mutex_lock(&scst_mutex);
	res = scst_sess_alloc_tgt_devs(sess);
	KUNIT_EXPECT_EQ(test, f->sysfs_creates, first_creates);
	KUNIT_EXPECT_EQ(test, f->ua_reads, reads);
	if (!peer_clear)
		KUNIT_EXPECT_EQ(test, be16_to_cpu(f->slots[0].next_rem_ua_idx), 0);
	if (f->fail_move_ack) {
		KUNIT_EXPECT_EQ(test, res, -EIO);
		KUNIT_EXPECT_EQ(test, be16_to_cpu(f->slots[1 + f->move_again].move_ack), 0);
		if (!res)
			goto free_luns;
		f->fail_move_ack = false;
#if (defined(CONFIG_DLM) || defined(CONFIG_DLM_MODULE)) && !defined(CONFIG_SCST_NO_DLM)
		if (f->republish) {
			res = pr_ports_republish_saved(test, f);
			KUNIT_EXPECT_EQ(test, res, 0);
			if (res)
				goto free_luns;
			/* Stage on the second move and read at login only if published. */
			reads += f->move_again + !f->fail_second_send;
		}
#endif
		res = scst_sess_alloc_tgt_devs(sess);
		KUNIT_EXPECT_EQ(test, f->sysfs_creates, 2U);
	} else if (!action || local) {
		KUNIT_EXPECT_EQ(test, res, -ENOMEM);
		if (!res)
			goto free_luns;

		res = scst_sess_alloc_tgt_devs(sess);
		KUNIT_EXPECT_EQ(test, f->sysfs_creates, first_creates + 2);
	}
	KUNIT_EXPECT_EQ(test, res, 0);
	KUNIT_EXPECT_EQ(test, f->cmd.status, SAM_STAT_GOOD);
	if (f->dev.pr_dlm)
		KUNIT_EXPECT_NULL(test, f->dev.pr_dlm->login_tgt_dev);
	rcu_read_lock();
	td = scst_lookup_tgt_dev(sess, 0);
	rcu_read_unlock();
	KUNIT_EXPECT_NOT_NULL(test, td);
	if (td) {
		if (rekey) {
			KUNIT_EXPECT_NOT_NULL(test, td->registrant);
			KUNIT_EXPECT_TRUE(test, f->dev.pr_is_set);
			KUNIT_EXPECT_PTR_EQ(test, f->dev.pr_holder, td->registrant);
		} else if (local || peer_move) {
			KUNIT_EXPECT_NOT_NULL(test, td->registrant);
			KUNIT_EXPECT_FALSE(test, f->dev.pr_is_set);
		} else if (action == PR_RESERVE) {
			KUNIT_EXPECT_NOT_NULL(test, td->registrant);
			KUNIT_EXPECT_TRUE(test, f->dev.pr_is_set);
			KUNIT_EXPECT_EQ(test, f->dev.pr_type, TYPE_EXCLUSIVE_ACCESS_ALL_REG);
		} else if (remove) {
			KUNIT_EXPECT_NULL(test, td->registrant);
		}
		/* The normal login reset UA is also present. */
		list_for_each_entry(ua, &td->UA_list, UA_list_entry) {
			if (scst_analyze_sense(ua->UA_sense_buffer, ua->UA_valid_sense_len,
					       SCST_SENSE_ALL_VALID,
					       SCST_LOAD_SENSE(scst_sense_reservation_released)))
				releases++;
			if (scst_analyze_sense(ua->UA_sense_buffer, ua->UA_valid_sense_len,
					       SCST_SENSE_ALL_VALID, UNIT_ATTENTION, 0x2a,
					       action == PR_CLEAR ? 0x03 : 0x05)) {
				KUNIT_EXPECT_EQ(test, releases, expected_releases);
				preemptions++;
			}
		}
#if (defined(CONFIG_DLM) || defined(CONFIG_DLM_MODULE)) && !defined(CONFIG_SCST_NO_DLM)
		if (peer_move && td->registrant)
			pr_ports_reserve_moved(test, td);
#endif
	}
	KUNIT_EXPECT_EQ(test, releases, expected_releases);
	/* A peer CLEAR removes the slot without publishing its own UA. */
	if (!peer_clear)
		KUNIT_EXPECT_EQ(test, preemptions, remove ? 1U : 0U);
	KUNIT_EXPECT_EQ(test, f->ua_reads, reads);
free_luns:
	scst_sess_free_tgt_devs(sess);
	mutex_unlock(&scst_mutex);
	mutex_destroy(&sess->tgt_dev_list_mutex);
	mutex_destroy(&second->dev_pr_mutex);
	percpu_ref_exit(&second->refcnt);
free_first:
	percpu_ref_exit(&f->dev.refcnt);
}

static int pr_ports_local_release(struct pr_ports_fixture *f)
{
	u8 params[24] = {};

	put_unaligned_be64(1, params);
	scst_pr_write_lock(&f->dev);
	scst_pr_release(&f->cmd, params, sizeof(params));
	scst_pr_write_unlock(&f->dev);
	return f->cmd.status || f->dev.pr_is_set ? -EIO : 0;
}

static int pr_ports_local_sysfs_create(struct scst_tgt_dev *td __maybe_unused)
{
	struct pr_ports_fixture *f = kunit_get_current_test()->priv;

	/* Fail the first LUN once, then release during its retry. */
	f->sysfs_creates++;
	if (f->sysfs_creates == 1)
		return -ENOMEM;
	if (f->sysfs_creates != 2)
		return 0;

	return pr_ports_local_release(f);
}

static void pr_ports_local_release_during_login(struct kunit *test)
{
	struct pr_ports_fixture *f = test->priv;
	struct scst_dev_registrant *peer;

	list_del_init(&f->peer.dev_tgt_dev_list_entry);
	pr_ports_register(f);
	KUNIT_ASSERT_NOT_NULL(test, f->td.registrant);
	f->cmd.cdb[2] = TYPE_WRITE_EXCLUSIVE_REGONLY;
	scst_pr_write_lock(&f->dev);
	peer = scst_pr_add_registrant(&f->dev, f->peer_tid, f->tgt.rel_tgt_id,
				      cpu_to_be64(2), false);
	scst_pr_set_holder(&f->dev, f->td.registrant, SCOPE_LU, TYPE_WRITE_EXCLUSIVE_REGONLY);
	scst_pr_write_unlock(&f->dev);
	KUNIT_ASSERT_NOT_NULL(test, peer);
	KUNIT_ASSERT_NULL(test, peer->tgt_dev);

	pr_ports_check_login(test, PR_RELEASE, false, pr_ports_local_sysfs_create);
	KUNIT_EXPECT_NULL(test, peer->tgt_dev);
}

#if (defined(CONFIG_DLM) || defined(CONFIG_DLM_MODULE)) && !defined(CONFIG_SCST_NO_DLM)
static int pr_ports_first_sysfs_create(struct scst_tgt_dev *td)
{
	struct pr_ports_fixture *f = kunit_get_current_test()->priv;

	f->sysfs_creates++;
	KUNIT_EXPECT_NULL(kunit_get_current_test(), td->registrant);
	if (f->release_first) {
		if (pr_ports_local_release(f))
			return -EIO;
		pr_ports_publish(f);
	}
	pr_ports_remove_peer(f, f->login_action);
	return 0;
}

static void pr_ports_first_lun(struct kunit *test, u8 action)
{
	struct pr_ports_fixture *f = test->priv;
	struct scst_dev_registrant *peer;

	pr_ports_init_dlm(test);
	list_del_init(&f->peer.dev_tgt_dev_list_entry);
	pr_ports_register(f);
	KUNIT_ASSERT_NOT_NULL(test, f->td.registrant);
	f->dev.pr_aptpl = 0;
	scst_pr_write_lock(&f->dev);
	peer = scst_pr_add_registrant(&f->dev, f->peer_tid, f->tgt.rel_tgt_id,
				      cpu_to_be64(2), false);
	if (f->release_first) {
		/* The same initiator on another port still needs remote delivery. */
		scst_pr_add_registrant(&f->dev, f->peer_tid, 2, cpu_to_be64(2), false);
		f->cmd.cdb[2] = TYPE_WRITE_EXCLUSIVE_REGONLY;
		scst_pr_set_holder(&f->dev, f->td.registrant, SCOPE_LU, f->cmd.cdb[2]);
	}
	scst_pr_write_unlock(&f->dev);
	KUNIT_ASSERT_NOT_NULL(test, peer);
	KUNIT_ASSERT_NULL(test, peer->tgt_dev);
	pr_ports_publish(f);

	pr_ports_check_login(test, action, true, pr_ports_first_sysfs_create);
}

static void pr_ports_clear_first_lun(struct kunit *test)
{
	pr_ports_first_lun(test, PR_CLEAR);
}

static void pr_ports_release_clear_first_lun(struct kunit *test)
{
	struct pr_ports_fixture *f = test->priv;

	f->release_first = true;
	pr_ports_first_lun(test, PR_CLEAR);
	KUNIT_EXPECT_EQ(test, f->ua_writes, 1U);
	KUNIT_EXPECT_EQ(test, be16_to_cpu(f->slots[1].next_rem_ua_idx), 0);
	KUNIT_EXPECT_EQ(test, be16_to_cpu(f->slots[2].next_rem_ua_idx), 1);
}

static void pr_ports_preempt_first_lun(struct kunit *test)
{
	pr_ports_first_lun(test, PR_PREEMPT);
}

static void pr_ports_peer_holder(struct kunit *test)
{
	struct pr_ports_fixture *f = test->priv;
	struct pr_ports_fixture *sender;

	pr_ports_move_disconnected(test);
	pr_ports_register_sender(test);
	sender = f->creator;
	sender->cmd.cdb[2] = TYPE_WRITE_EXCLUSIVE_REGONLY;
	scst_pr_write_lock(&sender->dev);
	scst_pr_set_holder(&sender->dev, sender->td.registrant, SCOPE_LU,
			   TYPE_WRITE_EXCLUSIVE_REGONLY);
	scst_pr_write_unlock(&sender->dev);
	pr_ports_publish(sender);
	pr_ports_import(test, f, false);
}

static int pr_ports_transfer_to_peer(struct pr_ports_fixture *f)
{
	struct pr_ports_fixture *sender = f->creator;
	u8 buf[24 + TID_COMMON_SIZE] = {};
	bool ack = false;

	put_unaligned_be64(1, buf);
	sender->cmd.cdb[2] = TYPE_WRITE_EXCLUSIVE;
	scst_pr_write_lock(&sender->dev);
	scst_pr_reserve(&sender->cmd, buf, 24);
	scst_pr_write_unlock(&sender->dev);
	if (sender->cmd.status || !sender->dev.pr_is_set)
		return -EIO;
	pr_ports_publish(sender);
	if (pr_ports_read_update(f, &ack) || ack)
		return -EIO;

	/* Unregister X and change Y's key as Y moves from slot 1 to 0. */
	put_unaligned_be64(4, buf + 8);
	buf[17] = BIT(1);
	put_unaligned_be16(f->tgt.rel_tgt_id, buf + 18);
	put_unaligned_be32(sizeof(f->peer_tid), buf + 20);
	memcpy(buf + 24, f->peer_tid, sizeof(f->peer_tid));
	scst_pr_write_lock(&sender->dev);
	scst_pr_register_and_move(&sender->cmd, buf, sizeof(buf));
	scst_pr_write_unlock(&sender->dev);
	if (sender->cmd.status || sender->td.registrant)
		return -EIO;
	return 0;
}

static int pr_ports_peer_sysfs_create(struct scst_tgt_dev *td)
{
	struct kunit *test = kunit_get_current_test();
	struct pr_ports_fixture *f = test->priv;
	struct pr_ports_fixture *sender = f->creator;
	bool move = f->login_action == PR_PREEMPT;
	bool rekey = f->login_action == PR_REGISTER_AND_MOVE;
	unsigned int slot = move ? 2 + f->move_again : (rekey ? 1 : 0);
	bool ack = false;

	f->sysfs_creates++;
	KUNIT_EXPECT_NULL(test, td->registrant);
	if (f->sysfs_creates > 1)
		return 0;
	if (pr_ports_local_release(sender))
		return -EIO;
	pr_ports_publish(sender);
	if (pr_ports_read_update(f, &ack) || ack != f->move_again)
		return -EIO;
	KUNIT_EXPECT_EQ(test, be16_to_cpu(f->slots[slot].next_rem_ua_idx), 1);

	if (move && !f->fail_move_send) {
		u32 generation = sender->dev.pr_generation;

		/* Fail the old queue read before removing Z, then retry. */
		f->fail_ua_mode = DLM_LOCK_PW;
		pr_ports_remove_peer(sender, PR_PREEMPT);
		f->fail_ua_mode = DLM_LOCK_IV;
		KUNIT_EXPECT_EQ(test, sender->cmd.status, SAM_STAT_BUSY);
		KUNIT_EXPECT_EQ(test, sender->dev.pr_generation, generation);
		KUNIT_EXPECT_NOT_NULL(test, sender->peer.registrant);
		sender->cmd.status = SAM_STAT_GOOD;
		sender->cmd.completed = 0;
	}
	if (rekey) {
		if (pr_ports_transfer_to_peer(f))
			return -EIO;
	} else {
		pr_ports_remove_peer(sender, f->login_action);
	}
	if (sender->cmd.status)
		return -EIO;
	pr_ports_publish_move(sender, f->fail_move_send);
	if (move) {
		KUNIT_EXPECT_NULL(test, sender->peer.registrant);
		KUNIT_EXPECT_EQ(test, be16_to_cpu(f->slots[slot - 1].next_rem_ua_idx),
				!f->fail_move_send);
	}
	if (pr_ports_read_update(f, &ack) || ack)
		return -EIO;
	return 0;
}

static void pr_ports_peer_release_clear_first_lun(struct kunit *test)
{
	struct pr_ports_fixture *f = test->priv;

	pr_ports_peer_holder(test);
	f->import_release = true;
	pr_ports_check_login(test, PR_CLEAR, true, pr_ports_peer_sysfs_create);
	KUNIT_EXPECT_EQ(test, be32_to_cpu(f->data.nr_registrants), 0U);
	KUNIT_EXPECT_EQ(test, f->ua_writes, 1U);
}

static void pr_ports_peer_move(struct kunit *test, u8 action, bool fail_send)
{
	struct pr_ports_fixture *f = test->priv;
	struct pr_ports_fixture *sender;
	struct scst_dev_registrant *remote;
	bool rekey = action == PR_REGISTER_AND_MOVE;
	bool extra_recipient = f->republish && !f->move_again;
	unsigned int slot = rekey ? 0 : 1;
	unsigned int writes = f->move_again ? 4 : (f->republish ? 2 : 1);

	if (f->fail_second_send)
		writes--;
	pr_ports_init_nodes(test);
	sender = f->creator;
	sender->peer_tid[8] = 2;
	list_del_init(&f->peer.dev_tgt_dev_list_entry);

	/* X occupies slot 0. Removing Z and then W moves Y twice. */
	pr_ports_register(sender);
	KUNIT_ASSERT_NOT_NULL(test, sender->td.registrant);
	sender->dev.pr_aptpl = 0;
	sender->cmd.cdb[2] = TYPE_WRITE_EXCLUSIVE_REGONLY;
	scst_pr_write_lock(&sender->dev);
	if (f->move_again) {
		f->tid[8] = 3;
		scst_pr_add_registrant(&sender->dev, f->tid, 1, cpu_to_be64(4), false);
	}
	if (!rekey)
		scst_pr_add_registrant(&sender->dev, sender->peer_tid, 2, cpu_to_be64(2), false);
	remote = scst_pr_add_registrant(&sender->dev, f->peer_tid, 1, cpu_to_be64(3), false);
	scst_pr_set_holder(&sender->dev, sender->td.registrant, SCOPE_LU, sender->cmd.cdb[2]);
	scst_pr_write_unlock(&sender->dev);
	if (!rekey)
		KUNIT_ASSERT_NOT_NULL(test, sender->peer.registrant);
	KUNIT_ASSERT_NOT_NULL(test, remote);
	pr_ports_publish(sender);
	KUNIT_ASSERT_EQ(test, remote->dlm_idx, slot + 1 + f->move_again);
	pr_ports_import(test, f, false);
	if (f->move_again)
		KUNIT_ASSERT_NOT_NULL(test, f->td.registrant);

	f->import_release = true;
	f->fail_move_send = fail_send;
	pr_ports_check_login(test, action, true, pr_ports_peer_sysfs_create);
	KUNIT_EXPECT_EQ(test, be32_to_cpu(f->data.nr_registrants), extra_recipient ? 3U : 2U);
	KUNIT_EXPECT_EQ(test, be64_to_cpu(f->slots[slot].key), rekey ? 4ULL : 3ULL);
	KUNIT_EXPECT_EQ(test, be16_to_cpu(f->slots[slot].next_rem_ua_idx), 0);
	KUNIT_EXPECT_EQ(test, be16_to_cpu(f->slots[slot].move_ack), fail_send);
	if (f->sender_updates) {
		KUNIT_EXPECT_TRUE(test, list_empty(&remote->pending_rem_ua_list));
		KUNIT_EXPECT_EQ(test, f->ua_writes, writes);
		if (rekey)
			return;

		/* A fresh RELEASE must still reach Y after the acknowledgment. */
		KUNIT_ASSERT_EQ(test, pr_ports_local_release(sender), 0);
		pr_ports_publish(sender);
		KUNIT_EXPECT_EQ(test, be16_to_cpu(f->slots[1].next_rem_ua_idx), 1);
		KUNIT_EXPECT_EQ(test, f->ua_writes, writes + 1 + extra_recipient);
		return;
	}
	KUNIT_EXPECT_EQ(test, list_is_singular(&remote->pending_rem_ua_list), fail_send);

	/* The new reservation must cancel the private retry before it can fire. */
	pr_ports_publish(f);
	pr_ports_import(test, sender, false);
	KUNIT_EXPECT_TRUE(test, list_empty(&remote->pending_rem_ua_list));
	pr_ports_publish(sender);
	KUNIT_EXPECT_EQ(test, be16_to_cpu(f->slots[1].next_rem_ua_idx), 0);
	KUNIT_EXPECT_EQ(test, f->ua_writes, fail_send ? 1U : 2U);
}

static void pr_ports_peer_preempt_other_first_lun(struct kunit *test)
{
	pr_ports_peer_move(test, PR_PREEMPT, false);
}

static void pr_ports_peer_preempt_send_failure(struct kunit *test)
{
	pr_ports_peer_move(test, PR_PREEMPT, true);
}

static void pr_ports_sender_reserve_after_move(struct kunit *test)
{
	struct pr_ports_fixture *f = test->priv;

	f->sender_updates = true;
	pr_ports_peer_move(test, PR_PREEMPT, true);
}

static void pr_ports_failed_move_ack(struct kunit *test)
{
	struct pr_ports_fixture *f = test->priv;

	f->fail_move_ack = true;
	pr_ports_peer_move(test, PR_PREEMPT, true);
}

static void pr_ports_rekey_during_move(struct kunit *test)
{
	struct pr_ports_fixture *f = test->priv;

	f->sender_updates = true;
	pr_ports_peer_move(test, PR_REGISTER_AND_MOVE, true);
}

static void pr_ports_publish_between_logins(struct kunit *test)
{
	struct pr_ports_fixture *f = test->priv;

	f->fail_move_ack = true;
	f->republish = true;
	f->sender_updates = true;
	pr_ports_peer_move(test, PR_PREEMPT, true);
}

static void pr_ports_move_between_logins(struct kunit *test)
{
	struct pr_ports_fixture *f = test->priv;

	f->move_again = true;
	pr_ports_publish_between_logins(test);
}

static void pr_ports_failed_move_between_logins(struct kunit *test)
{
	struct pr_ports_fixture *f = test->priv;

	f->fail_second_send = true;
	pr_ports_move_between_logins(test);
}

static void pr_ports_two_luns(struct kunit *test, u8 action)
{
	struct pr_ports_fixture *f = test->priv;

	if (action == PR_RESERVE) {
		pr_ports_peer_holder(test);
	} else {
		pr_ports_peer_release(test);
		KUNIT_ASSERT_EQ(test, be16_to_cpu(f->slots[0].next_rem_ua_idx), 1);
	}
	if (action == PR_CLEAR || action == PR_PREEMPT) {
		pr_ports_register(f);
		KUNIT_ASSERT_NOT_NULL(test, f->td.registrant);
		f->dev.pr_aptpl = 0;
	}
	pr_ports_check_login(test, action, false, pr_ports_sysfs_create);
}

static void pr_ports_failed_second_lun(struct kunit *test)
{
	pr_ports_two_luns(test, 0);
}

static void pr_ports_clear_during_login(struct kunit *test)
{
	pr_ports_two_luns(test, PR_CLEAR);
}

static void pr_ports_preempt_during_login(struct kunit *test)
{
	pr_ports_two_luns(test, PR_PREEMPT);
}

static void pr_ports_all_reg_during_login(struct kunit *test)
{
	pr_ports_two_luns(test, PR_RESERVE);
}

static void pr_ports_replace_lun(struct kunit *test, u8 action)
{
	struct pr_ports_fixture *f = test->priv;
	struct scst_tgt_dev *replacement;
	const struct scst_tgt_dev_UA *ua;
	unsigned int count = 0;

	pr_ports_move_disconnected(test);
	pr_ports_login(test, 0);
	replacement = kunit_kzalloc(test, sizeof(*replacement), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, replacement);

	/* The unlinked LUN retains its registration for in-flight commands. */
	list_del_init(&f->peer.dev_tgt_dev_list_entry);
	set_bit(SCST_TGT_DEV_UNLINKED, &f->peer.tgt_dev_flags);
	pr_ports_add_nexus(f, replacement, &f->peer_sess, f->peer_tid);
	KUNIT_ASSERT_EQ(test, scst_pr_init_tgt_dev(replacement), 0);
	KUNIT_ASSERT_NULL(test, replacement->registrant);
	KUNIT_ASSERT_NOT_NULL(test, f->peer.registrant);

	/* A release reaches the replacement while another session is attaching. */
	pr_ports_publish_peer_release(test);
	pr_ports_import(test, f, true);
	KUNIT_EXPECT_TRUE(test, list_empty(&replacement->UA_list));
	KUNIT_EXPECT_TRUE(test, list_is_singular(&f->peer.registrant->pending_rem_ua_list));
	if (action) {
		pr_ports_register(f);
		KUNIT_ASSERT_NOT_NULL(test, f->td.registrant);
		f->dev.pr_aptpl = 0;
		pr_ports_remove_peer(f, action);
		KUNIT_EXPECT_EQ(test, f->cmd.status, SAM_STAT_GOOD);
		KUNIT_EXPECT_NULL(test, f->peer.registrant);
	}
	scst_pr_finish_tgt_dev(replacement);
	KUNIT_EXPECT_TRUE(test, list_empty(&f->peer.UA_list));
	list_for_each_entry(ua, &replacement->UA_list, UA_list_entry) {
		u8 ascq = action == PR_CLEAR ? 0x03 : 0x05;

		KUNIT_EXPECT_TRUE(test, scst_analyze_sense(ua->UA_sense_buffer,
							   ua->UA_valid_sense_len,
							   SCST_SENSE_ALL_VALID,
							   UNIT_ATTENTION, 0x2a,
							   count ? ascq : 0x04));
		count++;
	}
	KUNIT_EXPECT_EQ(test, count, action ? 2U : 1U);
}

static void pr_ports_release_during_replace(struct kunit *test)
{
	pr_ports_replace_lun(test, 0);
}

static void pr_ports_clear_during_replace(struct kunit *test)
{
	pr_ports_replace_lun(test, PR_CLEAR);
}

static void pr_ports_preempt_during_replace(struct kunit *test)
{
	pr_ports_replace_lun(test, PR_PREEMPT);
}

static void pr_ports_peer_reserve(struct kunit *test, u8 type, u8 status)
{
	struct pr_ports_fixture *f = test->priv;
	u8 params[24] = {};

	f->cmd.status = SAM_STAT_GOOD;
	f->cmd.completed = 0;
	f->cmd.tgt_dev = &f->peer;
	f->cmd.sess = &f->peer_sess;
	f->cmd.cdb[2] = type;
	put_unaligned_be64(2, params);
	scst_pr_write_lock(&f->dev);
	scst_pr_reserve(&f->cmd, params, sizeof(params));
	scst_pr_write_unlock(&f->dev);
	KUNIT_ASSERT_EQ(test, f->cmd.status, status);
	KUNIT_ASSERT_EQ(test, !!f->dev.pr_is_set, status == SAM_STAT_GOOD);
	/* PR write unlock publishes even when the command returns BUSY. */
	pr_ports_publish(f);
	pr_ports_import(test, f->creator, false);
}

static void pr_ports_consume_and_reserve(struct kunit *test)
{
	struct pr_ports_fixture *f = test->priv;
	struct scst_tgt_dev_UA *ua;

	pr_ports_expect_release(test);
	KUNIT_ASSERT_TRUE(test, list_is_singular(&f->peer.UA_list));
	spin_lock_bh(&f->peer.tgt_dev_lock);
	ua = list_first_entry(&f->peer.UA_list, struct scst_tgt_dev_UA, UA_list_entry);
	scst_tgt_dev_del_free_UA(&f->peer, ua);
	spin_unlock_bh(&f->peer.tgt_dev_lock);

	/* No peer import between clearing the release UA and RESERVE. */
	pr_ports_peer_reserve(test, TYPE_WRITE_EXCLUSIVE_REGONLY, SAM_STAT_GOOD);
	pr_ports_publish(f->creator);
	pr_ports_import(test, f, false);
	KUNIT_EXPECT_PTR_EQ(test, f->dev.pr_holder, f->peer.registrant);
	KUNIT_EXPECT_TRUE(test, list_empty(&f->peer.UA_list));
	KUNIT_EXPECT_EQ(test, f->ua_reads, 1U);
}

static void pr_ports_reserve_after_login(struct kunit *test)
{
	struct pr_ports_fixture *f = test->priv;

	pr_ports_peer_release(test);

	/* A failed read must leave the queue available for a new login. */
	f->fail_ua_mode = DLM_LOCK_PW;
	KUNIT_ASSERT_EQ(test, scst_pr_init_tgt_dev(&f->peer), -EIO);
	KUNIT_EXPECT_NULL(test, f->peer.registrant);
	KUNIT_EXPECT_TRUE(test, list_empty(&f->peer.UA_list));
	KUNIT_ASSERT_EQ(test, be16_to_cpu(f->slots[0].next_rem_ua_idx), 1);
	f->fail_ua_mode = DLM_LOCK_IV;

	pr_ports_login(test, 0);
	pr_ports_consume_and_reserve(test);
}

static void pr_ports_reserve_during_login(struct kunit *test)
{
	struct pr_ports_fixture *f = test->priv;

	pr_ports_peer_release(test);
	list_add(&f->peer.dev_tgt_dev_list_entry, &f->dev.dev_tgt_dev_list);
	KUNIT_ASSERT_EQ(test, scst_pr_init_tgt_dev(&f->peer), 0);
	KUNIT_ASSERT_NOT_NULL(test, f->peer.registrant);
	KUNIT_ASSERT_EQ(test, be16_to_cpu(f->slots[0].next_rem_ua_idx), 0);

	/* The live session has already consumed the reset UA. */
	pr_ports_peer_reserve(test, TYPE_WRITE_EXCLUSIVE_REGONLY, SAM_STAT_BUSY);
	KUNIT_EXPECT_TRUE(test, list_empty(&f->peer.UA_list));
	KUNIT_EXPECT_TRUE(test, list_is_singular(&f->peer.registrant->pending_rem_ua_list));
	scst_pr_finish_tgt_dev(&f->peer);
	pr_ports_consume_and_reserve(test);
}

static void pr_ports_reserve_after_read_failure(struct kunit *test)
{
	struct pr_ports_fixture *f = test->priv;

	pr_ports_move_disconnected(test);
	pr_ports_login(test, 0);
	pr_ports_publish_peer_release(test);

	/* The nexus stays connected while both the import and RESERVE fail to read. */
	f->fail_ua_mode = DLM_LOCK_PW;
	pr_ports_import(test, f, false);
	KUNIT_ASSERT_NOT_NULL(test, f->peer.registrant);
	KUNIT_ASSERT_EQ(test, f->peer.registrant->next_rem_ua_idx, 1);
	pr_ports_peer_reserve(test, TYPE_WRITE_EXCLUSIVE_REGONLY, SAM_STAT_BUSY);
	KUNIT_ASSERT_EQ(test, be16_to_cpu(f->slots[0].next_rem_ua_idx), 1);
	KUNIT_EXPECT_TRUE(test, list_empty(&f->peer.UA_list));

	/* The retry recovers the UA after the command's normal UA check. */
	f->fail_ua_mode = DLM_LOCK_IV;
	pr_ports_peer_reserve(test, TYPE_WRITE_EXCLUSIVE_REGONLY, SAM_STAT_BUSY);
	KUNIT_ASSERT_EQ(test, be16_to_cpu(f->slots[0].next_rem_ua_idx), 0);
	pr_ports_consume_and_reserve(test);
}

static void pr_ports_failed_remote_release(struct kunit *test, bool move, u8 type)
{
	struct pr_ports_fixture *f = test->priv;
	struct pr_ports_fixture *sender;
	struct scst_dev_registrant *remote;
	int slot = move ? 0 : 1;

	pr_ports_init_nodes(test);
	sender = f->creator;
	list_del_init(&f->peer.dev_tgt_dev_list_entry);
	pr_ports_register(sender);
	KUNIT_ASSERT_NOT_NULL(test, sender->td.registrant);
	sender->dev.pr_aptpl = 0;
	scst_pr_write_lock(&sender->dev);
	remote = scst_pr_add_registrant(&sender->dev, f->peer_tid, 1, cpu_to_be64(2), false);
	scst_pr_write_unlock(&sender->dev);
	KUNIT_ASSERT_NOT_NULL(test, remote);
	KUNIT_ASSERT_NULL(test, remote->tgt_dev);

	/* Fail either the initial send or republication in the compacted slot. */
	if (!move)
		f->fail_ua_mode = DLM_LOCK_NL;
	pr_ports_publish_release(test, sender);
	KUNIT_ASSERT_EQ(test, remote->dlm_idx, 1);
	if (move) {
		KUNIT_ASSERT_EQ(test, be16_to_cpu(f->slots[1].next_rem_ua_idx), 1);
		pr_ports_unregister(sender);
		KUNIT_ASSERT_EQ(test, sender->cmd.status, SAM_STAT_GOOD);
		sender->dev.pr_aptpl = 0;
		f->fail_ua_mode = DLM_LOCK_NL;
		pr_ports_publish(sender);
	}
	f->fail_ua_mode = DLM_LOCK_IV;
	KUNIT_ASSERT_TRUE(test, list_is_singular(&remote->pending_rem_ua_list));
	KUNIT_ASSERT_EQ(test, be16_to_cpu(f->slots[slot].next_rem_ua_idx), 0);

	/* The receiver can reserve without ever seeing the private retry. */
	pr_ports_import(test, f, false);
	pr_ports_login(test, slot);
	KUNIT_ASSERT_TRUE(test, list_empty(&f->peer.UA_list));
	if (move) {
		/* The new reservation must not cancel an unrelated pending UA. */
		scst_pr_write_lock(&sender->dev);
		scst_pr_send_ua_reg(&sender->dev, remote,
				    SCST_LOAD_SENSE(scst_sense_reservation_preempted));
		scst_pr_write_unlock(&sender->dev);
	}
	pr_ports_peer_reserve(test, type, SAM_STAT_GOOD);
	pr_ports_publish(sender);
	KUNIT_EXPECT_TRUE(test, list_empty(&remote->pending_rem_ua_list));
	pr_ports_import(test, f, move);
	KUNIT_EXPECT_TRUE(test, f->dev.pr_is_set);
	if (move) {
		KUNIT_ASSERT_TRUE(test, list_is_singular(&f->peer.UA_list));
		KUNIT_EXPECT_EQ(test, f->ua[0].ascq, 0x03); /* RESERVATIONS PREEMPTED */
		KUNIT_EXPECT_EQ(test, f->ua_writes, 2U);
	} else {
		KUNIT_EXPECT_TRUE(test, list_empty(&f->peer.UA_list));
		KUNIT_EXPECT_EQ(test, f->ua_writes, 0U);
	}
}

static void pr_ports_reserve_before_retry(struct kunit *test)
{
	pr_ports_failed_remote_release(test, false, TYPE_WRITE_EXCLUSIVE_REGONLY);
}

static void pr_ports_reserve_after_move_failure(struct kunit *test)
{
	pr_ports_failed_remote_release(test, true, TYPE_WRITE_EXCLUSIVE_REGONLY);
}

static void pr_ports_all_reg_before_retry(struct kunit *test)
{
	pr_ports_failed_remote_release(test, false, TYPE_EXCLUSIVE_ACCESS_ALL_REG);
}

static void pr_ports_check_write_exclusive(struct kunit *test, struct pr_ports_fixture *node,
					   bool local_holder)
{
	u8 response[24];

	KUNIT_ASSERT_TRUE(test, node->dev.pr_is_set);
	node->cmd.bufflen = sizeof(response);
	scst_pr_read_lock(&node->dev);
	scst_pr_read_reservation(&node->cmd, response, sizeof(response));
	scst_pr_read_unlock(&node->dev);
	KUNIT_EXPECT_EQ(test, response[21], TYPE_WRITE_EXCLUSIVE);
	KUNIT_EXPECT_EQ(test, get_unaligned_be64(response + 8), 1ULL);

	node->cmd.op_flags = SCST_WRITE_MEDIUM;
	KUNIT_EXPECT_EQ(test, scst_pr_is_cmd_allowed(&node->cmd), local_holder);
}

static void pr_ports_stale_all_reg_issuer(struct kunit *test)
{
	struct pr_ports_fixture *f = test->priv;
	struct pr_ports_fixture *holder;
	struct scst_dev_registrant *issuer;
	u8 params[24] = {};

	pr_ports_init_nodes(test);
	holder = f->creator;
	pr_ports_register(holder);
	KUNIT_ASSERT_NOT_NULL(test, holder->td.registrant);
	holder->dev.pr_aptpl = 0;
	scst_pr_write_lock(&holder->dev);
	issuer = scst_pr_add_registrant(&holder->dev, f->peer_tid, f->tgt.rel_tgt_id,
					cpu_to_be64(2), false);
	scst_pr_write_unlock(&holder->dev);
	KUNIT_ASSERT_NOT_NULL(test, issuer);
	pr_ports_publish(holder);
	KUNIT_ASSERT_EQ(test, holder->td.registrant->dlm_idx, 0);
	KUNIT_ASSERT_EQ(test, issuer->dlm_idx, 1);
	pr_ports_import(test, f, false);
	KUNIT_ASSERT_NOT_NULL(test, f->peer.registrant);
	pr_ports_peer_reserve(test, TYPE_EXCLUSIVE_ACCESS_ALL_REG, SAM_STAT_GOOD);
	KUNIT_ASSERT_PTR_EQ(test, holder->dev.pr_dlm->reserve_issuer, issuer);
	KUNIT_EXPECT_NULL(test, holder->dev.pr_holder);

	/* Keep slot 1 stale across both updates from the new holder in slot 0. */
	f->fail_slot_pw = true;
	put_unaligned_be64(1, params);
	holder->cmd.cdb[2] = TYPE_EXCLUSIVE_ACCESS_ALL_REG;
	scst_pr_write_lock(&holder->dev);
	scst_pr_release(&holder->cmd, params, sizeof(params));
	scst_pr_write_unlock(&holder->dev);
	KUNIT_ASSERT_EQ(test, holder->cmd.status, SAM_STAT_GOOD);
	pr_ports_publish(holder);
	pr_ports_import(test, f, false);
	KUNIT_ASSERT_FALSE(test, f->dev.pr_is_set);
	KUNIT_ASSERT_TRUE(test, list_is_singular(&issuer->pending_rem_ua_list));

	holder->cmd.cdb[2] = TYPE_WRITE_EXCLUSIVE;
	scst_pr_write_lock(&holder->dev);
	scst_pr_reserve(&holder->cmd, params, sizeof(params));
	scst_pr_write_unlock(&holder->dev);
	KUNIT_ASSERT_EQ(test, holder->cmd.status, SAM_STAT_GOOD);
	pr_ports_publish(holder);
	f->fail_slot_pw = false;
	pr_ports_import(test, f, false);
	pr_ports_check_write_exclusive(test, holder, true);
	pr_ports_check_write_exclusive(test, f, false);
}

static void pr_ports_other_reserve_before_retry(struct kunit *test, bool move)
{
	struct pr_ports_fixture *f = test->priv;
	struct pr_ports_fixture *sender;
	struct scst_dev_registrant *remote, *issuer;
	struct scst_tgt_dev_UA *ua;
	u8 params[24] = {};

	pr_ports_init_nodes(test);
	sender = f->creator;
	f->tid[8] = 2;
	pr_ports_register(sender);
	KUNIT_ASSERT_NOT_NULL(test, sender->td.registrant);
	sender->dev.pr_aptpl = 0;

	/* X holds the reservation on the sender. Y and Z are both connected here. */
	scst_pr_write_lock(&sender->dev);
	remote = scst_pr_add_registrant(&sender->dev, f->peer_tid, 1, cpu_to_be64(2), false);
	issuer = scst_pr_add_registrant(&sender->dev, f->tid, 1, cpu_to_be64(3), false);
	scst_pr_set_holder(&sender->dev, sender->td.registrant, SCOPE_LU,
			   TYPE_WRITE_EXCLUSIVE_REGONLY);
	scst_pr_write_unlock(&sender->dev);
	KUNIT_ASSERT_NOT_NULL(test, remote);
	KUNIT_ASSERT_NOT_NULL(test, issuer);
	pr_ports_publish(sender);
	KUNIT_ASSERT_EQ(test, remote->dlm_idx, 1);
	pr_ports_import(test, f, false);
	KUNIT_ASSERT_NOT_NULL(test, f->td.registrant);
	KUNIT_ASSERT_NOT_NULL(test, f->peer.registrant);

	/* Fail the slot conversion for Y alone, leaving its UA on the sender. */
	put_unaligned_be64(1, params);
	sender->cmd.cdb[2] = TYPE_WRITE_EXCLUSIVE_REGONLY;
	scst_pr_write_lock(&sender->dev);
	scst_pr_release(&sender->cmd, params, sizeof(params));
	scst_pr_write_unlock(&sender->dev);
	KUNIT_ASSERT_EQ(test, sender->cmd.status, SAM_STAT_GOOD);
	f->fail_slot_pw = true;
	pr_ports_publish(sender);
	f->fail_slot_pw = false;
	KUNIT_ASSERT_TRUE(test, list_is_singular(&remote->pending_rem_ua_list));
	pr_ports_import(test, f, true);
	KUNIT_ASSERT_TRUE(test, list_empty(&f->peer.UA_list));

	/* Z consumes its release and reserves before the sender retries. */
	KUNIT_ASSERT_TRUE(test, list_is_singular(&f->td.UA_list));
	spin_lock_bh(&f->td.tgt_dev_lock);
	ua = list_first_entry(&f->td.UA_list, struct scst_tgt_dev_UA, UA_list_entry);
	scst_tgt_dev_del_free_UA(&f->td, ua);
	spin_unlock_bh(&f->td.tgt_dev_lock);
	put_unaligned_be64(3, params);
	f->cmd.cdb[2] = move ? TYPE_WRITE_EXCLUSIVE : TYPE_EXCLUSIVE_ACCESS_ALL_REG;
	scst_pr_write_lock(&f->dev);
	scst_pr_reserve(&f->cmd, params, sizeof(params));
	scst_pr_write_unlock(&f->dev);
	KUNIT_ASSERT_EQ(test, f->cmd.status, SAM_STAT_GOOD);
	KUNIT_ASSERT_TRUE(test, f->dev.pr_is_set);
	pr_ports_publish(f);
	pr_ports_import(test, sender, false);
	KUNIT_EXPECT_PTR_EQ(test, sender->dev.pr_holder, move ? issuer : NULL);
	KUNIT_ASSERT_TRUE(test, list_is_singular(&remote->pending_rem_ua_list));

	if (move) {
		u8 buf[24 + TID_COMMON_SIZE] = {};

		/* Z transfers its reservation to Y without unregistering. */
		put_unaligned_be64(3, buf);
		put_unaligned_be64(2, buf + 8);
		put_unaligned_be16(f->tgt.rel_tgt_id, buf + 18);
		put_unaligned_be32(sizeof(f->peer_tid), buf + 20);
		memcpy(buf + 24, f->peer_tid, sizeof(f->peer_tid));
		scst_pr_write_lock(&f->dev);
		scst_pr_register_and_move(&f->cmd, buf, sizeof(buf));
		scst_pr_write_unlock(&f->dev);
		KUNIT_ASSERT_EQ(test, f->cmd.status, SAM_STAT_GOOD);
		KUNIT_ASSERT_PTR_EQ(test, f->dev.pr_holder, f->peer.registrant);
		pr_ports_publish(f);
		pr_ports_import(test, sender, false);
		KUNIT_EXPECT_PTR_EQ(test, sender->dev.pr_holder, remote);
		KUNIT_EXPECT_PTR_EQ(test, sender->dev.pr_dlm->reserve_issuer, issuer);
		KUNIT_ASSERT_TRUE(test, list_is_singular(&remote->pending_rem_ua_list));
	}

	pr_ports_publish(sender);
	pr_ports_import(test, f, true);
	pr_ports_expect_release(test);
	pr_ports_import(test, sender, false);
	pr_ports_publish(sender);
	pr_ports_import(test, f, false);
	KUNIT_EXPECT_TRUE(test, list_empty(&f->td.UA_list));
	KUNIT_EXPECT_EQ(test, f->ua_reads, 2U);
	KUNIT_EXPECT_EQ(test, f->ua_writes, 2U);
}

static void pr_ports_other_all_reg_before_retry(struct kunit *test)
{
	pr_ports_other_reserve_before_retry(test, false);
}

static void pr_ports_move_before_retry(struct kunit *test)
{
	pr_ports_other_reserve_before_retry(test, true);
}

static void pr_ports_all_reg_preempt_retry(struct kunit *test)
{
	struct pr_ports_fixture *f = test->priv;
	struct pr_ports_fixture *sender;
	struct scst_dev_registrant *remote, *holder;
	const u8 holder_tid[TID_COMMON_SIZE] = { [8] = 2 };
	u8 params[24] = {};

	pr_ports_init_nodes(test);
	sender = f->creator;
	pr_ports_register(sender);
	KUNIT_ASSERT_NOT_NULL(test, sender->td.registrant);
	sender->dev.pr_aptpl = 0;
	scst_pr_write_lock(&sender->dev);
	remote = scst_pr_add_registrant(&sender->dev, f->peer_tid, 1, cpu_to_be64(2), false);
	holder = scst_pr_add_registrant(&sender->dev, holder_tid, 2, cpu_to_be64(3), false);
	if (holder)
		scst_pr_set_holder(&sender->dev, holder, SCOPE_LU, TYPE_WRITE_EXCLUSIVE_REGONLY);
	scst_pr_write_unlock(&sender->dev);
	KUNIT_ASSERT_NOT_NULL(test, remote);
	KUNIT_ASSERT_NOT_NULL(test, holder);
	pr_ports_publish(sender);
	KUNIT_ASSERT_EQ(test, remote->dlm_idx, 1);
	pr_ports_import(test, f, false);
	KUNIT_ASSERT_NOT_NULL(test, f->peer.registrant);

	/* PREEMPT removes slot 2 and changes the type for the two survivors. */
	put_unaligned_be64(1, params);
	put_unaligned_be64(3, params + 8);
	sender->cmd.cdb[2] = TYPE_EXCLUSIVE_ACCESS_ALL_REG;
	scst_pr_write_lock(&sender->dev);
	scst_pr_preempt(&sender->cmd, params, sizeof(params));
	scst_pr_write_unlock(&sender->dev);
	KUNIT_ASSERT_EQ(test, sender->cmd.status, SAM_STAT_GOOD);
	f->fail_slot_pw = true;
	pr_ports_publish(sender);
	f->fail_slot_pw = false;
	KUNIT_ASSERT_TRUE(test, list_is_singular(&remote->pending_rem_ua_list));
	KUNIT_ASSERT_EQ(test, f->data.pr_type, TYPE_EXCLUSIVE_ACCESS_ALL_REG);
	pr_ports_import(test, f, false);
	KUNIT_EXPECT_TRUE(test, list_empty(&f->peer.UA_list));

	/* REGISTER on the receiver changes the generation, not the reservation. */
	pr_ports_register(f);
	KUNIT_ASSERT_NOT_NULL(test, f->td.registrant);
	f->dev.pr_aptpl = 0;
	pr_ports_publish(f);
	pr_ports_import(test, sender, false);
	KUNIT_ASSERT_TRUE(test, list_is_singular(&remote->pending_rem_ua_list));
	pr_ports_publish(sender);
	pr_ports_import(test, f, true);
	pr_ports_expect_release(test);
	pr_ports_import(test, sender, false);
	pr_ports_publish(sender);
	pr_ports_import(test, f, false);
	KUNIT_EXPECT_EQ(test, f->ua_reads, 1U);
	KUNIT_EXPECT_EQ(test, f->ua_writes, 1U);
}

static void pr_ports_login_before_retry(struct kunit *test)
{
	struct pr_ports_fixture *f = test->priv;
	struct scst_dev_registrant *other;

	pr_ports_move_disconnected(test);
	scst_pr_write_lock(&f->dev);
	other = scst_pr_find_reg(&f->dev, f->peer_tid, f->tgt.rel_tgt_id);
	if (other)
		scst_pr_send_ua_reg(&f->dev, other,
				    SCST_LOAD_SENSE(scst_sense_reservation_released));
	scst_pr_write_unlock(&f->dev);
	KUNIT_ASSERT_NOT_NULL(test, other);
	f->fail_ua_mode = DLM_LOCK_CR;
	pr_ports_publish(f);
	KUNIT_ASSERT_TRUE(test, list_is_singular(&other->pending_rem_ua_list));
	f->fail_ua_mode = DLM_LOCK_IV;
	pr_ports_login(test, 0);
	pr_ports_expect_release(test);
	KUNIT_EXPECT_TRUE(test, list_empty(&other->pending_rem_ua_list));
	pr_ports_publish(f);
	KUNIT_EXPECT_EQ(test, f->ua_writes, 0U);
}

static void pr_ports_retry_publication(struct kunit *test)
{
	static const int modes[] = { DLM_LOCK_NL, DLM_LOCK_PW, DLM_LOCK_CR };
	struct pr_ports_fixture *f = test->priv;
	struct scst_dev_registrant *remote;
	unsigned int i;

	pr_ports_init_dlm(test);
	scst_pr_write_lock(&f->dev);
	remote = scst_pr_add_registrant(&f->dev, f->peer_tid, 2, cpu_to_be64(2), false);
	scst_pr_write_unlock(&f->dev);
	KUNIT_ASSERT_NOT_NULL(test, remote);
	KUNIT_ASSERT_NULL(test, remote->tgt_dev);

	/* Failure at any step must leave one pending UA and no lock. */
	for (i = 0; i < ARRAY_SIZE(modes); i++) {
		scst_pr_write_lock(&f->dev);
		scst_pr_send_ua_reg(&f->dev, remote,
				    SCST_LOAD_SENSE(scst_sense_reservation_released));
		scst_pr_write_unlock(&f->dev);
		f->fail_ua_mode = modes[i];
		pr_ports_publish(f);
		KUNIT_ASSERT_TRUE(test, list_is_singular(&remote->pending_rem_ua_list));
		KUNIT_EXPECT_TRUE(test, list_empty(&remote->sent_rem_ua_list));
		KUNIT_EXPECT_EQ(test, be16_to_cpu(f->slots[0].next_rem_ua_idx), 0);
		KUNIT_EXPECT_EQ(test, f->ua_writes, 0U);
		/* Only the two conversions have an existing lock to drop. */
		KUNIT_EXPECT_EQ(test, f->ua_unlocks, i);
	}

	/* A different UA must not overtake the failed release. */
	scst_pr_write_lock(&f->dev);
	scst_pr_send_ua_reg(&f->dev, remote,
			    SCST_LOAD_SENSE(scst_sense_reservation_preempted));
	scst_pr_write_unlock(&f->dev);
	pr_ports_publish(f);
	KUNIT_EXPECT_EQ(test, f->ua_unlocks, 3U);
	KUNIT_EXPECT_EQ(test, f->ua_writes, 0U);

	f->fail_ua_mode = DLM_LOCK_IV;
	pr_ports_publish(f);
	KUNIT_EXPECT_TRUE(test, list_empty(&remote->pending_rem_ua_list));
	KUNIT_EXPECT_EQ(test, be16_to_cpu(f->slots[0].next_rem_ua_idx), 2);
	KUNIT_EXPECT_EQ(test, f->ua_writes, 2U);
	KUNIT_EXPECT_EQ(test, f->ua[0].ascq, 0x04); /* RESERVATIONS RELEASED */
	KUNIT_EXPECT_EQ(test, f->ua[1].ascq, 0x03); /* RESERVATIONS PREEMPTED */
}

static void pr_ports_remote_recipient(struct kunit *test)
{
	pr_ports_move_recipient(test, false);
}

static void pr_ports_local_recipient(struct kunit *test)
{
	pr_ports_move_recipient(test, true);
}
#endif

static struct kunit_case pr_ports_cases[] = {
	KUNIT_CASE(pr_ports_unregister_all_ports),
	KUNIT_CASE(pr_ports_unregister_other_initiator),
	KUNIT_CASE(pr_ports_holder_first),
	KUNIT_CASE(pr_ports_issuer_first),
	KUNIT_CASE(pr_ports_local_release_during_login),
#if (defined(CONFIG_DLM) || defined(CONFIG_DLM_MODULE)) && !defined(CONFIG_SCST_NO_DLM)
	KUNIT_CASE(pr_ports_remote_recipient),
	KUNIT_CASE(pr_ports_local_recipient),
	KUNIT_CASE(pr_ports_creator_first),
	KUNIT_CASE(pr_ports_creator_last),
	KUNIT_CASE(pr_ports_repeated_release),
	KUNIT_CASE(pr_ports_move_published),
	KUNIT_CASE(pr_ports_move_saved_index),
	KUNIT_CASE(pr_ports_move_private_index),
	KUNIT_CASE(pr_ports_move_sent),
	KUNIT_CASE(pr_ports_move_acknowledged),
	KUNIT_CASE(pr_ports_failed_setup),
	KUNIT_CASE(pr_ports_failed_setup_after_import),
	KUNIT_CASE(pr_ports_clear_first_lun),
	KUNIT_CASE(pr_ports_release_clear_first_lun),
	KUNIT_CASE(pr_ports_peer_release_clear_first_lun),
	KUNIT_CASE(pr_ports_peer_preempt_other_first_lun),
	KUNIT_CASE(pr_ports_peer_preempt_send_failure),
	KUNIT_CASE(pr_ports_sender_reserve_after_move),
	KUNIT_CASE(pr_ports_failed_move_ack),
	KUNIT_CASE(pr_ports_rekey_during_move),
	KUNIT_CASE(pr_ports_publish_between_logins),
	KUNIT_CASE(pr_ports_move_between_logins),
	KUNIT_CASE(pr_ports_failed_move_between_logins),
	KUNIT_CASE(pr_ports_preempt_first_lun),
	KUNIT_CASE(pr_ports_failed_second_lun),
	KUNIT_CASE(pr_ports_clear_during_login),
	KUNIT_CASE(pr_ports_preempt_during_login),
	KUNIT_CASE(pr_ports_all_reg_during_login),
	KUNIT_CASE(pr_ports_release_during_replace),
	KUNIT_CASE(pr_ports_clear_during_replace),
	KUNIT_CASE(pr_ports_preempt_during_replace),
	KUNIT_CASE(pr_ports_reserve_after_login),
	KUNIT_CASE(pr_ports_reserve_during_login),
	KUNIT_CASE(pr_ports_reserve_after_read_failure),
	KUNIT_CASE(pr_ports_reserve_before_retry),
	KUNIT_CASE(pr_ports_reserve_after_move_failure),
	KUNIT_CASE(pr_ports_all_reg_before_retry),
	KUNIT_CASE(pr_ports_stale_all_reg_issuer),
	KUNIT_CASE(pr_ports_other_all_reg_before_retry),
	KUNIT_CASE(pr_ports_move_before_retry),
	KUNIT_CASE(pr_ports_all_reg_preempt_retry),
	KUNIT_CASE(pr_ports_login_before_retry),
	KUNIT_CASE(pr_ports_retry_publication),
#endif
	{}
};

scst_kunit_suite(pr_ports_suite, "LIB", "-pr-ports",
		 .init = pr_ports_init,
		 .exit = pr_ports_exit,
		 .test_cases = pr_ports_cases,
);
