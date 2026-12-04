// SPDX-License-Identifier: GPL-2.0-only
#include "../../scst_kunit.h"

#ifdef INSIDE_KERNEL_TREE
#include <scst/scst.h>
#else
#include "scst.h"
#endif

#include "../../../scst_lib_test.h"
#include "../../../scst_main_test.h"
#include "../../../scst_dlm.h"
#include "../../../scst_dlm_test.h"
#include "../../../scst_pres.h"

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
struct remote_ua_fixture {
	struct scst_pr_dlm_data dlm;
	struct scst_dev_registrant *reg;
	struct completion retry_due;
	struct work_struct ast_work;
	struct scst_lksb *pr_lksb;
	struct scst_lksb *ast_lksb;
	int ast_status;
	int ua_unlocks;
	int pr_unlocks;
	bool pr_busy;
	bool modified_lvb;
	int reads;
	int fail_at;
	int delivered;
};

static void remote_ua_ast_work(struct work_struct *work)
{
	struct remote_ua_fixture *f = container_of(work, struct remote_ua_fixture, ast_work);
	struct scst_lksb *lksb = f->ast_lksb;

	lksb->lksb.sb_status = f->ast_status;
	complete(&lksb->completion);
}

static int remote_ua_schedule_ast(struct remote_ua_fixture *f, struct scst_lksb *lksb, int status)
{
	f->ast_lksb = lksb;
	f->ast_status = status;
	schedule_work(&f->ast_work);
	return 0;
}

static int remote_ua_lock(dlm_lockspace_t *ls, int mode, struct scst_lksb *lksb, int flags,
			  const char *name, void (*bast)(void *, int))
{
	static const char * const names[] = { "pr_reg_07_ua_00", "pr_reg_07_ua_01",
					      "pr_reg_07_ua_02" };
	struct kunit *test = kunit_get_current_test();
	struct remote_ua_fixture *f = test->priv;
	struct dlm_ua_lvb *lvb = (void *)lksb->lksb.sb_lvbptr;
	int index;

	if (!strcmp(name, PR_LOCK)) {
		KUNIT_EXPECT_EQ(test, mode, DLM_LOCK_EX);
		KUNIT_EXPECT_TRUE(test, flags & DLM_LKF_NOQUEUE);
		lksb->lksb.sb_lkid = 42;
		f->pr_lksb = lksb;
		return remote_ua_schedule_ast(f, lksb, f->pr_busy ? -EAGAIN : 0);
	}
	index = match_string(names, ARRAY_SIZE(names), name);
	KUNIT_EXPECT_GE(test, index, 0);
	f->reads++;
	KUNIT_EXPECT_EQ(test, mode, DLM_LOCK_PR);
	KUNIT_EXPECT_EQ(test, flags, DLM_LKF_NOQUEUE | DLM_LKF_VALBLK);
	if (index < 0)
		return -EINVAL;
	lksb->lksb.sb_lkid = index + 1;
	if (index == f->fail_at)
		return remote_ua_schedule_ast(f, lksb, -EAGAIN);
	lvb->version = 1;
	lvb->ascq = index;
	return remote_ua_schedule_ast(f, lksb, 0);
}

static int remote_ua_unlock(dlm_lockspace_t *ls, struct scst_lksb *lksb)
{
	struct kunit *test = kunit_get_current_test();
	struct remote_ua_fixture *f = test->priv;

	KUNIT_EXPECT_FALSE(test, completion_done(&lksb->completion));
	if (lksb == f->pr_lksb) {
		KUNIT_EXPECT_EQ(test, lksb->lksb.sb_lkid, 42U);
		f->pr_unlocks++;
	} else {
		KUNIT_EXPECT_GE(test, lksb->lksb.sb_lkid, 1U);
		KUNIT_EXPECT_LE(test, lksb->lksb.sb_lkid, 3U);
		f->ua_unlocks++;
	}
	return remote_ua_schedule_ast(f, lksb, -DLM_EUNLOCK);
}

static void remote_ua_deliver(struct scst_device *dev, struct scst_dev_registrant *reg,
			      int key, int asc, int ascq)
{
	struct kunit *test = kunit_get_current_test();
	struct remote_ua_fixture *f = test->priv;

	KUNIT_EXPECT_EQ(test, ascq, f->delivered);
	f->delivered++;
}

/*
 * KUnit static stubs are task-scoped. Signal the timer here and run the
 * production retry callback in the test task once the work has fired.
 */
static void remote_ua_retry_due(struct work_struct *work)
{
	struct remote_ua_fixture *f = container_of(to_delayed_work(work),
						   struct remote_ua_fixture, dlm.retry_ua_work);

	complete(&f->retry_due);
}

static int remote_ua_read_lvb(struct scst_device *dev, dlm_lockspace_t *ls, bool *modified_lvb)
{
	struct remote_ua_fixture *f = kunit_get_current_test()->priv;

	scst_dlm_receive_remote_uas(dev, ls, f->reg, modified_lvb);
	f->modified_lvb = *modified_lvb;
	return 0;
}

static void scst_dlm_remote_ua_batch_retry(struct kunit *test)
{
	struct remote_ua_fixture *f;
	struct pr_reg_lvb *reg_lvb;
	struct scst_dev_registrant *reg;
	struct scst_device *dev;

	f = kunit_kzalloc(test, sizeof(*f), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, f);
	dev = kunit_kzalloc(test, sizeof(*dev), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, dev);
	reg = kunit_kzalloc(test, sizeof(*reg), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, reg);
	reg->tgt_dev = kunit_kzalloc(test, sizeof(*reg->tgt_dev), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, reg->tgt_dev);
	reg->dlm_idx = 7;
	reg->next_rem_ua_idx = 3;
	reg_lvb = (void *)reg->lvb;
	reg_lvb->next_rem_ua_idx = cpu_to_be16(3);
	f->reg = reg;
	f->fail_at = 1;
	dev->pr_dlm = &f->dlm;
	f->dlm.dev = dev;
	f->dlm.ls = (dlm_lockspace_t *)f;
	f->dlm.upd_wq = system_wq;
	mutex_init(&f->dlm.ls_mutex);
	init_completion(&f->retry_due);
	INIT_DELAYED_WORK(&f->dlm.retry_ua_work, remote_ua_retry_due);
	INIT_WORK(&f->ast_work, remote_ua_ast_work);
	test->priv = f;
	kunit_activate_static_stub(test, scst_dlm_submit_lock, remote_ua_lock);
	kunit_activate_static_stub(test, scst_dlm_submit_unlock, remote_ua_unlock);
	kunit_activate_static_stub(test, scst_pr_send_ua_reg, remote_ua_deliver);
	kunit_activate_static_stub(test, scst_read_pr_lvb, remote_ua_read_lvb);

	scst_dlm_receive_remote_uas(dev, f->dlm.ls, reg, &f->modified_lvb);
	KUNIT_EXPECT_EQ(test, reg->next_rem_ua_idx, 3);
	KUNIT_EXPECT_EQ(test, be16_to_cpu(reg_lvb->next_rem_ua_idx), 3);
	KUNIT_EXPECT_FALSE(test, f->modified_lvb);
	KUNIT_EXPECT_EQ(test, f->reads, 2);
	KUNIT_EXPECT_EQ(test, f->delivered, 0);
	KUNIT_EXPECT_EQ(test, f->ua_unlocks, 1);
	flush_delayed_work(&f->dlm.retry_ua_work);
	KUNIT_EXPECT_TRUE(test, try_wait_for_completion(&f->retry_due));

	f->pr_busy = true;
	scst_retry_remote_uas(&f->dlm.retry_ua_work.work);
	KUNIT_EXPECT_EQ(test, f->reads, 2);
	flush_delayed_work(&f->dlm.retry_ua_work);
	KUNIT_EXPECT_TRUE(test, try_wait_for_completion(&f->retry_due));

	KUNIT_EXPECT_EQ(test, f->pr_unlocks, 0);
	f->pr_busy = false;
	f->fail_at = -1;
	scst_retry_remote_uas(&f->dlm.retry_ua_work.work);
	flush_work(&f->ast_work);
	KUNIT_EXPECT_EQ(test, f->pr_unlocks, 1);
	KUNIT_EXPECT_EQ(test, f->ua_unlocks, 4);
	KUNIT_EXPECT_EQ(test, f->reads, 5);
	KUNIT_EXPECT_EQ(test, f->delivered, 3);
	KUNIT_EXPECT_EQ(test, reg->next_rem_ua_idx, 0);
	KUNIT_EXPECT_EQ(test, be16_to_cpu(reg_lvb->next_rem_ua_idx), 0);
	KUNIT_EXPECT_TRUE(test, f->modified_lvb);
	flush_delayed_work(&f->dlm.retry_ua_work);
	KUNIT_EXPECT_FALSE(test, completion_done(&f->retry_due));
	kunit_deactivate_static_stub(test, scst_read_pr_lvb);
	kunit_deactivate_static_stub(test, scst_pr_send_ua_reg);
	kunit_deactivate_static_stub(test, scst_dlm_submit_unlock);
	kunit_deactivate_static_stub(test, scst_dlm_submit_lock);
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

static struct kunit_case scst_lib_cases[] = {
	KUNIT_CASE(scst_sg_copy_and_compare),
	KUNIT_CASE(scst_lun_unaligned_encoding),
	KUNIT_CASE(scst_cdb_trace_bounds),
#if (defined(CONFIG_DLM) || defined(CONFIG_DLM_MODULE)) && !defined(CONFIG_SCST_NO_DLM)
	KUNIT_CASE(scst_dlm_directory_error_preserves_membership),
	KUNIT_CASE(scst_dlm_remote_ua_batch_retry),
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
