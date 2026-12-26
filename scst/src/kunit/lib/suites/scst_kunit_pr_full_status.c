// SPDX-License-Identifier: GPL-2.0-only
#include <linux/scatterlist.h>
#include "../../scst_kunit.h"

#ifdef INSIDE_KERNEL_TREE
#include <scst/scst.h>
#else
#include "scst.h"
#endif
#include "../../../scst_priv.h"
#include "../../../scst_pres.h"

struct full_status_case {
	const char *name;
	int allocation;
	int response;
};

/* An eight-byte header followed by FC, iSCSI and FC descriptors of 48, 56 and 48 bytes. */
static const struct full_status_case full_status_cases[] = {
	{ "short_header", 7, 0 },
	{ "header_only", 8, 8 },
	{ "short_first", 55, 8 },
	{ "exact_first", 56, 56 },
	{ "short_second", 111, 56 },
	{ "exact_second", 112, 112 },
	{ "short_last", 159, 112 },
	{ "exact_last", 160, 160 },
	{ "extra_byte", 161, 160 },
};

static void full_status_desc(const struct full_status_case *p, char *desc)
{
	snprintf(desc, KUNIT_PARAM_DESC_SIZE, "%s", p->name);
}

KUNIT_ARRAY_PARAM(full_status, full_status_cases, full_status_desc);

struct full_status_fixture {
	struct scst_device dev;
	struct scst_dev_registrant regs[3];
	u8 tids[3][32];
	struct scst_cmd cmd;
	struct scatterlist sg;
	u8 buf[161];
};

static void pr_read_full_status(struct kunit *test)
{
	static const char iqn[] = "iqn.2026-01.test:initiator";
	const struct full_status_case *p = test->param_value;
	struct full_status_fixture *f = kunit_kzalloc(test, sizeof(*f), GFP_KERNEL);
	struct scst_device *dev;
	unsigned int i;
	int offset = 8;

	KUNIT_ASSERT_NOT_NULL(test, f);
	dev = &f->dev;
	scst_pr_init(dev);
	dev->pr_generation = 3;
	f->tids[0][15] = 1;
	f->tids[1][0] = SCSI_TRANSPORTID_PROTOCOLID_ISCSI;
	put_unaligned_be16(28, &f->tids[1][2]);
	memcpy(&f->tids[1][4], iqn, sizeof(iqn));
	f->tids[2][15] = 2;
	for (i = 0; i < ARRAY_SIZE(f->regs); i++) {
		struct scst_dev_registrant *reg = &f->regs[i];

		reg->transport_id = f->tids[i];
		reg->key = cpu_to_be64(i + 1);
		reg->rel_tgt_id = i + 10;
		list_add_tail(&reg->dev_registrants_list_entry, &dev->dev_registrants_list);
	}

	/* Keep room to detect writes past the requested allocation. */
	memset(f->buf, 0xa5, sizeof(f->buf));
	sg_init_one(&f->sg, f->buf, p->allocation);
	f->cmd.dev = dev;
	f->cmd.sg = &f->sg;
	f->cmd.sg_cnt = 1;
	f->cmd.bufflen = p->allocation;

	mutex_lock(&dev->dev_pr_mutex);
	scst_pr_set_holder(dev, &f->regs[1], SCOPE_LU, TYPE_WRITE_EXCLUSIVE);
	scst_pr_read_full_status(&f->cmd, f->buf, p->allocation);
	mutex_unlock(&dev->dev_pr_mutex);

	KUNIT_EXPECT_EQ(test, f->cmd.resp_data_len, p->response);
	KUNIT_EXPECT_NULL(test, memchr_inv(f->buf + p->response, 0xa5,
					   sizeof(f->buf) - p->response));
	if (!p->response)
		return;

	KUNIT_EXPECT_EQ(test, get_unaligned_be32(f->buf), 3U);
	KUNIT_EXPECT_EQ(test, get_unaligned_be32(f->buf + 4), 152U);
	for (i = 0; offset < p->response; i++) {
		const u8 *record = f->buf + offset;
		unsigned int tid_size = i == 1 ? 32 : TID_COMMON_SIZE;

		KUNIT_EXPECT_EQ(test, get_unaligned_be64(record), i + 1);
		KUNIT_EXPECT_EQ(test, record[12], i == 1);
		KUNIT_EXPECT_EQ(test, get_unaligned_be16(record + 18), i + 10);
		KUNIT_EXPECT_EQ(test, get_unaligned_be32(record + 20), tid_size);
		KUNIT_EXPECT_MEMEQ(test, record + 24, f->tids[i], tid_size);
		offset += 24 + tid_size;
	}
}

static void pr_full_status_lengths(struct kunit *test, int allocation, int expected, int response)
{
	struct full_status_fixture *f = kunit_kzalloc(test, sizeof(*f), GFP_KERNEL);
	struct scst_cmd *cmd;
	int resid = 0;

	KUNIT_ASSERT_NOT_NULL(test, f);
	scst_pr_init(&f->dev);
	f->regs[0].transport_id = f->tids[0];
	list_add(&f->regs[0].dev_registrants_list_entry, &f->dev.dev_registrants_list);

	/* The SG entry holds the header and exactly one FC descriptor. */
	memset(f->buf, 0xa5, sizeof(f->buf));
	sg_init_one(&f->sg, f->buf, 56);
	cmd = &f->cmd;
	cmd->dev = &f->dev;
	cmd->sg = &f->sg;
	cmd->sg_cnt = 1;
	cmd->bufflen = allocation;
	cmd->data_direction = SCST_DATA_READ;
	scst_cmd_set_expected(cmd, SCST_DATA_READ, expected);
	cmd->resid_possible = 1;

	mutex_lock(&f->dev.dev_pr_mutex);
	scst_pr_read_full_status(cmd, f->buf, f->sg.length);
	mutex_unlock(&f->dev.dev_pr_mutex);

	KUNIT_EXPECT_NULL(test, memchr_inv(f->buf + response, 0xa5, sizeof(f->buf) - response));
	if (response)
		KUNIT_EXPECT_EQ(test, get_unaligned_be32(f->buf + 4), 48U);

	scst_adjust_resp_data_len(cmd);
	KUNIT_EXPECT_EQ(test, scst_cmd_get_resp_data_len(cmd), response);
	KUNIT_EXPECT_EQ(test, scst_cmd_get_adjusted_resp_data_len(cmd), min(response, expected));
	KUNIT_EXPECT_EQ(test, f->sg.length, min(response, expected));
	KUNIT_EXPECT_TRUE(test, scst_get_resid(cmd, &resid, NULL));
	KUNIT_EXPECT_EQ(test, resid, expected - response);
	scst_check_restore_sg_buff(cmd);
}

static void pr_full_status_large_sg(struct kunit *test)
{
	pr_full_status_lengths(test, 7, 56, 0);
	pr_full_status_lengths(test, 48, 56, 8);
}

static void pr_full_status_short_fcp_dl(struct kunit *test)
{
	pr_full_status_lengths(test, 56, 48, 56);
}

static struct kunit_case pr_full_status_cases[] = {
	KUNIT_CASE_PARAM(pr_read_full_status, full_status_gen_params),
	KUNIT_CASE(pr_full_status_large_sg),
	KUNIT_CASE(pr_full_status_short_fcp_dl),
	{}
};

scst_kunit_suite(pr_full_status_suite, "LIB", "-pr-full-status",
		 .test_cases = pr_full_status_cases,
);
