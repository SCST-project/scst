// SPDX-License-Identifier: GPL-2.0-only
#include <scsi/libfc.h>

#include "../../scst/src/kunit/scst_kunit.h"
#include "../fcst.h"

struct ft_response_fixture {
	struct scst_cmd cmd;
	struct ft_cmd fcmd;
	struct fc_exch exchange;
	struct scatterlist sg;
	u8 data[56];
	unsigned int data_frames;
	unsigned int status_frames;
	unsigned int completions;
};

static struct fc_seq *ft_test_next(struct fc_seq *seq)
{
	return seq;
}

static int ft_test_send(struct fc_lport *lport, struct fc_seq *seq, struct fc_frame *fp)
{
	struct kunit *test = kunit_get_current_test();
	struct ft_response_fixture *f = test->priv;
	struct fc_frame_header *fh = fc_frame_header_get(fp);
	struct fcp_resp_with_ext *rsp;
	unsigned int len = fr_len(fp) - sizeof(*fh);

	switch (fh->fh_r_ctl) {
	case FC_RCTL_DD_SOL_DATA:
		f->data_frames++;
		KUNIT_EXPECT_EQ(test, f->status_frames, 0U);
		KUNIT_EXPECT_EQ(test, len, 48U);
		if (len == 48)
			KUNIT_EXPECT_MEMEQ(test, fc_frame_payload_get(fp, len), f->data, len);
		break;
	case FC_RCTL_DD_CMD_STATUS:
		f->status_frames++;
		KUNIT_EXPECT_EQ(test, f->data_frames, 1U);
		rsp = fc_frame_payload_get(fp, sizeof(*rsp));
		KUNIT_EXPECT_NOT_NULL(test, rsp);
		if (rsp) {
			KUNIT_EXPECT_EQ(test, rsp->resp.fr_flags, FCP_RESID_OVER);
			KUNIT_EXPECT_EQ(test, be32_to_cpu(rsp->ext.fr_resid), 8U);
		}
		break;
	default:
		KUNIT_FAIL(test, "unexpected frame type %u", fh->fh_r_ctl);
	}
	fc_frame_free(fp);
	return 0;
}

static void ft_test_done(struct scst_cmd *cmd, enum scst_exec_context context)
{
	struct kunit *test = kunit_get_current_test();
	struct ft_response_fixture *f = test->priv;

	KUNIT_EXPECT_PTR_EQ(test, cmd, &f->cmd);
	KUNIT_EXPECT_EQ(test, f->status_frames, 1U);
	f->completions++;
}

static void ft_response_read_overflow(struct kunit *test)
{
	struct ft_response_fixture *f;
	struct scst_cmd *cmd;

	f = kunit_kzalloc(test, sizeof(*f), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, f);
	test->priv = f;
	f->exchange.lp = kunit_kzalloc(test, sizeof(*f->exchange.lp), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, f->exchange.lp);
	kunit_activate_static_stub(test, fc_seq_start_next, ft_test_next);
	kunit_activate_static_stub(test, fc_seq_send, ft_test_send);
	kunit_activate_static_stub(test, scst_tgt_cmd_done, ft_test_done);

	cmd = &f->cmd;
	scst_cmd_set_tgt_priv(cmd, &f->fcmd);
	f->fcmd.scst_cmd = cmd;
	spin_lock_init(&f->fcmd.lock);
	f->fcmd.seq = &f->exchange.seq;
	f->fcmd.max_payload = 2048;
	f->fcmd.max_lso_payload = 2048;

	/* READ FULL STATUS produced 56 bytes, but FCP_DL allows only 48. */
	memset(f->data, 0xa5, sizeof(f->data));
	sg_init_one(&f->sg, f->data, 48);
	cmd->sg = &f->sg;
	cmd->sg_cnt = 1;
	cmd->is_send_status = 1;
	cmd->data_direction = SCST_DATA_READ;
	cmd->bufflen = sizeof(f->data);
	cmd->resp_data_len = sizeof(f->data);
	cmd->adjusted_resp_data_len = 48;
	scst_cmd_set_expected(cmd, SCST_DATA_READ, 48);
	cmd->resid_possible = 1;

	KUNIT_EXPECT_EQ(test, ft_send_response(cmd), SCST_TGT_RES_SUCCESS);
	KUNIT_EXPECT_EQ(test, f->fcmd.read_data_len, 48U);
	KUNIT_EXPECT_EQ(test, f->data_frames, 1U);
	KUNIT_EXPECT_EQ(test, f->status_frames, 1U);
	KUNIT_EXPECT_EQ(test, f->completions, 1U);
}

static struct kunit_case ft_response_cases[] = {
	KUNIT_CASE(ft_response_read_overflow),
	{}
};

scst_kunit_suite(ft_response_suite, "FCST", "-response",
		 .test_cases = ft_response_cases,
);
