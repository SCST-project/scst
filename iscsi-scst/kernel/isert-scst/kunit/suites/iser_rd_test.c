// SPDX-License-Identifier: GPL-2.0-only
#include "../../../../../scst/src/kunit/scst_kunit.h"
#include "../../isert_dbg.h"
#include "../../iser.h"
#include "../../iser_datamover.h"
#include "../../iser_rdma_test.h"
#include "../../isert_test.h"

#define ISER_RD_TEST_WRS	3

struct iser_rd_fixture {
	struct iscsi_conn *conn;
	struct iscsi_cmnd *req;
	unsigned int force_releases;
	/* For the marker cases */
	struct isert_conn *iconn;
	struct isert_device dev;
	struct ib_device ib_dev;
	struct ib_qp qp;
	struct isert_cmnd *pdu;
	struct isert_wr wr[ISER_RD_TEST_WRS];
	struct ib_sge sge[ISER_RD_TEST_WRS];
	/* Index of the WR the post stub fails at, or -1 to post everything */
	int fail_at;
	const struct ib_send_wr *posted;
	unsigned int rd_failed;
};

static void iser_rd_release_force_stub(struct iscsi_cmnd *req)
{
	struct kunit *test = kunit_get_current_test();
	struct iser_rd_fixture *f = test->priv;

	KUNIT_EXPECT_PTR_EQ(test, req, f->req);
	f->force_releases++;
	/* As req_cmnd_release_force() does */
	req->force_release_done = 1;
}

static void iser_rd_failed_stub(struct isert_wr *wr)
{
	struct kunit *test = kunit_get_current_test();
	struct iser_rd_fixture *f = test->priv;

	KUNIT_EXPECT_PTR_EQ(test, wr, &f->wr[ISER_RD_TEST_WRS - 1]);
	f->rd_failed++;
}

static int iser_rd_post_send_stub(struct ib_qp *qp,
				  const struct ib_send_wr *send_wr,
				  const struct ib_send_wr **bad_send_wr)
{
	struct kunit *test = kunit_get_current_test();
	struct iser_rd_fixture *f = test->priv;

	KUNIT_EXPECT_PTR_EQ(test, qp, &f->qp);
	f->posted = send_wr;
	if (f->fail_at < 0)
		return 0;
	*bad_send_wr = &f->wr[f->fail_at].send_wr.wr;
	return -EINVAL;
}

/* Build an RDMA READ chain like isert_prepare_rdma() does */
static void iser_rd_link(struct iser_rd_fixture *f)
{
	int i;

	for (i = 0; i < ISER_RD_TEST_WRS; i++) {
		struct ib_send_wr *wr = &f->wr[i].send_wr.wr;

		isert_wr_set_fields(&f->wr[i], f->iconn, f->pdu);
		f->wr[i].wr_op = ISER_WR_RDMA_READ;
		wr->wr_id = _ptr_to_u64(&f->wr[i]);
		wr->opcode = IB_WR_RDMA_READ;
		wr->sg_list = &f->sge[i];
		wr->num_sge = 1;
		wr->send_flags = i + 1 < ISER_RD_TEST_WRS ? 0 :
			IB_SEND_SIGNALED;
		wr->next = i + 1 < ISER_RD_TEST_WRS ? &f->wr[i + 1].send_wr.wr :
			NULL;
		f->wr[i].send_wr.remote_addr = 0x1000;
		f->wr[i].send_wr.rkey = 0x55;
	}
}

/* Post the chain so that only its first WR is posted */
static void iser_rd_partial_post(struct kunit *test, struct iser_rd_fixture *f)
{
	int posted = -1;

	iser_rd_link(f);
	atomic_set(&f->iconn->sq_free, 8);
	f->fail_at = 1;
	KUNIT_EXPECT_EQ(test, isert_post_send(f->iconn, &f->wr[0],
					      ISER_RD_TEST_WRS, &posted),
			-EINVAL);
	KUNIT_EXPECT_EQ(test, posted, 1);
	KUNIT_EXPECT_EQ(test, atomic_read(&f->iconn->sq_free), 8 - 2);
}

static int iser_rd_test_init(struct kunit *test)
{
	struct iser_rd_fixture *f;

	f = kunit_kzalloc(test, sizeof(*f), GFP_KERNEL);
	if (!f)
		return -ENOMEM;
	f->conn = kunit_kzalloc(test, sizeof(*f->conn), GFP_KERNEL);
	f->req = kunit_kzalloc(test, sizeof(*f->req), GFP_KERNEL);
	if (!f->conn || !f->req)
		return -ENOMEM;
	/* Any non-NULL session: isert_pdu_err() only checks for one */
	f->conn->session = (struct iscsi_session *)f;
	f->req->conn = f->conn;

	f->iconn = kunit_kzalloc(test, sizeof(*f->iconn), GFP_KERNEL);
	f->pdu = kunit_kzalloc(test, sizeof(*f->pdu), GFP_KERNEL);
	if (!f->iconn || !f->pdu)
		return -ENOMEM;
	f->dev.ib_dev = &f->ib_dev;
	f->iconn->isert_dev = &f->dev;
	f->iconn->qp = &f->qp;
	f->qp.device = &f->ib_dev;
	f->ib_dev.ops.post_send = iser_rd_post_send_stub;
	/* Keep isert_handle_wc_error() from scheduling a disconnect */
	set_bit(ISERT_DISCON_CALLED, &f->iconn->flags);
	f->fail_at = -1;

	test->priv = f;
	kunit_activate_static_stub(test, isert_req_release_force,
				   iser_rd_release_force_stub);
	kunit_activate_static_stub(test, isert_rdma_rd_failed,
				   iser_rd_failed_stub);
	return 0;
}

/* Error completions for several READs of one request release it once */
static void iser_rd_release_once_test(struct kunit *test)
{
	struct iser_rd_fixture *f = test->priv;
	int i;

	f->req->on_write_timeout_list = 1;
	for (i = 0; i < 3; i++)
		isert_pdu_err(f->req);
	KUNIT_EXPECT_EQ(test, f->force_releases, 1U);
}

/* A request already off the write timeout list is not released again */
static void iser_rd_released_test(struct kunit *test)
{
	struct iser_rd_fixture *f = test->priv;

	isert_pdu_err(f->req);
	KUNIT_EXPECT_EQ(test, f->force_releases, 0U);
}

/* The marker replaces the unposted last READ and carries the chain's slots */
static void iser_rd_marker_post_test(struct kunit *test)
{
	struct iser_rd_fixture *f = test->priv;
	struct isert_wr *marker = &f->wr[ISER_RD_TEST_WRS - 1];
	const struct ib_send_wr *ib_wr = &marker->send_wr.wr;

	iser_rd_partial_post(test, f);
	f->fail_at = -1;
	KUNIT_EXPECT_EQ(test, isert_post_read_marker(f->iconn, marker, 1), 0);
	KUNIT_EXPECT_PTR_EQ(test, f->posted, ib_wr);
	KUNIT_EXPECT_EQ(test, marker->wr_op, ISER_WR_RDMA_READ_MARKER);
	KUNIT_EXPECT_EQ(test, ib_wr->opcode, IB_WR_RDMA_WRITE);
	KUNIT_EXPECT_EQ(test, ib_wr->num_sge, 0);
	KUNIT_EXPECT_TRUE(test, ib_wr->send_flags & IB_SEND_SIGNALED);
	KUNIT_EXPECT_NULL(test, ib_wr->next);
	KUNIT_EXPECT_EQ(test, marker->send_wr.rkey, 0U);
	KUNIT_EXPECT_EQ(test, marker->sq_slots, 1 + 1);
	KUNIT_EXPECT_EQ(test, atomic_read(&f->iconn->sq_free), 8 - 2);
	KUNIT_EXPECT_FALSE(test, test_bit(ISERT_SQ_SLOTS_LOST,
					  &f->iconn->flags));
}

/* A refused marker leaves the kept slots taken and records it */
static void iser_rd_marker_refused_test(struct kunit *test)
{
	struct iser_rd_fixture *f = test->priv;
	struct isert_wr *marker = &f->wr[ISER_RD_TEST_WRS - 1];

	iser_rd_partial_post(test, f);
	f->fail_at = ISER_RD_TEST_WRS - 1;
	KUNIT_EXPECT_EQ(test, isert_post_read_marker(f->iconn, marker, 1),
			-EINVAL);
	KUNIT_EXPECT_EQ(test, marker->sq_slots, 0);
	KUNIT_EXPECT_EQ(test, atomic_read(&f->iconn->sq_free), 8 - 2);
	KUNIT_EXPECT_TRUE(test, test_bit(ISERT_SQ_SLOTS_LOST,
					 &f->iconn->flags));
}

/*
 * A successful marker completion returns the slots and is handled like a
 * failed READ, never like a completed one.
 */
static void iser_rd_marker_success_test(struct kunit *test)
{
	struct iser_rd_fixture *f = test->priv;
	struct isert_wr *marker = &f->wr[ISER_RD_TEST_WRS - 1];
	struct ib_wc wc = {
		.wr_id = _ptr_to_u64(marker),
		.status = IB_WC_SUCCESS,
	};

	iser_rd_partial_post(test, f);
	f->fail_at = -1;
	KUNIT_ASSERT_EQ(test, isert_post_read_marker(f->iconn, marker, 1), 0);
	isert_handle_wc(&wc);
	KUNIT_EXPECT_EQ(test, f->rd_failed, 1U);
	KUNIT_EXPECT_EQ(test, atomic_read(&f->iconn->sq_free), 8);
}

/* A flushed marker completion is handled the same way */
static void iser_rd_marker_flushed_test(struct kunit *test)
{
	struct iser_rd_fixture *f = test->priv;
	struct isert_wr *marker = &f->wr[ISER_RD_TEST_WRS - 1];
	struct ib_wc wc = {
		.wr_id = _ptr_to_u64(marker),
		.status = IB_WC_WR_FLUSH_ERR,
	};

	iser_rd_partial_post(test, f);
	f->fail_at = -1;
	KUNIT_ASSERT_EQ(test, isert_post_read_marker(f->iconn, marker, 1), 0);
	isert_handle_wc_error(&wc);
	KUNIT_EXPECT_EQ(test, f->rd_failed, 1U);
	KUNIT_EXPECT_EQ(test, atomic_read(&f->iconn->sq_free), 8);
}

static struct kunit_case iser_rd_test_cases[] = {
	KUNIT_CASE(iser_rd_release_once_test),
	KUNIT_CASE(iser_rd_released_test),
	KUNIT_CASE(iser_rd_marker_post_test),
	KUNIT_CASE(iser_rd_marker_refused_test),
	KUNIT_CASE(iser_rd_marker_success_test),
	KUNIT_CASE(iser_rd_marker_flushed_test),
	{}
};

scst_kunit_suite(iser_rd_suite, "ISER", "-rd",
		 .init = iser_rd_test_init,
		 .test_cases = iser_rd_test_cases,
);
