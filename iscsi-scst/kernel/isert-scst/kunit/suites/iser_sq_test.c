// SPDX-License-Identifier: GPL-2.0-only
#include "../../../../../scst/src/kunit/scst_kunit.h"
#include "../../isert_dbg.h"
#include "../../iser.h"
#include "../../iser_rdma_test.h"

#define ISER_SQ_TEST_WRS	3

struct iser_sq_fixture {
	struct isert_conn *conn;
	struct ib_device device;
	struct ib_qp qp;
	struct isert_wr wr[ISER_SQ_TEST_WRS];
	struct ib_sge sge[ISER_SQ_TEST_WRS];
	unsigned int post_calls;
	/* The WR the next post is expected to start at */
	struct isert_wr *first;
	/* Index of the WR the post stub fails at, or -1 to post everything */
	int fail_at;
};

static int iser_sq_post_send_stub(struct ib_qp *qp,
				  const struct ib_send_wr *send_wr,
				  const struct ib_send_wr **bad_send_wr)
{
	struct kunit *test = kunit_get_current_test();
	struct iser_sq_fixture *f = test->priv;

	KUNIT_EXPECT_PTR_EQ(test, qp, &f->qp);
	KUNIT_EXPECT_PTR_EQ(test, send_wr, &f->first->send_wr.wr);
	f->post_calls++;
	if (f->fail_at < 0)
		return 0;
	*bad_send_wr = &f->wr[f->fail_at].send_wr.wr;
	return -ENOMEM;
}

/* Link the first @num_wr fixture WRs into one send chain. */
static void iser_sq_link(struct iser_sq_fixture *f, int num_wr)
{
	int i;

	for (i = 0; i < num_wr; i++) {
		struct ib_send_wr *wr = &f->wr[i].send_wr.wr;

		isert_wr_set_fields(&f->wr[i], f->conn, NULL);
		f->wr[i].wr_op = ISER_WR_SEND;
		wr->wr_id = _ptr_to_u64(&f->wr[i]);
		wr->sg_list = &f->sge[i];
		wr->num_sge = 1;
		wr->next = i + 1 < num_wr ? &f->wr[i + 1].send_wr.wr : NULL;
	}
}

static int iser_sq_test_init(struct kunit *test)
{
	struct iser_sq_fixture *f;

	f = kunit_kzalloc(test, sizeof(*f), GFP_KERNEL);
	if (!f)
		return -ENOMEM;
	f->conn = kunit_kzalloc(test, sizeof(*f->conn), GFP_KERNEL);
	if (!f->conn)
		return -ENOMEM;
	test->priv = f;
	f->qp.device = &f->device;
	f->device.ops.post_send = iser_sq_post_send_stub;
	f->conn->qp = &f->qp;
	f->fail_at = -1;
	f->first = &f->wr[0];
	return 0;
}

static void iser_sq_reserve_test(struct kunit *test)
{
	struct iser_sq_fixture *f = test->priv;

	atomic_set(&f->conn->sq_free, 4);
	KUNIT_EXPECT_TRUE(test, isert_sq_reserve(f->conn, 3));
	KUNIT_EXPECT_EQ(test, atomic_read(&f->conn->sq_free), 1);
	KUNIT_EXPECT_FALSE(test, isert_sq_reserve(f->conn, 2));
	KUNIT_EXPECT_EQ(test, atomic_read(&f->conn->sq_free), 1);
	KUNIT_EXPECT_TRUE(test, isert_sq_reserve(f->conn, 1));
	KUNIT_EXPECT_EQ(test, atomic_read(&f->conn->sq_free), 0);
}

static void iser_sq_complete_test(struct kunit *test)
{
	struct iser_sq_fixture *f = test->priv;

	iser_sq_link(f, 1);
	atomic_set(&f->conn->sq_free, 0);
	f->wr[0].sq_slots = 3;
	isert_sq_complete(&f->wr[0]);
	KUNIT_EXPECT_EQ(test, atomic_read(&f->conn->sq_free), 3);
	KUNIT_EXPECT_EQ(test, f->wr[0].sq_slots, 0);
	/* A second completion, as for another WR of a flushed chain */
	isert_sq_complete(&f->wr[0]);
	KUNIT_EXPECT_EQ(test, atomic_read(&f->conn->sq_free), 3);
}

static void iser_sq_post_whole_test(struct kunit *test)
{
	struct iser_sq_fixture *f = test->priv;
	int posted = -1;

	iser_sq_link(f, ISER_SQ_TEST_WRS);
	atomic_set(&f->conn->sq_free, 8);
	KUNIT_EXPECT_EQ(test, isert_post_send(f->conn, &f->wr[0],
					      ISER_SQ_TEST_WRS, &posted), 0);
	KUNIT_EXPECT_EQ(test, posted, ISER_SQ_TEST_WRS);
	KUNIT_EXPECT_EQ(test, f->post_calls, 1U);
	KUNIT_EXPECT_EQ(test, atomic_read(&f->conn->sq_free),
			8 - ISER_SQ_TEST_WRS);
	KUNIT_EXPECT_EQ(test, f->wr[0].sq_slots, 0);
	KUNIT_EXPECT_EQ(test, f->wr[ISER_SQ_TEST_WRS - 1].sq_slots,
			ISER_SQ_TEST_WRS);

	/* Completing the last WR returns the whole chain */
	isert_sq_complete(&f->wr[ISER_SQ_TEST_WRS - 1]);
	KUNIT_EXPECT_EQ(test, atomic_read(&f->conn->sq_free), 8);
}

static void iser_sq_post_full_test(struct kunit *test)
{
	struct iser_sq_fixture *f = test->priv;
	int posted = -1;

	iser_sq_link(f, ISER_SQ_TEST_WRS);
	atomic_set(&f->conn->sq_free, ISER_SQ_TEST_WRS - 1);
	KUNIT_EXPECT_EQ(test, isert_post_send(f->conn, &f->wr[0],
					      ISER_SQ_TEST_WRS, &posted),
			-ENOMEM);
	KUNIT_EXPECT_EQ(test, posted, 0);
	KUNIT_EXPECT_EQ(test, f->post_calls, 0U);
	KUNIT_EXPECT_EQ(test, atomic_read(&f->conn->sq_free),
			ISER_SQ_TEST_WRS - 1);
	KUNIT_EXPECT_EQ(test, f->wr[ISER_SQ_TEST_WRS - 1].sq_slots, 0);
}

static void iser_sq_post_partial_test(struct kunit *test)
{
	struct iser_sq_fixture *f = test->priv;
	int posted = -1;

	iser_sq_link(f, ISER_SQ_TEST_WRS);
	atomic_set(&f->conn->sq_free, 8);
	f->fail_at = 1;
	KUNIT_EXPECT_EQ(test, isert_post_send(f->conn, &f->wr[0],
					      ISER_SQ_TEST_WRS, &posted),
			-ENOMEM);
	KUNIT_EXPECT_EQ(test, posted, 1);
	/*
	 * The posted WR keeps its slot, and one more is kept for a SEND
	 * posted after the failure. The others are given back.
	 */
	KUNIT_EXPECT_EQ(test, atomic_read(&f->conn->sq_free), 8 - 2);
	KUNIT_EXPECT_EQ(test, f->wr[ISER_SQ_TEST_WRS - 1].sq_slots, 0);
}

static void iser_sq_post_none_test(struct kunit *test)
{
	struct iser_sq_fixture *f = test->priv;
	int posted = -1;

	iser_sq_link(f, ISER_SQ_TEST_WRS);
	atomic_set(&f->conn->sq_free, 8);
	f->fail_at = 0;
	KUNIT_EXPECT_EQ(test, isert_post_send(f->conn, &f->wr[0],
					      ISER_SQ_TEST_WRS, &posted),
			-ENOMEM);
	KUNIT_EXPECT_EQ(test, posted, 0);
	/* Nothing was posted, so every slot is given back */
	KUNIT_EXPECT_EQ(test, atomic_read(&f->conn->sq_free), 8);
	KUNIT_EXPECT_EQ(test, f->wr[ISER_SQ_TEST_WRS - 1].sq_slots, 0);
}

static void iser_sq_post_bad_wr_outside_test(struct kunit *test)
{
	struct iser_sq_fixture *f = test->priv;
	int posted = -1;

	/* A driver bug: bad_wr points at a WR that is not in the chain */
	iser_sq_link(f, ISER_SQ_TEST_WRS - 1);
	atomic_set(&f->conn->sq_free, 8);
	f->fail_at = ISER_SQ_TEST_WRS - 1;
	KUNIT_EXPECT_EQ(test, isert_post_send(f->conn, &f->wr[0],
					      ISER_SQ_TEST_WRS - 1, &posted),
			-ENOMEM);
	/* Treated as failing at the last WR, so no slot is given back twice */
	KUNIT_EXPECT_EQ(test, posted, ISER_SQ_TEST_WRS - 2);
	KUNIT_EXPECT_EQ(test, atomic_read(&f->conn->sq_free),
			8 - (ISER_SQ_TEST_WRS - 1));
	KUNIT_EXPECT_EQ(test, f->wr[ISER_SQ_TEST_WRS - 2].sq_slots, 0);
}

/* Post the first WR of a chain, as if ib_post_send() failed at the second. */
static void iser_sq_partial_post(struct kunit *test, struct iser_sq_fixture *f)
{
	int posted = -1;

	iser_sq_link(f, ISER_SQ_TEST_WRS);
	atomic_set(&f->conn->sq_free, 8);
	f->fail_at = 1;
	KUNIT_EXPECT_EQ(test, isert_post_send(f->conn, &f->wr[0],
					      ISER_SQ_TEST_WRS, &posted),
			-ENOMEM);
	KUNIT_EXPECT_EQ(test, posted, 1);

	/* Then post the chain's last WR, the SEND, on its own */
	f->first = &f->wr[ISER_SQ_TEST_WRS - 1];
	f->first->send_wr.wr.next = NULL;
}

static void iser_sq_after_partial_test(struct kunit *test)
{
	struct iser_sq_fixture *f = test->priv;
	struct isert_wr *send = &f->wr[ISER_SQ_TEST_WRS - 1];

	iser_sq_partial_post(test, f);
	f->fail_at = -1;
	KUNIT_EXPECT_EQ(test, isert_post_send_after_partial(f->conn, send, 1),
			0);
	KUNIT_EXPECT_EQ(test, f->post_calls, 2U);
	/* Nothing more is reserved, and the SEND returns the posted WR's slot */
	KUNIT_EXPECT_EQ(test, atomic_read(&f->conn->sq_free), 8 - 2);
	KUNIT_EXPECT_EQ(test, send->sq_slots, 1 + 1);
	KUNIT_EXPECT_FALSE(test, test_bit(ISERT_SQ_SLOTS_LOST,
					  &f->conn->flags));

	isert_sq_complete(send);
	KUNIT_EXPECT_EQ(test, atomic_read(&f->conn->sq_free), 8);
}

static void iser_sq_after_partial_fail_test(struct kunit *test)
{
	struct iser_sq_fixture *f = test->priv;
	struct isert_wr *send = &f->wr[ISER_SQ_TEST_WRS - 1];

	iser_sq_partial_post(test, f);
	f->fail_at = ISER_SQ_TEST_WRS - 1;
	KUNIT_EXPECT_EQ(test, isert_post_send_after_partial(f->conn, send, 1),
			-ENOMEM);
	/* The kept slots stay taken, and the loss is recorded */
	KUNIT_EXPECT_EQ(test, atomic_read(&f->conn->sq_free), 8 - 2);
	KUNIT_EXPECT_EQ(test, send->sq_slots, 0);
	KUNIT_EXPECT_TRUE(test, test_bit(ISERT_SQ_SLOTS_LOST,
					 &f->conn->flags));
}

static struct kunit_case iser_sq_test_cases[] = {
	KUNIT_CASE(iser_sq_reserve_test),
	KUNIT_CASE(iser_sq_complete_test),
	KUNIT_CASE(iser_sq_post_whole_test),
	KUNIT_CASE(iser_sq_post_full_test),
	KUNIT_CASE(iser_sq_post_partial_test),
	KUNIT_CASE(iser_sq_post_none_test),
	KUNIT_CASE(iser_sq_post_bad_wr_outside_test),
	KUNIT_CASE(iser_sq_after_partial_test),
	KUNIT_CASE(iser_sq_after_partial_fail_test),
	{}
};

scst_kunit_suite(iser_sq_suite, "ISER", "-sq",
		 .init = iser_sq_test_init,
		 .test_cases = iser_sq_test_cases,
);
