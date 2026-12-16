// SPDX-License-Identifier: GPL-2.0-only
#include "../../../../../scst/src/kunit/scst_kunit.h"
#include "../../isert_dbg.h"
#include "../../iser.h"
#include "../../iser_datamover.h"
#include "../../isert_test.h"

struct iser_rd_fixture {
	struct iscsi_conn *conn;
	struct iscsi_cmnd *req;
	unsigned int force_releases;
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
	test->priv = f;
	kunit_activate_static_stub(test, isert_req_release_force,
				   iser_rd_release_force_stub);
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

static struct kunit_case iser_rd_test_cases[] = {
	KUNIT_CASE(iser_rd_release_once_test),
	KUNIT_CASE(iser_rd_released_test),
	{}
};

scst_kunit_suite(iser_rd_suite, "ISER", "-rd",
		 .init = iser_rd_test_init,
		 .test_cases = iser_rd_test_cases,
);
