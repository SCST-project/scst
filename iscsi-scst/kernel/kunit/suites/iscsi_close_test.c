// SPDX-License-Identifier: GPL-2.0-only
#include <linux/jiffies.h>
#ifdef INSIDE_KERNEL_TREE
#include "../../../kunit/scst_kunit.h"
#else
#include "../../../../scst/src/kunit/scst_kunit.h"
#endif
#include "../../iscsi_trace_flag.h"
#include "../../iscsi.h"
#include "../../nthread_test.h"

static void iscsi_shutdown_grace_period(struct kunit *test)
{
	static const unsigned long starts[] = { 10000UL * HZ, ULONG_MAX - 5UL * HZ };
	unsigned int i, deleting;

	for (i = 0; i < ARRAY_SIZE(starts); i++) {
		for (deleting = 0; deleting <= 1; deleting++) {
			unsigned long grace = deleting ? 10UL * HZ : 125UL * HZ;
			unsigned long started = starts[i];
			bool expired;

			/* A close starts a relative deadline, independent of uptime. */
			expired = iscsi_shutdown_timed_out(deleting, started, started);
			KUNIT_EXPECT_FALSE(test, expired);
			expired = iscsi_shutdown_timed_out(deleting, started, started + grace - 1);
			KUNIT_EXPECT_FALSE(test, expired);
			expired = iscsi_shutdown_timed_out(deleting, started, started + grace);
			KUNIT_EXPECT_FALSE(test, expired);
			expired = iscsi_shutdown_timed_out(deleting, started, started + grace + 1);
			KUNIT_EXPECT_TRUE(test, expired);
		}
	}
}

struct iscsi_close_fixture {
	struct iscsi_conn conn;
	struct iscsit_transport transport;
	struct iscsi_cmnd req;
	struct iscsi_cmnd r2t;
	unsigned int req_frees;
	unsigned int r2t_frees;
};

static void iscsi_close_free_cmd(struct iscsi_cmnd *cmnd)
{
	struct kunit *test = kunit_get_current_test();
	struct iscsi_close_fixture *f = test->priv;

	if (cmnd == &f->req) {
		f->req_frees++;
	} else if (cmnd == &f->r2t) {
		f->r2t_frees++;
	} else {
		KUNIT_FAIL(test, "Unexpected command %p", cmnd);
		return;
	}
	KUNIT_EXPECT_EQ(test, atomic_read(&cmnd->ref_cnt), 0);
}

static void iscsi_close_preserves_r2t_reference(struct kunit *test)
{
	struct iscsi_close_fixture *f;
	struct iscsi_cmnd *req, *r2t;
	struct iscsi_conn *conn;

	f = kunit_kzalloc(test, sizeof(*f), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, f);
	test->priv = f;
	conn = &f->conn;
	req = &f->req;
	r2t = &f->r2t;
	f->transport.iscsit_free_cmd = iscsi_close_free_cmd;
	conn->transport = &f->transport;
	spin_lock_init(&conn->cmd_list_lock);
	spin_lock_init(&conn->write_list_lock);
	INIT_LIST_HEAD(&conn->cmd_list);
	INIT_LIST_HEAD(&conn->write_list);
#ifdef CONFIG_SCST_EXTRACHECKS
	conn->rd_task = current;
#endif
	iscsi_cmnd_init(conn, req, NULL);
	req->r2t_len_to_receive = 1;
	iscsi_cmnd_init(conn, r2t, req);
	list_add_tail(&r2t->rsp_cmd_list_entry, &req->rsp_cmd_list);
	cmnd_get(req);
	r2t->write_processing_started = 1;

	req_cmnd_release_force(req);
	KUNIT_ASSERT_EQ(test, atomic_read(&req->ref_cnt), 1);

	/* conn_abort() holds its own reference while failing the WRITE. */
	cmnd_get(req);
	iscsi_fail_data_waiting_cmnd(req);
	KUNIT_ASSERT_EQ(test, atomic_read(&req->ref_cnt), 2);
	cmnd_put(req);

	KUNIT_EXPECT_EQ(test, f->req_frees, 0U);
	KUNIT_EXPECT_EQ(test, f->r2t_frees, 0U);
	rsp_cmnd_release(r2t);
	KUNIT_EXPECT_EQ(test, f->req_frees, 1U);
	KUNIT_EXPECT_EQ(test, f->r2t_frees, 1U);
	KUNIT_EXPECT_TRUE(test, list_empty(&conn->cmd_list));
	KUNIT_EXPECT_EQ(test, atomic_read(&conn->conn_ref_cnt), 0);
}

static struct kunit_case iscsi_close_cases[] = {
	KUNIT_CASE(iscsi_shutdown_grace_period),
	KUNIT_CASE(iscsi_close_preserves_r2t_reference),
	{}
};

scst_kunit_suite(iscsi_close_suite, "ISCSI", "-close",
		 .test_cases = iscsi_close_cases,
);
