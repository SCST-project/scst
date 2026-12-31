// SPDX-License-Identifier: GPL-2.0-only
#include "../../scst_kunit.h"

#ifdef INSIDE_KERNEL_TREE
#include <scst/scst.h>
#else
#include "scst.h"
#endif
#include "../../../scst_priv.h"
#include "../../../scst_dlm.h"
#include "../../../scst_pres.h"
#include "../../../scst_pres_test.h"

static int pr_state_init(struct kunit *test)
{
	struct scst_device *dev = kunit_kzalloc(test, sizeof(*dev), GFP_KERNEL);

	if (!dev)
		return -ENOMEM;
	scst_pr_init(dev);
	INIT_LIST_HEAD(&dev->dev_tgt_dev_list);
	spin_lock_init(&dev->dev_lock);
	dev->virt_name = "pr-state-test";
	test->priv = dev;
	return 0;
}

/* KUnit requires a mutable test pointer for the suite exit callback. */
/* cppcheck-suppress constParameterCallback symbolName=test */
static void pr_state_exit(struct kunit *test)
{
	if (test->priv)
		scst_pr_clear_dev(test->priv);
}

static struct scst_dev_registrant *pr_state_register(struct scst_device *dev, const u8 *tid,
						     u64 key)
{
	struct scst_dev_registrant *reg;

	mutex_lock(&dev->dev_pr_mutex);
	reg = scst_pr_add_registrant(dev, tid, 100, cpu_to_be64(key), false);
	mutex_unlock(&dev->dev_pr_mutex);
	return reg;
}

static ssize_t pr_state_show(struct scst_device *dev, char *buf, size_t size)
{
	ssize_t ret;

	mutex_lock(&dev->dev_pr_mutex);
	ret = scst_pr_state_show(dev, buf, size);
	mutex_unlock(&dev->dev_pr_mutex);
	return ret;
}

static const char pr_state_expected[] =
	"version 1\ngeneration 1\nreservation 01 00\n"
	"registrant 100 0000000000000001 1 24 0000000000000000ab000000000000000000000000000000\n";

static void pr_state_exact_fit(struct kunit *test)
{
	struct scst_device *dev = test->priv;
	const u8 tid[TID_COMMON_SIZE] = { [8] = 0xab };
	struct scst_dev_registrant *reg;
	char buf[sizeof(pr_state_expected)];
	size_t size;

	reg = pr_state_register(dev, tid, 1);
	KUNIT_ASSERT_NOT_NULL(test, reg);
	mutex_lock(&dev->dev_pr_mutex);
	dev->pr_generation = 1;
	scst_pr_set_holder(dev, reg, SCOPE_LU, TYPE_WRITE_EXCLUSIVE);
	mutex_unlock(&dev->dev_pr_mutex);

	/* Exercise every cut point, including the final newline and NUL. */
	for (size = 0; size < sizeof(buf); size++)
		KUNIT_ASSERT_EQ_MSG(test, pr_state_show(dev, buf, size), -EOVERFLOW,
				    "buffer size %zu", size);

	KUNIT_ASSERT_EQ(test, pr_state_show(dev, buf, sizeof(buf)), sizeof(buf) - 1);
	KUNIT_EXPECT_STREQ(test, buf, pr_state_expected);
}

static void pr_state_page_overflow(struct kunit *test)
{
	struct scst_device *dev = test->priv;
	char *buf = kunit_kmalloc(test, 4096, GFP_KERNEL);
	u8 tid[TID_COMMON_SIZE] = {};
	ssize_t len;
	int i;

	KUNIT_ASSERT_NOT_NULL(test, buf);
	/* With three-digit port IDs, 47 FC records fit in 4 KiB but 48 do not. */
	for (i = 1; i <= 47; i++) {
		tid[15] = i;
		KUNIT_ASSERT_NOT_NULL(test, pr_state_register(dev, tid, i));
	}
	len = pr_state_show(dev, buf, 4096);
	KUNIT_ASSERT_GT(test, len, 0);
	tid[15] = 48;
	KUNIT_ASSERT_NOT_NULL(test, pr_state_register(dev, tid, 48));
	KUNIT_EXPECT_EQ(test, pr_state_show(dev, buf, 4096), -EOVERFLOW);
	/* Even a valid prefix ending exactly after a record is incomplete. */
	KUNIT_EXPECT_EQ(test, pr_state_show(dev, buf, len + 1), -EOVERFLOW);
}

static void pr_state_long_iscsi_tid(struct kunit *test)
{
	static const char prefix[] =
		"version 1\ngeneration 0\nregistrant 100 0000000000000001 0 228 ";
	struct scst_device *dev = test->priv;
	u8 tid[228] = { SCSI_TRANSPORTID_PROTOCOLID_ISCSI };
	char buf[600];
	ssize_t len;

	put_unaligned_be16(sizeof(tid) - 4, tid + 2);
	memset(tid + 4, 'a', sizeof(tid) - 5);
	KUNIT_ASSERT_NOT_NULL(test, pr_state_register(dev, tid, 1));
	len = pr_state_show(dev, buf, sizeof(buf));
	/* The newline takes the place of the prefix string's NUL. */
	KUNIT_ASSERT_EQ(test, len, sizeof(prefix) + 2 * sizeof(tid));
	KUNIT_EXPECT_MEMEQ(test, buf, prefix, sizeof(prefix) - 1);
	KUNIT_EXPECT_EQ(test, pr_state_show(dev, buf, len), -EOVERFLOW);
	KUNIT_EXPECT_EQ(test, pr_state_show(dev, buf, len + 1), len);
	KUNIT_EXPECT_EQ(test, buf[len - 1], '\n');
	KUNIT_EXPECT_EQ(test, buf[len], '\0');
}

static int pr_state_store(struct scst_device *dev, const char *state)
{
	int ret;

	mutex_lock(&scst_mutex);
	ret = scst_pr_state_store(dev, state, strlen(state));
	mutex_unlock(&scst_mutex);
	return ret;
}

#define PR_STATE_FC_TID "0000000000000000ab000000000000000000000000000000"

static const char pr_state_original[] =
	"version 1\ngeneration 17\nreservation 01 00\n"
	"registrant 100 0000000000000001 1 24 " PR_STATE_FC_TID "\n";

static void pr_state_replace(struct kunit *test)
{
	static const char replacement[] =
		"version 1\ngeneration 4294967295\nreservation 03 00\n"
		"registrant 100 0000000000000002 0 24 " PR_STATE_FC_TID "\n"
		"registrant 101 0000000000000002 1 24 " PR_STATE_FC_TID "\n";
	static const char empty[] = "version 1\ngeneration 0\n";
	struct scst_device *dev = test->priv;
	char buf[sizeof(replacement)];

	KUNIT_ASSERT_EQ(test, pr_state_store(dev, pr_state_original), 0);
	/* Reuse the old nexus with a new key and reserve through another port. */
	KUNIT_ASSERT_EQ(test, pr_state_store(dev, replacement), 0);
	KUNIT_ASSERT_EQ(test, pr_state_show(dev, buf, sizeof(buf)), sizeof(replacement) - 1);
	KUNIT_EXPECT_STREQ(test, buf, replacement);
	KUNIT_ASSERT_NOT_NULL(test, dev->pr_holder);
	KUNIT_EXPECT_EQ(test, dev->pr_holder->rel_tgt_id, 101);

	KUNIT_ASSERT_EQ(test, pr_state_store(dev, empty), 0);
	KUNIT_ASSERT_EQ(test, pr_state_show(dev, buf, sizeof(buf)), sizeof(empty) - 1);
	KUNIT_EXPECT_STREQ(test, buf, empty);
	KUNIT_EXPECT_NULL(test, dev->pr_holder);
	KUNIT_EXPECT_FALSE(test, dev->pr_is_set);
}

static void pr_state_local_port(struct kunit *test)
{
	const u8 tid[TID_COMMON_SIZE] = { SCSI_TRANSPORTID_PROTOCOLID_SAS, [4] = 1 };
	struct scst_device *dev = test->priv;
	struct scst_dev_registrant *reg;
	char before[160], after[160];
	ssize_t len;

	mutex_lock(&dev->dev_pr_mutex);
	reg = scst_pr_add_registrant(dev, tid, 0, cpu_to_be64(1), false);
	if (reg)
		scst_pr_set_holder(dev, reg, SCOPE_LU, TYPE_WRITE_EXCLUSIVE);
	mutex_unlock(&dev->dev_pr_mutex);
	KUNIT_ASSERT_NOT_NULL(test, reg);

	len = pr_state_show(dev, before, sizeof(before));
	KUNIT_ASSERT_GT(test, len, 0);
	KUNIT_ASSERT_EQ(test, pr_state_store(dev, before), 0);
	KUNIT_ASSERT_NOT_NULL(test, dev->pr_holder);
	KUNIT_EXPECT_EQ(test, dev->pr_holder->rel_tgt_id, 0);
	KUNIT_ASSERT_EQ(test, pr_state_show(dev, after, sizeof(after)), len);
	KUNIT_EXPECT_STREQ(test, after, before);
}

static void pr_state_inactive_holder(struct kunit *test)
{
	static const char state[] =
		"version 1\ngeneration 3\nreservation 08 00\n"
		"registrant 101 0000000000000002 1 24 " PR_STATE_FC_TID "\n";
	struct scst_device *dev = test->priv;

	KUNIT_ASSERT_EQ(test, pr_state_store(dev, pr_state_original), 0);
	/* Model a binary snapshot with only the registrant's holder flag set. */
	mutex_lock(&dev->dev_pr_mutex);
	dev->pr_is_set = 0;
	mutex_unlock(&dev->dev_pr_mutex);
	KUNIT_ASSERT_NOT_NULL(test, dev->pr_holder);

	KUNIT_ASSERT_EQ(test, pr_state_store(dev, state), 0);
	KUNIT_EXPECT_TRUE(test, dev->pr_is_set);
	KUNIT_EXPECT_NULL(test, dev->pr_holder);
}

static void pr_state_all_registrants(struct kunit *test)
{
	static const char state[] =
		"version 1\ngeneration 3\nreservation 07 00\n"
		"registrant 100 0000000000000001 1 24 " PR_STATE_FC_TID "\n"
		"registrant 100 0000000000000002 1 8 0500000461626300\n";
	struct scst_device *dev = test->priv;
	char buf[sizeof(state)];

	KUNIT_ASSERT_EQ(test, pr_state_store(dev, pr_state_original), 0);
	KUNIT_ASSERT_EQ(test, pr_state_store(dev, state), 0);
	KUNIT_ASSERT_EQ(test, pr_state_show(dev, buf, sizeof(buf)), sizeof(state) - 1);
	KUNIT_EXPECT_STREQ(test, buf, state);
	KUNIT_EXPECT_NULL(test, dev->pr_holder);
}

/* A valid first record makes errors in the next record exercise cleanup. */
#define PR_STATE_FIRST \
	"version 1\ngeneration 9\nreservation 03 00\n" \
	"registrant 100 0000000000000002 1 8 0500000461626300\n"

#if (defined(CONFIG_DLM) || defined(CONFIG_DLM_MODULE)) && !defined(CONFIG_SCST_NO_DLM)
static void pr_state_oversized_tid(struct kunit *test)
{
	u8 tid[232] = { 0x40 | SCSI_TRANSPORTID_PROTOCOLID_ISCSI };
	struct scst_device *dev = test->priv;
	struct scst_dev_registrant *holder;
	char buf[sizeof(pr_state_original)];
	char *state;

	/* The second record fits in a local snapshot but not in a DLM slot. */
	state = kunit_kmalloc(test, PAGE_SIZE, GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, state);
	put_unaligned_be16(sizeof(tid) - 4, tid + 2);
	memset(tid + 4, 'a', sizeof(tid) - 4 - sizeof(",i,0x1"));
	memcpy(tid + sizeof(tid) - sizeof(",i,0x1"), ",i,0x1", sizeof(",i,0x1"));
	KUNIT_ASSERT_EQ(test, pr_state_store(dev, PR_STATE_FIRST), 0);
	KUNIT_ASSERT_NOT_NULL(test, pr_state_register(dev, tid, 3));
	KUNIT_ASSERT_GT(test, pr_state_show(dev, state, PAGE_SIZE), 0);
	KUNIT_ASSERT_EQ(test, pr_state_store(dev, state), 0);

	KUNIT_ASSERT_EQ(test, pr_state_store(dev, pr_state_original), 0);
	holder = dev->pr_holder;
	KUNIT_ASSERT_NOT_NULL(test, holder);
	dev->pr_dlm = kzalloc_obj(*dev->pr_dlm);
	KUNIT_ASSERT_NOT_NULL(test, dev->pr_dlm);
	dev->pr_dlm->dev = dev;
	dev->cl_ops = &scst_dlm_cl_ops;
	dev->cl_ops->pr_init_reg(dev, holder);

	KUNIT_EXPECT_EQ(test, pr_state_store(dev, state), -E2BIG);
	KUNIT_ASSERT_PTR_EQ(test, dev->pr_holder, holder);
	KUNIT_ASSERT_EQ(test, pr_state_show(dev, buf, sizeof(buf)), sizeof(buf) - 1);
	KUNIT_EXPECT_STREQ(test, buf, pr_state_original);
}
#endif

static void pr_state_reject_invalid(struct kunit *test)
{
	static const char * const invalid[] = {
		"version 2\ngeneration 1\n",
		"version 1\n",
		"version 1\ngeneration 4294967296\n",
		"version 1\ngeneration 1\ngeneration 2\n",
		"version 1\ngeneration 1\nreservation 03 00\n"
		"registrant 100 1 0 8 0500000461626300\n",
		"version 1\ngeneration 1\nreservation 02 00\n"
		"registrant 100 1 1 8 0500000461626300\n",
		"version 1\ngeneration 1\nreservation 01 10\n"
		"registrant 100 1 1 8 0500000461626300\n",
		"version 1\ngeneration 1\nreservation 08 00\n",
		"version 1\ngeneration 1\nregistrant 100 1 1 8 0500000461626300\n",
		"version 1\ngeneration 1\nreservation 07 00\n"
		"registrant 100 1 0 8 0500000461626300\n",
		PR_STATE_FIRST "unknown\n",
		PR_STATE_FIRST "reservation 01 00\n",
		PR_STATE_FIRST "registrant 101 3 0\n",
		PR_STATE_FIRST "registrant 101 3 0 8 05000004616263\n",
		PR_STATE_FIRST "registrant 101 3 0 8 050000046162630g\n",
		PR_STATE_FIRST "registrant 101 3 0 8 050000046162630000\n",
		PR_STATE_FIRST "registrant 101 3 0 4 00000000\n",
		PR_STATE_FIRST "registrant 101 3 0 8 0500000861626300\n",
		PR_STATE_FIRST "registrant 101 3 0 8 0500000461626364\n",
		PR_STATE_FIRST "registrant 101 0 0 8 0500000461626300\n",
		PR_STATE_FIRST "registrant 65536 3 0 8 0500000461626300\n",
		PR_STATE_FIRST "registrant 101 3 2 8 0500000461626300\n",
		PR_STATE_FIRST "registrant 101 3 1 8 0500000461626300\n",
		/* Same target port and iSCSI name, with different case. */
		PR_STATE_FIRST "registrant 100 3 0 8 0500000441424300\n",
	};
	struct scst_device *dev = test->priv;
	struct scst_dev_registrant *holder;
	char buf[sizeof(pr_state_original)];
	unsigned int i;

	KUNIT_ASSERT_EQ(test, pr_state_store(dev, pr_state_original), 0);
	holder = dev->pr_holder;
	dev->pr_aptpl = 1;

	for (i = 0; i < ARRAY_SIZE(invalid); i++) {
		KUNIT_ASSERT_EQ_MSG(test, pr_state_store(dev, invalid[i]), -EINVAL,
				    "case %u", i);
		KUNIT_ASSERT_PTR_EQ(test, dev->pr_holder, holder);
		KUNIT_EXPECT_TRUE(test, dev->pr_aptpl);
		KUNIT_ASSERT_EQ(test, pr_state_show(dev, buf, sizeof(buf)), sizeof(buf) - 1);
		KUNIT_EXPECT_STREQ(test, buf, pr_state_original);
	}
}

static struct scst_dev_registrant *pr_state_alloc_fail(u32 tid_len, u16 rel_tgt_id,
						       __be64 key, gfp_t gfp_flags)
{
	return NULL;
}

static void pr_state_no_memory(struct kunit *test)
{
	struct scst_device *dev = test->priv;
	struct scst_dev_registrant *holder;
	char buf[sizeof(pr_state_original)];
	int ret;

	KUNIT_ASSERT_EQ(test, pr_state_store(dev, pr_state_original), 0);
	holder = dev->pr_holder;
	kunit_activate_static_stub(test, scst_pr_alloc_registrant, pr_state_alloc_fail);
	ret = pr_state_store(dev, PR_STATE_FIRST);
	kunit_deactivate_static_stub(test, scst_pr_alloc_registrant);

	KUNIT_EXPECT_EQ(test, ret, -ENOMEM);
	KUNIT_ASSERT_PTR_EQ(test, dev->pr_holder, holder);
	KUNIT_ASSERT_EQ(test, pr_state_show(dev, buf, sizeof(buf)), sizeof(buf) - 1);
	KUNIT_EXPECT_STREQ(test, buf, pr_state_original);
}

static struct kunit_case pr_state_cases[] = {
	KUNIT_CASE(pr_state_exact_fit),
	KUNIT_CASE(pr_state_page_overflow),
	KUNIT_CASE(pr_state_long_iscsi_tid),
	KUNIT_CASE(pr_state_replace),
	KUNIT_CASE(pr_state_local_port),
	KUNIT_CASE(pr_state_inactive_holder),
	KUNIT_CASE(pr_state_all_registrants),
#if (defined(CONFIG_DLM) || defined(CONFIG_DLM_MODULE)) && !defined(CONFIG_SCST_NO_DLM)
	KUNIT_CASE(pr_state_oversized_tid),
#endif
	KUNIT_CASE(pr_state_reject_invalid),
	KUNIT_CASE(pr_state_no_memory),
	{}
};

scst_kunit_suite(pr_state_suite, "LIB", "-pr-state",
		 .init = pr_state_init,
		 .exit = pr_state_exit,
		 .test_cases = pr_state_cases,
);
