// SPDX-License-Identifier: GPL-2.0-only
#include "../../scst_kunit.h"

#ifdef INSIDE_KERNEL_TREE
#include <scst/scst.h>
#else
#include "scst.h"
#endif
#include "../../../scst_priv.h"
#include "../../../scst_pres.h"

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

static struct kunit_case pr_state_cases[] = {
	KUNIT_CASE(pr_state_exact_fit),
	KUNIT_CASE(pr_state_page_overflow),
	KUNIT_CASE(pr_state_long_iscsi_tid),
	{}
};

scst_kunit_suite(pr_state_suite, "LIB", "-pr-state",
		 .init = pr_state_init,
		 .exit = pr_state_exit,
		 .test_cases = pr_state_cases,
);
