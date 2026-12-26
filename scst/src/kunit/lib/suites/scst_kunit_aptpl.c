// SPDX-License-Identifier: GPL-2.0-only
#include <linux/file.h>
#include <linux/shmem_fs.h>
#include "../../scst_kunit.h"
#include "scst.h"
#include "../../../scst_priv.h"
#include "../../../scst_pres.h"
#include "../../../scst_pres_test.h"
#include "../../../scst_sysfs_test.h"

struct aptpl_fixture {
	struct scst_device dev;
	struct scst_tgt tgt;
	struct scst_session sess;
	struct scst_tgt_dev td;
	struct scst_cmd cmd;
	u8 tid[TID_COMMON_SIZE];
	struct file *primary;
	struct file *backup;
	int removals;
	bool write_failed;
};

static int aptpl_init(struct kunit *test)
{
	struct aptpl_fixture *f = kunit_kzalloc(test, sizeof(*f), GFP_KERNEL);

	if (!f)
		return -ENOMEM;
	scst_pr_init(&f->dev);
	spin_lock_init(&f->dev.dev_lock);
	INIT_LIST_HEAD(&f->dev.dev_tgt_dev_list);
	f->dev.virt_name = "aptpl-test";
	f->tgt.rel_tgt_id = 1;
	f->sess.tgt = &f->tgt;
	f->sess.transport_id = f->tid;
	f->td.sess = &f->sess;
	f->td.dev = &f->dev;
	list_add(&f->td.dev_tgt_dev_list_entry, &f->dev.dev_tgt_dev_list);
	f->cmd.dev = &f->dev;
	f->cmd.tgt_dev = &f->td;
	f->cmd.sess = &f->sess;
	f->cmd.tgt = &f->tgt;
	f->cmd.cdb = f->cmd.cdb_buf;
	test->priv = f;
	return 0;
}

/* The KUnit suite exit callback requires a mutable test parameter. */
/* cppcheck-suppress constParameterCallback symbolName=test */
static void aptpl_exit(struct kunit *test)
{
	struct aptpl_fixture *f = test->priv;

	if (!f)
		return;
	if (f->primary)
		fput(f->primary);
	if (f->backup)
		fput(f->backup);
	scst_pr_clear_dev(&f->dev);
}

static ssize_t aptpl_store(struct aptpl_fixture *f, const char *value)
{
	struct kobj_attribute *attr = &dev_force_pr_aptpl_attr;

	return attr->store(&f->dev.dev_kobj, attr, value, strlen(value));
}

static bool aptpl_report_active(struct aptpl_fixture *f)
{
	u8 caps[8] = {};

	f->cmd.bufflen = sizeof(caps);
	mutex_lock(&f->dev.dev_pr_mutex);
	scst_pr_report_caps(&f->cmd, caps, sizeof(caps));
	mutex_unlock(&f->dev.dev_pr_mutex);
	return caps[3] & 1;
}

static void aptpl_register(struct aptpl_fixture *f, u64 key, u64 new_key, bool aptpl)
{
	u8 params[24] = {};

	put_unaligned_be64(key, params);
	put_unaligned_be64(new_key, params + 8);
	params[20] = aptpl;
	mutex_lock(&f->dev.dev_pr_mutex);
	scst_pr_register(&f->cmd, params, sizeof(params));
	mutex_unlock(&f->dev.dev_pr_mutex);
}

static void aptpl_policy(struct kunit *test)
{
	struct aptpl_fixture *f = test->priv;
	struct kobj_attribute *attr = &dev_force_pr_aptpl_attr;
	char *buf = kunit_kzalloc(test, PAGE_SIZE, GFP_KERNEL);

	KUNIT_ASSERT_NOT_NULL(test, buf);
	KUNIT_ASSERT_GT(test, attr->show(&f->dev.dev_kobj, attr, buf), 0);
	KUNIT_EXPECT_STREQ(test, buf, "0\n");
	KUNIT_ASSERT_EQ(test, aptpl_store(f, "1\n"), 2);
	KUNIT_EXPECT_EQ(test, aptpl_store(f, "2"), -EINVAL);
	KUNIT_ASSERT_GT(test, attr->show(&f->dev.dev_kobj, attr, buf), 0);
	KUNIT_EXPECT_STREQ(test, buf, "1\n[key]\n");
	KUNIT_EXPECT_FALSE(test, aptpl_report_active(f));

	aptpl_register(f, 0, 1, false);
	KUNIT_ASSERT_NOT_NULL(test, f->td.registrant);
	KUNIT_EXPECT_TRUE(test, aptpl_report_active(f));
	KUNIT_ASSERT_EQ(test, aptpl_store(f, "0"), 1);
	KUNIT_EXPECT_TRUE(test, aptpl_report_active(f));
	aptpl_register(f, 1, 2, false);
	KUNIT_EXPECT_FALSE(test, aptpl_report_active(f));
	aptpl_register(f, 2, 3, true);
	KUNIT_EXPECT_TRUE(test, aptpl_report_active(f));
	KUNIT_EXPECT_EQ(test, f->cmd.status, SAM_STAT_GOOD);
}

static void aptpl_register_and_ignore(struct kunit *test)
{
	struct aptpl_fixture *f = test->priv;
	u8 params[24] = {};

	KUNIT_ASSERT_EQ(test, aptpl_store(f, "1"), 1);
	put_unaligned_be64(1, params + 8);
	mutex_lock(&f->dev.dev_pr_mutex);
	scst_pr_register_and_ignore(&f->cmd, params, sizeof(params));
	mutex_unlock(&f->dev.dev_pr_mutex);
	KUNIT_ASSERT_NOT_NULL(test, f->td.registrant);
	KUNIT_EXPECT_TRUE(test, aptpl_report_active(f));

	aptpl_register(f, 1, 0, false);
	KUNIT_EXPECT_TRUE(test, list_empty(&f->dev.dev_registrants_list));
}

static void aptpl_register_and_move(struct kunit *test)
{
	struct aptpl_fixture *f = test->priv;
	u8 params[24 + TID_COMMON_SIZE] = {};

	aptpl_register(f, 0, 1, false);
	KUNIT_ASSERT_NOT_NULL(test, f->td.registrant);
	KUNIT_ASSERT_EQ(test, aptpl_store(f, "1"), 1);
	KUNIT_EXPECT_FALSE(test, aptpl_report_active(f));

	put_unaligned_be64(1, params);
	put_unaligned_be64(2, params + 8);
	params[17] = 2; /* UNREG, APTPL clear */
	put_unaligned_be16(1, params + 18);
	put_unaligned_be32(TID_COMMON_SIZE, params + 20);
	params[24 + 8] = 1; /* A different FC port name */
	mutex_lock(&f->dev.dev_pr_mutex);
	scst_pr_set_holder(&f->dev, f->td.registrant, SCOPE_LU, TYPE_WRITE_EXCLUSIVE);
	scst_pr_register_and_move(&f->cmd, params, sizeof(params));
	mutex_unlock(&f->dev.dev_pr_mutex);
	KUNIT_EXPECT_EQ(test, f->cmd.status, SAM_STAT_GOOD);
	KUNIT_EXPECT_NULL(test, f->td.registrant);
	KUNIT_ASSERT_NOT_NULL(test, f->dev.pr_holder);
	KUNIT_EXPECT_EQ(test, be64_to_cpu(f->dev.pr_holder->key), 2ULL);
	KUNIT_EXPECT_TRUE(test, aptpl_report_active(f));
}

static void aptpl_unregister_all_ports(struct kunit *test)
{
	struct aptpl_fixture *f = test->priv;
	struct scst_dev_registrant *remote;
	u8 params[24] = { [20] = BIT(2) };

	KUNIT_ASSERT_EQ(test, aptpl_store(f, "1"), 1);
	aptpl_register(f, 0, 1, false);
	KUNIT_ASSERT_NOT_NULL(test, f->td.registrant);

	/* Port 2 has a registration but no local target or session. */
	mutex_lock(&f->dev.dev_pr_mutex);
	remote = scst_pr_add_registrant(&f->dev, f->tid, 2, cpu_to_be64(1), false);
	scst_pr_set_holder(&f->dev, NULL, SCOPE_LU, TYPE_EXCLUSIVE_ACCESS_ALL_REG);
	mutex_unlock(&f->dev.dev_pr_mutex);
	KUNIT_ASSERT_NOT_NULL(test, remote);

	put_unaligned_be64(1, params);
	mutex_lock(&f->dev.dev_pr_mutex);
	scst_pr_register(&f->cmd, params, sizeof(params));
	mutex_unlock(&f->dev.dev_pr_mutex);

	KUNIT_EXPECT_EQ(test, f->cmd.status, SAM_STAT_GOOD);
	KUNIT_EXPECT_TRUE(test, aptpl_report_active(f));
	KUNIT_EXPECT_NULL(test, f->td.registrant);
	KUNIT_EXPECT_TRUE(test, list_empty(&f->dev.dev_registrants_list));
	KUNIT_EXPECT_FALSE(test, f->dev.pr_is_set);
}

static void aptpl_unregister_other_initiator(struct kunit *test)
{
	struct aptpl_fixture *f = test->priv;
	const u8 tid[TID_COMMON_SIZE] = { [8] = 1 };
	struct scst_dev_registrant *other, *remote;
	u8 params[24] = { [20] = BIT(2) };

	KUNIT_ASSERT_EQ(test, aptpl_store(f, "1"), 1);
	aptpl_register(f, 0, 1, false);
	KUNIT_ASSERT_NOT_NULL(test, f->td.registrant);

	/* Another initiator can share the key and the remote target port. */
	mutex_lock(&f->dev.dev_pr_mutex);
	remote = scst_pr_add_registrant(&f->dev, f->tid, 2, cpu_to_be64(1), false);
	other = scst_pr_add_registrant(&f->dev, tid, 2, cpu_to_be64(1), false);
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

static int aptpl_deny_unlink(const char *name)
{
	struct aptpl_fixture *f = kunit_get_current_test()->priv;

	f->removals++;
	if (!strcmp(name, "backup") && !f->backup)
		return -ENOENT;
	return -EACCES;
}

static struct file *aptpl_open(const char *name, int flags, umode_t mode)
{
	struct aptpl_fixture *f = kunit_get_current_test()->priv;
	struct file **slot = !strcmp(name, "primary") ? &f->primary : &f->backup;
	struct file *file;

	if (!*slot || (flags & O_TRUNC)) {
		/* Start with an existing file for the first backup operation. */
		file = shmem_file_setup(name, (flags & O_TRUNC) ? 0 : 1, (vma_flags_t){});
		if (IS_ERR(file))
			return file;
		if (*slot)
			fput(*slot);
		*slot = file;
	}
	return get_file(*slot);
}

static int aptpl_setup_files(struct kunit *test, struct scst_device *dev)
{
	kunit_activate_static_stub(test, scst_filp_open, aptpl_open);
	kunit_activate_static_stub(test, scst_remove_file, aptpl_deny_unlink);
	dev->pr_file_name = kstrdup("primary", GFP_KERNEL);
	dev->pr_file_name1 = kstrdup("backup", GFP_KERNEL);
	return dev->pr_file_name && dev->pr_file_name1 ? 0 : -ENOMEM;
}

static void aptpl_unlink_denied(struct kunit *test)
{
	struct aptpl_fixture *f = test->priv;
	struct scst_dev_registrant *remote;
	struct scst_device *dev = &f->dev;
	u8 params[24] = { [20] = BIT(2) | BIT(0) };
	int i, res;

	KUNIT_ASSERT_EQ(test, aptpl_setup_files(test, dev), 0);

	aptpl_register(f, 0, 1, true);
	KUNIT_ASSERT_NOT_NULL(test, f->td.registrant);
	mutex_lock(&dev->dev_pr_mutex);
	remote = scst_pr_add_registrant(dev, f->tid, 2, cpu_to_be64(1), false);
	mutex_unlock(&dev->dev_pr_mutex);
	KUNIT_ASSERT_NOT_NULL(test, remote);

	mutex_lock(&dev->dev_pr_mutex);
	scst_pr_set_holder(dev, f->td.registrant, SCOPE_LU, TYPE_EXCLUSIVE_ACCESS);
	/* Save twice to leave the reservation in both copies. */
	scst_pr_sync_device_file(dev);
	scst_pr_sync_device_file(dev);
	res = scst_pr_init_dev(dev);
	mutex_unlock(&dev->dev_pr_mutex);
	KUNIT_ASSERT_EQ(test, res, 0);
	KUNIT_ASSERT_TRUE(test, dev->pr_is_set);
	KUNIT_ASSERT_NOT_NULL(test, dev->pr_holder);
	KUNIT_ASSERT_EQ(test, list_count_nodes(&dev->dev_registrants_list), 2U);

	put_unaligned_be64(1, params);
	mutex_lock(&dev->dev_pr_mutex);
	scst_pr_register(&f->cmd, params, sizeof(params));
	scst_pr_sync_device_file(dev);
	mutex_unlock(&dev->dev_pr_mutex);
	KUNIT_EXPECT_EQ(test, f->cmd.status, SAM_STAT_GOOD);
	KUNIT_EXPECT_EQ(test, f->removals, 2);

	/* Load each file independently so fallback cannot hide an invalid copy. */
	for (i = 0; i < 2; i++) {
		char *backup = dev->pr_file_name1;

		mutex_lock(&dev->dev_pr_mutex);
		dev->pr_file_name1 = dev->pr_file_name;
		res = scst_pr_init_dev(dev);
		dev->pr_file_name = backup;
		mutex_unlock(&dev->dev_pr_mutex);
		KUNIT_EXPECT_EQ(test, res, 0);
		KUNIT_EXPECT_FALSE(test, dev->pr_is_set);
		KUNIT_EXPECT_NULL(test, dev->pr_holder);
		KUNIT_EXPECT_TRUE(test, list_empty(&dev->dev_registrants_list));
	}
}

static int aptpl_fail_first_header(struct file *file)
{
	struct kunit *test = kunit_get_current_test();
	struct aptpl_fixture *f = test->priv;

	KUNIT_EXPECT_PTR_EQ(test, file, f->primary);
	KUNIT_EXPECT_GT(test, i_size_read(file_inode(file)), 20LL);
	f->write_failed = true;
	kunit_deactivate_static_stub(test, scst_pr_write_empty_header);
	return -EIO;
}

static void aptpl_clear_single_copy(struct kunit *test)
{
	struct aptpl_fixture *f = test->priv;
	struct scst_device *dev = &f->dev;
	u8 params[24] = {};
	int res;

	KUNIT_ASSERT_EQ(test, aptpl_setup_files(test, dev), 0);
	aptpl_register(f, 0, 1, true);
	KUNIT_ASSERT_NOT_NULL(test, f->td.registrant);
	mutex_lock(&dev->dev_pr_mutex);
	scst_pr_sync_device_file(dev);
	mutex_unlock(&dev->dev_pr_mutex);
	KUNIT_ASSERT_NOT_NULL(test, f->primary);
	/* Only the primary exists after a first REGISTER on a fresh device. */
	if (f->backup) {
		fput(f->backup);
		f->backup = NULL;
	}

	kunit_activate_static_stub(test, scst_pr_write_empty_header, aptpl_fail_first_header);
	put_unaligned_be64(1, params);
	mutex_lock(&dev->dev_pr_mutex);
	scst_pr_clear(&f->cmd, params, sizeof(params));
	scst_pr_sync_device_file(dev);
	res = scst_pr_init_dev(dev);
	mutex_unlock(&dev->dev_pr_mutex);
	KUNIT_EXPECT_EQ(test, f->cmd.status, SAM_STAT_GOOD);
	KUNIT_EXPECT_TRUE(test, f->write_failed);
	KUNIT_EXPECT_NULL(test, f->backup);
	KUNIT_EXPECT_EQ(test, res, 0);
	KUNIT_EXPECT_FALSE(test, aptpl_report_active(f));
	KUNIT_EXPECT_FALSE(test, dev->pr_is_set);
	KUNIT_EXPECT_TRUE(test, list_empty(&dev->dev_registrants_list));
}

static void aptpl_short_active_header(struct kunit *test)
{
	struct aptpl_fixture *f = test->priv;
	struct scst_device *dev = &f->dev;
	struct file *file;
	u8 header[20];
	loff_t pos = 0;
	int res;

	KUNIT_ASSERT_EQ(test, aptpl_setup_files(test, dev), 0);
	aptpl_register(f, 0, 1, true);
	KUNIT_ASSERT_NOT_NULL(test, f->td.registrant);
	mutex_lock(&dev->dev_pr_mutex);
	scst_pr_set_holder(dev, f->td.registrant, SCOPE_LU, TYPE_EXCLUSIVE_ACCESS);
	scst_pr_sync_device_file(dev);
	scst_pr_sync_device_file(dev);
	mutex_unlock(&dev->dev_pr_mutex);
	KUNIT_ASSERT_NOT_NULL(test, f->backup);
	KUNIT_ASSERT_EQ(test, kernel_read(f->backup, header, sizeof(header), &pos),
			sizeof(header));
	file = aptpl_open("primary", O_TRUNC, 0);
	KUNIT_ASSERT_NOT_ERR_OR_NULL(test, file);
	pos = 0;
	res = kernel_write(file, header, sizeof(header), &pos);
	fput(file);
	KUNIT_ASSERT_EQ(test, res, sizeof(header));

	/* A header with a missing holder must fall back to the full copy. */
	mutex_lock(&dev->dev_pr_mutex);
	res = scst_pr_init_dev(dev);
	mutex_unlock(&dev->dev_pr_mutex);
	KUNIT_EXPECT_EQ(test, res, 0);
	KUNIT_EXPECT_TRUE(test, dev->pr_is_set);
	KUNIT_EXPECT_NOT_NULL(test, dev->pr_holder);
	KUNIT_EXPECT_PTR_EQ(test, f->td.registrant, dev->pr_holder);
}

static void aptpl_rejected_updates(struct kunit *test)
{
	struct aptpl_fixture *f = test->priv;
	static const char state[] = "version 1\n";
	int ret;

	aptpl_register(f, 0, 1, false);
	KUNIT_ASSERT_NOT_NULL(test, f->td.registrant);
	KUNIT_ASSERT_EQ(test, aptpl_store(f, "1"), 1);
	aptpl_register(f, 2, 3, false);
	KUNIT_EXPECT_EQ(test, f->cmd.status, SAM_STAT_RESERVATION_CONFLICT);
	KUNIT_EXPECT_FALSE(test, aptpl_report_active(f));

	mutex_lock(&scst_mutex);
	ret = scst_pr_state_store(&f->dev, state, strlen(state));
	mutex_unlock(&scst_mutex);
	KUNIT_EXPECT_EQ(test, ret, -EOPNOTSUPP);
	KUNIT_ASSERT_NOT_NULL(test, f->td.registrant);
	KUNIT_EXPECT_EQ(test, be64_to_cpu(f->td.registrant->key), 1ULL);
}

static struct kunit_case aptpl_cases[] = {
	KUNIT_CASE(aptpl_policy),
	KUNIT_CASE(aptpl_register_and_ignore),
	KUNIT_CASE(aptpl_register_and_move),
	KUNIT_CASE(aptpl_unregister_all_ports),
	KUNIT_CASE(aptpl_unregister_other_initiator),
	KUNIT_CASE(aptpl_unlink_denied),
	KUNIT_CASE(aptpl_clear_single_copy),
	KUNIT_CASE(aptpl_short_active_header),
	KUNIT_CASE(aptpl_rejected_updates),
	{}
};

scst_kunit_suite(aptpl_suite, "LIB", "-aptpl",
		 .init = aptpl_init,
		 .exit = aptpl_exit,
		 .test_cases = aptpl_cases,
);
