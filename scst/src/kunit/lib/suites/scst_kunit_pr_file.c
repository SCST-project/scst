// SPDX-License-Identifier: GPL-2.0-only
#include <linux/file.h>
#include <linux/shmem_fs.h>
#include <linux/uio.h>

#include "../../scst_kunit.h"
#include "scst.h"
#include "../../../scst_priv.h"
#include "../../../scst_pres.h"
#include "../../../scst_lib_test.h"
#include "../../../scst_dlm.h"
#include "../../../scst_dlm_test.h"

struct pr_file_fixture {
	struct scst_device dev;
	struct file *primary;
	struct file *backup;
	struct file *truncated_primary;
	int switch_error;
	unsigned int load_attempts;
	loff_t extra_bytes;
	int primary_error;
	bool primary_exists;
	int backup_error;
	unsigned int primary_writes;
	unsigned int backup_writes;
	unsigned int backup_reads;
	const struct file_operations *backup_ops;
};

static loff_t pr_file_size(const char *name)
{
	struct pr_file_fixture *f = kunit_get_current_test()->priv;
	loff_t size;

	if (f->switch_error && !strcmp(name, "/new"))
		return f->switch_error;
	if (name == f->dev.pr_file_name) {
		size = i_size_read(file_inode(f->primary)) + f->extra_bytes;
		if (f->primary_exists)
			return size;
	} else {
		size = i_size_read(file_inode(f->backup));
	}
	return size ? size : -ENOENT;
}

static struct file *pr_file_open(const char *name, int flags, umode_t mode)
{
	struct pr_file_fixture *f = kunit_get_current_test()->priv;

	/* The mode check opens the new primary before swapping the paths. */
	if (strcmp(name, f->dev.pr_file_name1)) {
		if (flags & O_TRUNC) {
			f->primary_writes++;
			if (f->primary_error)
				return ERR_PTR(f->primary_error);
			if (f->truncated_primary) {
				fput(f->primary);
				f->primary = f->truncated_primary;
				f->truncated_primary = NULL;
				f->primary_exists = true;
			}
		}
		return get_file(f->primary);
	}
	if (flags & O_TRUNC) {
		f->backup_writes++;
		if (f->backup_error)
			return ERR_PTR(f->backup_error);
	} else if ((flags & O_ACCMODE) == O_RDONLY) {
		f->backup_reads++;
	}
	return get_file(f->backup);
}

/* The lookup stub must match the output argument of scst_kern_path(). */
/* cppcheck-suppress constParameterCallback symbolName=path */
static int pr_file_lookup(const char *name, unsigned int flags, struct path *path)
{
	const struct pr_file_fixture *f = kunit_get_current_test()->priv;

	if (name == f->dev.pr_file_name1 && !f->backup_writes)
		return -ENOENT;
	return 0;
}

/* The real unlink callback takes a mutable path for path_put(). */
/* cppcheck-suppress constParameterCallback symbolName=path */
static int pr_file_unlink(struct path *path)
{
	return -EROFS;
}

static int pr_file_init(struct kunit *test)
{
	struct pr_file_fixture *f = kunit_kzalloc(test, sizeof(*f), GFP_KERNEL);

	if (!f)
		return -ENOMEM;

	/* A missing redirect could truncate or unlink a real file. */
	if (kunit_get_current_test() != test || !kunit_hooks.get_static_stub_address)
		return -EINVAL;
	kunit_activate_static_stub(test, scst_file_or_bdev_size, pr_file_size);
	kunit_activate_static_stub(test, scst_filp_open, pr_file_open);
	kunit_activate_static_stub(test, scst_kern_path, pr_file_lookup);
	kunit_activate_static_stub(test, scst_unlink_and_put, pr_file_unlink);
	if (kunit_hooks.get_static_stub_address(test, scst_file_or_bdev_size) != pr_file_size ||
	    kunit_hooks.get_static_stub_address(test, scst_filp_open) != pr_file_open ||
	    kunit_hooks.get_static_stub_address(test, scst_kern_path) != pr_file_lookup ||
	    kunit_hooks.get_static_stub_address(test, scst_unlink_and_put) != pr_file_unlink)
		return -ENOMEM;

	scst_pr_init(&f->dev);
	INIT_LIST_HEAD(&f->dev.dev_tgt_dev_list);
	spin_lock_init(&f->dev.dev_lock);
	f->dev.virt_name = "pr-test";
	f->dev.pr_file_name = kstrdup("/primary", GFP_KERNEL);
	f->dev.pr_file_name1 = kstrdup("/primary.1", GFP_KERNEL);
	if (!f->dev.pr_file_name || !f->dev.pr_file_name1) {
		kfree(f->dev.pr_file_name);
		kfree(f->dev.pr_file_name1);
		return -ENOMEM;
	}
	test->priv = f;
	return 0;
}

/* The KUnit suite exit callback requires a mutable test parameter. */
/* cppcheck-suppress constParameterCallback symbolName=test */
static void pr_file_exit(struct kunit *test)
{
	struct pr_file_fixture *f = test->priv;

	if (!f)
		return;
	scst_pr_clear_dev(&f->dev);
	if (!IS_ERR_OR_NULL(f->truncated_primary))
		fput(f->truncated_primary);
	if (!IS_ERR_OR_NULL(f->backup))
		fput(f->backup);
	if (!IS_ERR_OR_NULL(f->primary))
		fput(f->primary);
}

static void pr_file_setup_io(struct kunit *test)
{
	struct pr_file_fixture *f = test->priv;
	vma_flags_t flags = mk_vma_flags(VMA_NORESERVE_BIT);

	if (!IS_ENABLED(CONFIG_TMPFS))
		kunit_skip(test, "shmem file I/O requires CONFIG_TMPFS");

	/* Charge pages as the initially empty files grow. */
	f->primary = shmem_file_setup("primary", 0, flags);
	KUNIT_ASSERT_NOT_ERR_OR_NULL(test, f->primary);
	f->backup = shmem_file_setup("backup", 0, flags);
	KUNIT_ASSERT_NOT_ERR_OR_NULL(test, f->backup);
}

static void pr_file_short_read(struct kunit *test)
{
	struct pr_file_fixture *f = test->priv;
	struct scst_device *dev = &f->dev;
	loff_t pos = 0;

	pr_file_setup_io(test);
	/* The source shrank after the size check. Test EOF and a partial read. */
	f->extra_bytes = 1;
	KUNIT_EXPECT_EQ(test, scst_pr_init_dev(dev), -EIO);
	KUNIT_EXPECT_EQ(test, scst_backup_file(dev->pr_file_name, dev->pr_file_name1), -EIO);
	KUNIT_ASSERT_EQ(test, kernel_write(f->primary, "a", 1, &pos), 1);
	KUNIT_EXPECT_EQ(test, scst_pr_init_dev(dev), -EIO);
	KUNIT_EXPECT_EQ(test, scst_backup_file(dev->pr_file_name, dev->pr_file_name1), -EIO);
	KUNIT_EXPECT_EQ(test, f->backup_writes, 0U);
}

static struct scst_dev_registrant *pr_file_register(struct kunit *test)
{
	struct pr_file_fixture *f = test->priv;
	struct scst_device *dev = &f->dev;
	const u8 tid[TID_COMMON_SIZE] = {};
	struct scst_dev_registrant *reg;

	pr_file_setup_io(test);
	mutex_lock(&dev->dev_pr_mutex);
	reg = scst_pr_add_registrant(dev, tid, 1, cpu_to_be64(1), false);
	mutex_unlock(&dev->dev_pr_mutex);
	return reg;
}

static void pr_file_failed_backup(struct kunit *test)
{
	struct pr_file_fixture *f = test->priv;
	struct scst_device *dev = &f->dev;
	struct scst_dev_registrant *reg = pr_file_register(test);

	KUNIT_ASSERT_NOT_NULL(test, reg);

	mutex_lock(&dev->dev_pr_mutex);
	dev->pr_aptpl = 1;
	scst_pr_sync_device_file(dev);
	scst_pr_set_holder(dev, reg, SCOPE_LU, TYPE_WRITE_EXCLUSIVE);
	f->backup_error = -ENOENT;
	scst_pr_sync_device_file(dev);
	mutex_unlock(&dev->dev_pr_mutex);

	KUNIT_EXPECT_EQ(test, f->primary_writes, 1U);
	KUNIT_EXPECT_EQ(test, f->backup_writes, 1U);
	KUNIT_ASSERT_EQ(test, scst_pr_init_dev(dev), 0);
	KUNIT_EXPECT_FALSE(test, dev->pr_is_set);
	KUNIT_EXPECT_FALSE(test, list_empty(&dev->dev_registrants_list));
}

static void pr_file_recover_backup(struct kunit *test)
{
	struct pr_file_fixture *f = test->priv;
	struct scst_device *dev = &f->dev;
	struct scst_dev_registrant *reg = pr_file_register(test);
	loff_t pos = 0;

	KUNIT_ASSERT_NOT_NULL(test, reg);
	mutex_lock(&dev->dev_pr_mutex);
	dev->pr_aptpl = 1;
	scst_pr_set_holder(dev, reg, SCOPE_LU, TYPE_WRITE_EXCLUSIVE);
	scst_pr_sync_device_file(dev);
	scst_pr_sync_device_file(dev);
	mutex_unlock(&dev->dev_pr_mutex);
	KUNIT_ASSERT_EQ(test, f->backup_writes, 1U);

	/* Corrupt the signature and recover the holder from the backup. */
	KUNIT_ASSERT_EQ(test, kernel_write(f->primary, "\0", 1, &pos), 1);
	KUNIT_ASSERT_EQ(test, scst_pr_init_dev(dev), 0);
	KUNIT_ASSERT_NOT_NULL(test, dev->pr_holder);
	KUNIT_EXPECT_EQ(test, be64_to_cpu(dev->pr_holder->key), 1ULL);

	/* A failed attempt must leave the backup usable across a restart. */
	mutex_lock(&dev->dev_pr_mutex);
	f->primary_error = -EROFS;
	scst_pr_sync_device_file(dev);
	mutex_unlock(&dev->dev_pr_mutex);
	KUNIT_EXPECT_EQ(test, f->primary_writes, 3U);
	KUNIT_EXPECT_EQ(test, f->backup_writes, 1U);
	KUNIT_EXPECT_TRUE(test, dev->pr_loaded_from_backup);
	KUNIT_ASSERT_EQ(test, scst_pr_init_dev(dev), 0);
	KUNIT_ASSERT_NOT_NULL(test, dev->pr_holder);

	/* Repair the primary, then resume normal backups on the next save. */
	mutex_lock(&dev->dev_pr_mutex);
	f->primary_error = 0;
	scst_pr_sync_device_file(dev);
	KUNIT_EXPECT_EQ(test, f->backup_writes, 1U);
	KUNIT_EXPECT_FALSE(test, dev->pr_loaded_from_backup);
	scst_pr_sync_device_file(dev);
	mutex_unlock(&dev->dev_pr_mutex);
	KUNIT_EXPECT_EQ(test, f->backup_writes, 2U);
	KUNIT_ASSERT_EQ(test, scst_pr_init_dev(dev), 0);
	KUNIT_EXPECT_FALSE(test, dev->pr_loaded_from_backup);
	KUNIT_EXPECT_NOT_NULL(test, dev->pr_holder);
}

static void pr_file_transient_read(struct kunit *test)
{
	struct pr_file_fixture *f = test->priv;
	struct scst_device *dev = &f->dev;
	struct scst_dev_registrant *reg = pr_file_register(test);

	/* The backup has only a registration. The primary also has a holder. */
	KUNIT_ASSERT_NOT_NULL(test, reg);
	mutex_lock(&dev->dev_pr_mutex);
	dev->pr_aptpl = 1;
	scst_pr_sync_device_file(dev);
	scst_pr_set_holder(dev, reg, SCOPE_LU, TYPE_WRITE_EXCLUSIVE);
	scst_pr_sync_device_file(dev);
	mutex_unlock(&dev->dev_pr_mutex);

	f->extra_bytes = 1;
	KUNIT_ASSERT_EQ(test, scst_pr_init_dev(dev), 0);
	KUNIT_ASSERT_TRUE(test, dev->pr_loaded_from_backup);
	KUNIT_ASSERT_NULL(test, dev->pr_holder);
	KUNIT_ASSERT_TRUE(test, list_is_singular(&dev->dev_registrants_list));

	/* A second short read must leave both files untouched. */
	mutex_lock(&dev->dev_pr_mutex);
	reg = list_first_entry(&dev->dev_registrants_list, struct scst_dev_registrant,
			       dev_registrants_list_entry);
	scst_pr_set_holder(dev, reg, SCOPE_LU, TYPE_WRITE_EXCLUSIVE);
	scst_pr_sync_device_file(dev);
	mutex_unlock(&dev->dev_pr_mutex);
	KUNIT_ASSERT_EQ(test, f->primary_writes, 2U);
	KUNIT_ASSERT_EQ(test, f->backup_writes, 1U);

	/* The read now succeeds. Fail the first write after O_TRUNC. */
	f->extra_bytes = 0;
	f->truncated_primary = shmem_file_setup("truncated", 0, mk_vma_flags(VMA_NORESERVE_BIT));
	KUNIT_ASSERT_NOT_ERR_OR_NULL(test, f->truncated_primary);
	f->truncated_primary->f_mode &= ~FMODE_CAN_WRITE;
	mutex_lock(&dev->dev_pr_mutex);
	scst_pr_sync_device_file(dev);
	mutex_unlock(&dev->dev_pr_mutex);
	KUNIT_EXPECT_EQ(test, f->primary_writes, 3U);
	KUNIT_EXPECT_EQ(test, f->backup_writes, 2U);
	KUNIT_ASSERT_EQ(test, i_size_read(file_inode(f->primary)), 0);
	KUNIT_ASSERT_EQ(test, scst_pr_init_dev(dev), 0);
	KUNIT_EXPECT_TRUE(test, dev->pr_loaded_from_backup);
	KUNIT_ASSERT_NOT_NULL(test, dev->pr_holder);
	KUNIT_EXPECT_EQ(test, be64_to_cpu(dev->pr_holder->key), 1ULL);
}

static void pr_file_failed_switch(struct kunit *test)
{
	struct pr_file_fixture *f = test->priv;
	struct scst_device *dev = &f->dev;
	struct scst_dev_registrant *reg = pr_file_register(test);
	char *primary = dev->pr_file_name, *backup = dev->pr_file_name1;
	int res;

	KUNIT_ASSERT_NOT_NULL(test, reg);
	mutex_lock(&dev->dev_pr_mutex);
	dev->pr_aptpl = 1;
	scst_pr_set_holder(dev, reg, SCOPE_LU, TYPE_WRITE_EXCLUSIVE);
	scst_pr_sync_device_file(dev);
	scst_pr_sync_device_file(dev);
	mutex_unlock(&dev->dev_pr_mutex);
	f->extra_bytes = 1;
	KUNIT_ASSERT_EQ(test, scst_pr_init_dev(dev), 0);
	KUNIT_ASSERT_TRUE(test, dev->pr_loaded_from_backup);
	reg = dev->pr_holder;
	KUNIT_ASSERT_NOT_NULL(test, reg);

	f->extra_bytes = 0;
	f->switch_error = -ENOMEM;
	mutex_lock(&dev->dev_pr_mutex);
	res = scst_pr_set_file_name(dev, "/new");
	mutex_unlock(&dev->dev_pr_mutex);
	KUNIT_ASSERT_EQ(test, res, -ENOMEM);
	KUNIT_EXPECT_PTR_EQ(test, dev->pr_file_name, primary);
	KUNIT_EXPECT_PTR_EQ(test, dev->pr_file_name1, backup);
	KUNIT_EXPECT_PTR_EQ(test, dev->pr_holder, reg);
	KUNIT_EXPECT_TRUE(test, dev->pr_loaded_from_backup);
	KUNIT_EXPECT_TRUE(test, dev->pr_aptpl);

	f->switch_error = 0;
	mutex_lock(&dev->dev_pr_mutex);
	res = scst_pr_set_file_name(dev, "/new");
	mutex_unlock(&dev->dev_pr_mutex);
	KUNIT_ASSERT_EQ(test, res, 0);
	KUNIT_EXPECT_STREQ(test, dev->pr_file_name, "/new");
	KUNIT_EXPECT_STREQ(test, dev->pr_file_name1, "/new.1");
	KUNIT_EXPECT_FALSE(test, dev->pr_loaded_from_backup);
	KUNIT_EXPECT_NOT_NULL(test, dev->pr_holder);
}

static struct scst_dev_registrant *pr_file_fail_second(struct scst_device *dev, const u8 *tid,
						       u16 rel_tgt_id, __be64 key)
{
	struct kunit *test = kunit_get_current_test();
	struct pr_file_fixture *f = test->priv;

	if (++f->load_attempts == 2) {
		KUNIT_EXPECT_TRUE(test, list_is_singular(&dev->dev_registrants_list));
		return NULL;
	}
	return scst_pr_add_registrant(dev, tid, rel_tgt_id, key, false);
}

static void pr_file_prepare_switch(struct kunit *test, const u8 *tid)
{
	struct pr_file_fixture *f = test->priv;
	struct scst_device *dev = &f->dev;
	struct scst_dev_registrant *reg = pr_file_register(test);
	int res;

	KUNIT_ASSERT_NOT_NULL(test, reg);
	mutex_lock(&dev->dev_pr_mutex);
	dev->pr_aptpl = 1;
	scst_pr_set_holder(dev, reg, SCOPE_LU, TYPE_WRITE_EXCLUSIVE);
	scst_pr_sync_device_file(dev);
	reg = scst_pr_add_registrant(dev, tid, 2, cpu_to_be64(2), false);
	mutex_unlock(&dev->dev_pr_mutex);
	KUNIT_ASSERT_NOT_NULL(test, reg);

	/* The backup has one registrant. The replacement has two. */
	mutex_lock(&dev->dev_pr_mutex);
	scst_pr_set_holder(dev, reg, SCOPE_LU, TYPE_EXCLUSIVE_ACCESS);
	scst_pr_sync_device_file(dev);
	f->extra_bytes = 1;
	res = scst_pr_init_dev(dev);
	f->extra_bytes = 0;
	mutex_unlock(&dev->dev_pr_mutex);
	KUNIT_ASSERT_EQ(test, res, 0);
	KUNIT_ASSERT_TRUE(test, dev->pr_loaded_from_backup);
	reg = dev->pr_holder;
	KUNIT_ASSERT_NOT_NULL(test, reg);
	KUNIT_ASSERT_EQ(test, be64_to_cpu(reg->key), 1ULL);
}

static void pr_file_expect_rollback(struct kunit *test, struct scst_dev_registrant *reg,
				    const char *primary, const char *backup)
{
	struct pr_file_fixture *f = test->priv;
	struct scst_device *dev = &f->dev;

	KUNIT_EXPECT_PTR_EQ(test, dev->pr_file_name, primary);
	KUNIT_EXPECT_PTR_EQ(test, dev->pr_file_name1, backup);
	KUNIT_EXPECT_TRUE(test, list_is_singular(&dev->dev_registrants_list));
	KUNIT_EXPECT_PTR_EQ(test, dev->dev_registrants_list.next, &reg->dev_registrants_list_entry);
	KUNIT_ASSERT_PTR_EQ(test, dev->pr_holder, reg);
	KUNIT_EXPECT_TRUE(test, dev->pr_is_set);
	KUNIT_EXPECT_EQ(test, dev->pr_type, TYPE_WRITE_EXCLUSIVE);
	KUNIT_EXPECT_TRUE(test, dev->pr_aptpl);
	KUNIT_EXPECT_TRUE(test, dev->pr_loaded_from_backup);
}

static void pr_file_partial_switch(struct kunit *test)
{
	struct pr_file_fixture *f = test->priv;
	struct scst_device *dev = &f->dev;
	const char *primary = dev->pr_file_name, *backup = dev->pr_file_name1;
	const u8 tid[TID_COMMON_SIZE] = {};
	struct scst_dev_registrant *reg;
	int res;

	pr_file_prepare_switch(test, tid);
	reg = dev->pr_holder;
	kunit_activate_static_stub(test, scst_pr_load_registrant, pr_file_fail_second);
	mutex_lock(&dev->dev_pr_mutex);
	res = scst_pr_set_file_name(dev, "/new");
	mutex_unlock(&dev->dev_pr_mutex);
	KUNIT_EXPECT_EQ(test, f->load_attempts, 2U);
	KUNIT_ASSERT_EQ(test, res, -ENOMEM);
	pr_file_expect_rollback(test, reg, primary, backup);
}

#if (defined(CONFIG_DLM) || defined(CONFIG_DLM_MODULE)) && !defined(CONFIG_SCST_NO_DLM)
static int pr_file_no_nodes(char **entries)
{
	*entries = NULL;
	return -ENOENT;
}

static void pr_file_oversized_dlm_tid(struct kunit *test)
{
	struct pr_file_fixture *f = test->priv;
	struct scst_device *dev = &f->dev;
	const char *primary = dev->pr_file_name, *backup = dev->pr_file_name1;
	struct scst_dev_registrant *holder;
	u8 tid[232] = {};
	int res;

	/* Only the second record in the new primary exceeds the DLM slot. */
	tid[0] = 0x40 | SCSI_TRANSPORTID_PROTOCOLID_ISCSI;
	put_unaligned_be16(sizeof(tid) - 4, tid + 2);
	memset(tid + 4, 'a', 220);
	memcpy(tid + 224, ",i,0x1", 7);
	pr_file_prepare_switch(test, tid);
	KUNIT_ASSERT_EQ(test, f->backup_reads, 1U);
	holder = dev->pr_holder;

	/* Enable DLM without joining a real lockspace. */
	kunit_activate_static_stub(test, scst_dlm_read_nodeids, pr_file_no_nodes);
	KUNIT_ASSERT_PTR_EQ(test, kunit_hooks.get_static_stub_address(test, scst_dlm_read_nodeids),
			    &pr_file_no_nodes);
	KUNIT_ASSERT_EQ(test, scst_pr_set_cluster_mode(dev, true, "test"), 0);
	KUNIT_ASSERT_NOT_NULL(test, dev->pr_dlm);
	KUNIT_ASSERT_NULL(test, dev->pr_dlm->ls);

	mutex_lock(&dev->dev_pr_mutex);
	/* The readable backup now has a stale key. */
	holder->key = cpu_to_be64(3);
	res = scst_pr_set_file_name(dev, "/new");
	mutex_unlock(&dev->dev_pr_mutex);
	KUNIT_EXPECT_EQ(test, f->backup_reads, 1U);
	KUNIT_ASSERT_EQ(test, res, -E2BIG);
	pr_file_expect_rollback(test, holder, primary, backup);
	KUNIT_EXPECT_EQ(test, be64_to_cpu(holder->key), 3ULL);
}
#endif

static void pr_file_fixed_capacity(struct kunit *test)
{
	struct pr_file_fixture *f = test->priv;
	struct scst_device *dev = &f->dev;
	struct scst_dev_registrant *reg;
	u8 tid[88] = { SCSI_TRANSPORTID_PROTOCOLID_ISCSI };
	loff_t pos = 511;
	int i, res;

	pr_file_setup_io(test);
	/* Header and five records with four 88-byte TIDs and one 84-byte TID. */
	for (i = 0; i < 5; i++) {
		put_unaligned_be16(i == 4 ? 80 : 84, &tid[2]);
		tid[4] = 'a' + i;
		mutex_lock(&dev->dev_pr_mutex);
		reg = scst_pr_add_registrant(dev, tid, 1, cpu_to_be64(i + 1), false);
		mutex_unlock(&dev->dev_pr_mutex);
		KUNIT_ASSERT_NOT_NULL(test, reg);
	}
	mutex_lock(&dev->dev_pr_mutex);
	dev->pr_aptpl = 1;
	scst_pr_set_holder(dev, reg, SCOPE_LU, TYPE_EXCLUSIVE_ACCESS);
	scst_pr_sync_device_file(dev);
	mutex_unlock(&dev->dev_pr_mutex);
	KUNIT_ASSERT_EQ(test, i_size_read(file_inode(f->primary)), 511);

	/* The primary retains its full capacity across O_TRUNC. */
	swap(f->primary, f->backup);
	KUNIT_ASSERT_EQ(test, kernel_write(f->primary, "x", 1, &pos), 1);
	mutex_lock(&dev->dev_pr_mutex);
	res = scst_pr_init_dev(dev);
	mutex_unlock(&dev->dev_pr_mutex);
	KUNIT_ASSERT_EQ(test, res, 0);
	KUNIT_ASSERT_TRUE(test, dev->pr_loaded_from_backup);
	KUNIT_ASSERT_NOT_NULL(test, dev->pr_holder);
	KUNIT_ASSERT_EQ(test, be64_to_cpu(dev->pr_holder->key), 5ULL);

	tid[4] = 'a';
	put_unaligned_be16(84, &tid[2]);
	mutex_lock(&dev->dev_pr_mutex);
	reg = scst_pr_find_reg(dev, tid, 1);
	mutex_unlock(&dev->dev_pr_mutex);
	KUNIT_ASSERT_NOT_NULL(test, reg);
	mutex_lock(&dev->dev_pr_mutex);
	scst_pr_set_holder(dev, reg, SCOPE_LU, TYPE_EXCLUSIVE_ACCESS);
	scst_pr_sync_device_file(dev);
	res = scst_pr_init_dev(dev);
	mutex_unlock(&dev->dev_pr_mutex);

	KUNIT_ASSERT_EQ(test, res, 0);
	KUNIT_EXPECT_EQ(test, i_size_read(file_inode(f->primary)), 512);
	KUNIT_EXPECT_EQ(test, f->backup_writes, 0U);
	KUNIT_EXPECT_FALSE(test, dev->pr_loaded_from_backup);
	KUNIT_EXPECT_TRUE(test, dev->pr_is_set);
	KUNIT_ASSERT_NOT_NULL(test, dev->pr_holder);
	KUNIT_EXPECT_EQ(test, be64_to_cpu(dev->pr_holder->key), 1ULL);
	KUNIT_EXPECT_EQ(test, list_count_nodes(&dev->dev_registrants_list), 5U);
}

static void pr_file_empty_pair(struct kunit *test)
{
	struct pr_file_fixture *f = test->priv;
	struct scst_device *dev = &f->dev;

	/* State inherited from the previous pr_file_name. */
	KUNIT_ASSERT_NOT_NULL(test, pr_file_register(test));
	dev->pr_aptpl = 1;
	dev->pr_loaded_from_backup = 1;
	KUNIT_ASSERT_EQ(test, scst_pr_init_dev(dev), 0);
	KUNIT_EXPECT_TRUE(test, list_empty(&dev->dev_registrants_list));
	KUNIT_EXPECT_FALSE(test, dev->pr_aptpl);
	KUNIT_EXPECT_FALSE(test, dev->pr_loaded_from_backup);
}

static void pr_file_empty_primary(struct kunit *test)
{
	struct pr_file_fixture *f = test->priv;
	struct scst_device *dev = &f->dev;
	struct scst_dev_registrant *reg = pr_file_register(test);

	KUNIT_ASSERT_NOT_NULL(test, reg);

	mutex_lock(&dev->dev_pr_mutex);
	dev->pr_aptpl = 1;
	scst_pr_sync_device_file(dev);
	mutex_unlock(&dev->dev_pr_mutex);

	/* Leave only the backup populated, as after an interrupted truncate. */
	swap(f->primary, f->backup);
	f->primary_exists = true;
	KUNIT_ASSERT_EQ(test, scst_pr_init_dev(dev), 0);
	KUNIT_ASSERT_FALSE(test, list_empty(&dev->dev_registrants_list));
	KUNIT_ASSERT_NULL(test, dev->pr_holder);

	mutex_lock(&dev->dev_pr_mutex);
	reg = list_first_entry(&dev->dev_registrants_list, struct scst_dev_registrant,
			       dev_registrants_list_entry);
	scst_pr_set_holder(dev, reg, SCOPE_LU, TYPE_WRITE_EXCLUSIVE);
	scst_pr_sync_device_file(dev);
	mutex_unlock(&dev->dev_pr_mutex);

	KUNIT_EXPECT_EQ(test, f->backup_writes, 0U);
	KUNIT_EXPECT_EQ(test, f->primary_writes, 2U);
	KUNIT_ASSERT_EQ(test, scst_pr_init_dev(dev), 0);
	KUNIT_ASSERT_NOT_NULL(test, dev->pr_holder);
	KUNIT_EXPECT_EQ(test, be64_to_cpu(dev->pr_holder->key), 1ULL);
}

static void pr_file_clear_after_unlink_error(struct kunit *test)
{
	struct pr_file_fixture *f = test->priv;
	struct scst_device *dev = &f->dev;
	struct scst_dev_registrant *reg = pr_file_register(test);
	int i;

	KUNIT_ASSERT_NOT_NULL(test, reg);

	mutex_lock(&dev->dev_pr_mutex);
	dev->pr_aptpl = 1;
	scst_pr_set_holder(dev, reg, SCOPE_LU, TYPE_EXCLUSIVE_ACCESS);
	scst_pr_sync_device_file(dev);
	scst_pr_sync_device_file(dev);
	scst_pr_remove_registrant(dev, reg);
	scst_pr_sync_device_file(dev);
	mutex_unlock(&dev->dev_pr_mutex);

	/* Both copies used to have a holder. Either may be read first. */
	KUNIT_EXPECT_EQ(test, f->backup_writes, 1U);
	for (i = 0; i < 2; i++) {
		int res;

		KUNIT_ASSERT_EQ(test, i_size_read(file_inode(f->primary)), 20);
		mutex_lock(&dev->dev_pr_mutex);
		res = scst_pr_init_dev(dev);
		mutex_unlock(&dev->dev_pr_mutex);
		KUNIT_ASSERT_EQ(test, res, 0);
		KUNIT_EXPECT_TRUE(test, list_empty(&dev->dev_registrants_list));
		KUNIT_EXPECT_FALSE(test, dev->pr_is_set);
		KUNIT_EXPECT_FALSE(test, dev->pr_aptpl);
		KUNIT_EXPECT_NULL(test, dev->pr_holder);
		swap(f->primary, f->backup);
	}
}

static void pr_file_failed_clear_write(struct kunit *test)
{
	struct pr_file_fixture *f = test->priv;
	struct scst_device *dev = &f->dev, *fresh;
	struct scst_dev_registrant *reg = pr_file_register(test);

	KUNIT_ASSERT_NOT_NULL(test, reg);

	mutex_lock(&dev->dev_pr_mutex);
	dev->pr_aptpl = 1;
	scst_pr_set_holder(dev, reg, SCOPE_LU, TYPE_EXCLUSIVE_ACCESS);
	scst_pr_sync_device_file(dev);
	mutex_unlock(&dev->dev_pr_mutex);
	KUNIT_ASSERT_GT(test, i_size_read(file_inode(f->primary)), 20);

	/* Deny unlink and the header write, but allow truncation. */
	f->primary_exists = true;
	f->primary->f_mode &= ~FMODE_CAN_WRITE;
	mutex_lock(&dev->dev_pr_mutex);
	scst_pr_remove_registrant(dev, reg);
	scst_pr_sync_device_file(dev);
	mutex_unlock(&dev->dev_pr_mutex);
	KUNIT_ASSERT_EQ(test, i_size_read(file_inode(f->primary)), 20);
	KUNIT_ASSERT_EQ(test, i_size_read(file_inode(f->backup)), 0);

	/* Recreate the device with only the surviving primary. */
	fresh = kunit_kzalloc(test, sizeof(*fresh), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, fresh);
	scst_pr_init(fresh);
	INIT_LIST_HEAD(&fresh->dev_tgt_dev_list);
	spin_lock_init(&fresh->dev_lock);
	fresh->virt_name = dev->virt_name;
	fresh->pr_file_name = dev->pr_file_name;
	fresh->pr_file_name1 = dev->pr_file_name1;
	mutex_lock(&fresh->dev_pr_mutex);
	KUNIT_EXPECT_EQ(test, scst_pr_init_dev(fresh), 0);
	KUNIT_EXPECT_TRUE(test, list_empty(&fresh->dev_registrants_list));
	KUNIT_EXPECT_FALSE(test, fresh->pr_aptpl);
	KUNIT_EXPECT_FALSE(test, fresh->pr_is_set);
	KUNIT_EXPECT_NULL(test, fresh->pr_holder);
	fresh->pr_file_name = NULL;
	fresh->pr_file_name1 = NULL;
	mutex_unlock(&fresh->dev_pr_mutex);
	scst_pr_clear_dev(fresh);
}

static ssize_t pr_file_write_header(struct kiocb *iocb, struct iov_iter *iter)
{
	const struct pr_file_fixture *f = kunit_get_current_test()->priv;

	/* Stop after the version 1 header, before the first registration. */
	iov_iter_truncate(iter, 20);
	return f->backup_ops->write_iter(iocb, iter);
}

static void pr_file_short_backup(struct kunit *test)
{
	static const struct file_operations short_ops = {
		.write_iter = pr_file_write_header,
	};
	struct pr_file_fixture *f = test->priv;
	struct scst_device *dev = &f->dev;
	struct scst_dev_registrant *reg = pr_file_register(test);
	loff_t pos = 0;
	u8 first;

	KUNIT_ASSERT_NOT_NULL(test, reg);

	mutex_lock(&dev->dev_pr_mutex);
	dev->pr_aptpl = 1;
	scst_pr_set_holder(dev, reg, SCOPE_LU, TYPE_WRITE_EXCLUSIVE);
	scst_pr_sync_device_file(dev);
	f->backup_ops = f->backup->f_op;
	f->backup->f_op = &short_ops;
	scst_pr_sync_device_file(dev);
	f->backup->f_op = f->backup_ops;
	mutex_unlock(&dev->dev_pr_mutex);
	KUNIT_ASSERT_EQ(test, i_size_read(file_inode(f->backup)), 20);
	KUNIT_ASSERT_EQ(test, kernel_read(f->backup, &first, sizeof(first), &pos), 1);
	KUNIT_EXPECT_EQ(test, first, 0);
	KUNIT_EXPECT_EQ(test, f->primary_writes, 1U);

	/* An unreadable primary must not turn a partial backup into a clear. */
	f->extra_bytes = 1;
	KUNIT_EXPECT_EQ(test, scst_pr_init_dev(dev), -EINVAL);
	f->extra_bytes = 0;
	KUNIT_ASSERT_EQ(test, scst_pr_init_dev(dev), 0);
	KUNIT_ASSERT_NOT_NULL(test, dev->pr_holder);
	KUNIT_EXPECT_TRUE(test, dev->pr_is_set);
	KUNIT_EXPECT_EQ(test, be64_to_cpu(dev->pr_holder->key), 1ULL);
}

static void pr_file_short_active_header(struct kunit *test)
{
	struct pr_file_fixture *f = test->priv;
	struct scst_device *dev = &f->dev;
	struct scst_dev_registrant *reg = pr_file_register(test);

	KUNIT_ASSERT_NOT_NULL(test, reg);
	mutex_lock(&dev->dev_pr_mutex);
	dev->pr_aptpl = 1;
	scst_pr_set_holder(dev, reg, SCOPE_LU, TYPE_EXCLUSIVE_ACCESS);
	scst_pr_sync_device_file(dev);
	scst_pr_sync_device_file(dev);
	mutex_unlock(&dev->dev_pr_mutex);

	/* Losing the records must not turn an active header into a CLEAR. */
	KUNIT_ASSERT_EQ(test, vfs_truncate(&f->primary->f_path, 20), 0);
	KUNIT_ASSERT_EQ(test, scst_pr_init_dev(dev), 0);
	KUNIT_EXPECT_TRUE(test, dev->pr_is_set);
	KUNIT_ASSERT_NOT_NULL(test, dev->pr_holder);
	KUNIT_EXPECT_EQ(test, be64_to_cpu(dev->pr_holder->key), 1ULL);
}

static void pr_file_unlink_error(struct kunit *test)
{
	KUNIT_EXPECT_EQ(test, scst_remove_file("primary"), -EROFS);
}

static struct kunit_case pr_file_cases[] = {
	KUNIT_CASE(pr_file_short_read),
	KUNIT_CASE(pr_file_failed_backup),
	KUNIT_CASE(pr_file_recover_backup),
	KUNIT_CASE(pr_file_transient_read),
	KUNIT_CASE(pr_file_failed_switch),
	KUNIT_CASE(pr_file_partial_switch),
#if (defined(CONFIG_DLM) || defined(CONFIG_DLM_MODULE)) && !defined(CONFIG_SCST_NO_DLM)
	KUNIT_CASE(pr_file_oversized_dlm_tid),
#endif
	KUNIT_CASE(pr_file_fixed_capacity),
	KUNIT_CASE(pr_file_empty_pair),
	KUNIT_CASE(pr_file_empty_primary),
	KUNIT_CASE(pr_file_unlink_error),
	KUNIT_CASE(pr_file_clear_after_unlink_error),
	KUNIT_CASE(pr_file_failed_clear_write),
	KUNIT_CASE(pr_file_short_backup),
	KUNIT_CASE(pr_file_short_active_header),
	{}
};

scst_kunit_suite(pr_file_suite, "LIB", "-pr-file",
		 .init = pr_file_init,
		 .exit = pr_file_exit,
		 .test_cases = pr_file_cases,
);
