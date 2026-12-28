// SPDX-License-Identifier: GPL-2.0-only
#include <linux/file.h>
#include <linux/shmem_fs.h>

#include "../scst_vdisk_fixture.h"

struct pages_fixture {
	struct scst_device dev;
	struct scst_vdisk_dev vdev;
	struct file *disk;
	struct file *disk1;
	struct file *backup;
	bool fail_primary;
};

static struct file *pages_file(const char *name)
{
	const struct pages_fixture *f = kunit_get_current_test()->priv;
	const char *base = kbasename(name);

	if (!strcmp(base, "disk"))
		return f->fail_primary ? NULL : f->disk;
	if (!strcmp(base, "disk1"))
		return f->disk1;
	if (!strcmp(base, "disk.1"))
		return f->backup;
	return NULL;
}

static loff_t pages_size(const char *name)
{
	struct file *file = pages_file(name);

	loff_t size = file ? i_size_read(file_inode(file)) : 0;

	return size ? size : -ENOENT;
}

static struct file *pages_open(const char *name, int flags, umode_t mode)
{
	struct file *file = pages_file(name);

	return file ? get_file(file) : ERR_PTR(-ENOENT);
}

/* Keep the backup for the recovery check. */
/* cppcheck-suppress constParameterCallback symbolName=path */
static int pages_lookup(const char *name, unsigned int flags, struct path *path)
{
	KUNIT_EXPECT_STRNEQ(kunit_get_current_test(), kbasename(name), "disk1");
	return -EROFS;
}

/* The KUnit suite exit callback requires a mutable test parameter. */
/* cppcheck-suppress constParameterCallback symbolName=test */
static void pages_exit(struct kunit *test)
{
	struct pages_fixture *f = test->priv;

	if (!f)
		return;
	if (!IS_ERR_OR_NULL(f->disk))
		fput(f->disk);
	if (!IS_ERR_OR_NULL(f->disk1))
		fput(f->disk1);
	if (!IS_ERR_OR_NULL(f->backup))
		fput(f->backup);
}

static void pages_distinct_backups(struct kunit *test)
{
	struct pages_fixture *f;
	vma_flags_t flags = mk_vma_flags(VMA_NORESERVE_BIT);

	if (!IS_ENABLED(CONFIG_TMPFS))
		kunit_skip(test, "shmem file I/O requires CONFIG_TMPFS");

	f = kunit_kzalloc(test, sizeof(*f), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, f);
	test->priv = f;
	f->vdev.dev = &f->dev;
	f->disk = shmem_file_setup("disk", 0, flags);
	KUNIT_ASSERT_NOT_ERR_OR_NULL(test, f->disk);
	f->disk1 = shmem_file_setup("disk1", 0, flags);
	KUNIT_ASSERT_NOT_ERR_OR_NULL(test, f->disk1);
	f->backup = shmem_file_setup("disk.1", 0, flags);
	KUNIT_ASSERT_NOT_ERR_OR_NULL(test, f->backup);
	kunit_activate_static_stub(test, scst_file_or_bdev_size, pages_size);
	kunit_activate_static_stub(test, scst_filp_open, pages_open);
	kunit_activate_static_stub(test, scst_kern_path, pages_lookup);

	/* A missing redirect could overwrite or unlink real mode pages. */
	KUNIT_ASSERT_PTR_EQ(test, kunit_get_current_test(), test);
	KUNIT_ASSERT_PTR_EQ(test, kunit_hooks.get_static_stub_address(test, scst_file_or_bdev_size),
			    &pages_size);
	KUNIT_ASSERT_PTR_EQ(test, kunit_hooks.get_static_stub_address(test, scst_filp_open),
			    &pages_open);
	KUNIT_ASSERT_PTR_EQ(test, kunit_hooks.get_static_stub_address(test, scst_kern_path),
			    &pages_lookup);

	strscpy(f->vdev.name, "disk1");
	f->dev.tas = 1;
	KUNIT_ASSERT_EQ(test, vdev_save_mode_pages(&f->vdev), 0);
	f->dev.tas = 0;

	/* Report a missing primary until its first save. */
	strscpy(f->vdev.name, "disk");
	f->dev.swp = 1;
	KUNIT_ASSERT_EQ(test, vdev_save_mode_pages(&f->vdev), 0);
	KUNIT_ASSERT_EQ(test, vdev_save_mode_pages(&f->vdev), 0);
	f->dev.swp = 0;
	KUNIT_ASSERT_EQ(test, vdev_load_mode_pages(&f->vdev), 0);
	KUNIT_EXPECT_TRUE(test, f->dev.swp);
	f->fail_primary = true;
	f->dev.swp = 0;
	KUNIT_ASSERT_EQ(test, vdev_load_mode_pages(&f->vdev), 0);
	KUNIT_EXPECT_TRUE(test, f->dev.swp);

	f->dev.swp = 0;
	strscpy(f->vdev.name, "disk1");
	KUNIT_ASSERT_EQ(test, vdev_load_mode_pages(&f->vdev), 0);
	KUNIT_EXPECT_TRUE(test, f->dev.tas);
	KUNIT_EXPECT_FALSE(test, f->dev.swp);
}

static struct kunit_case pages_cases[] = {
	KUNIT_CASE(pages_distinct_backups),
	{}
};

scst_kunit_suite(scst_vdisk_pages_suite, "VDISK", "-mode-pages",
		 .exit = pages_exit,
		 .test_cases = pages_cases,
);
