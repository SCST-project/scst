// SPDX-License-Identifier: GPL-2.0-only
#include <linux/file.h>
#include <linux/kthread.h>
#include <linux/namei.h>
#include <linux/shmem_fs.h>
#include <linux/uio.h>
#include "../../scst_kunit.h"
#include "../scst_pr_fixture.h"
#include "scst.h"
#include "../../../scst_priv.h"
#include "../../../scst_lib_test.h"
#include "../../../scst_pres.h"
#include "../../../scst_pres_test.h"
#include "../../../scst_dlm.h"
#include "../../../scst_dlm_test.h"
#include "../../../scst_sysfs_test.h"

struct aptpl_fixture {
	struct scst_device dev;
	bool dev_released;
	struct scst_tgt tgt;
	struct scst_session sess;
	struct scst_tgt_dev td;
	struct scst_cmd cmd;
	u8 tid[TID_COMMON_SIZE];
	struct file *primary;
	struct file *backup;
	struct file *link_parent;
	const struct file_operations *saved_ops;
	struct file *primary_link;
	struct file *backup_link;
	bool primary_exists;
	bool backup_exists;
	bool reject_link;
	int tmpfile_error;
	bool reject_create;
	char tmp_name[64];
	unsigned int tmp_creates;
	unsigned int tmp_unlinks;
	unsigned int links;
	unsigned int link_syncs;
	unsigned int primary_syncs;
	unsigned int backup_syncs;
	int primary_sync_error;
	int backup_sync_error;
	unsigned int syncs;
	struct scst_device *peer;
	int peer_result;
	bool fail_primary_read;
	unsigned int write_opens;
	unsigned int unlinks;
	unsigned int dir_syncs;
	int dir_sync_error;
	bool primary_unlink_pending;
	unsigned int primary_retries;
	unsigned int primary_lookups;
	unsigned int backup_lookups;
	struct completion locked;
	struct completion release;
	struct completion done;
};

static void aptpl_release(struct kobject *kobj)
{
	struct aptpl_fixture *f = container_of(kobj, struct aptpl_fixture, dev.dev_kobj);

	f->dev_released = true;
}

static const struct kobj_type aptpl_device_type = {
	.release = aptpl_release,
};

static int aptpl_queue(struct scst_sysfs_work_item *work)
{
	int res;

#ifdef CONFIG_LOCKDEP
	KUNIT_EXPECT_PTR_EQ(kunit_get_current_test(), work->dep_map, &scst_dev_dep_map);
#endif
	res = work->sysfs_work_fn(work);
	scst_sysfs_work_put(work);
	return res;
}

static void aptpl_init_device(struct aptpl_fixture *f)
{
	scst_pr_init(&f->dev);
	spin_lock_init(&f->dev.dev_lock);
	INIT_LIST_HEAD(&f->dev.dev_tgt_dev_list);
	f->dev.virt_name = "aptpl-test";
	f->tgt.rel_tgt_id = 1;
	f->sess.tgt = &f->tgt;
	f->sess.transport_id = f->tid;
	f->td.sess = &f->sess;
	f->td.dev = &f->dev;
	f->cmd.dev = &f->dev;
	f->cmd.tgt_dev = &f->td;
	f->cmd.sess = &f->sess;
	f->cmd.tgt = &f->tgt;
	f->cmd.cdb = f->cmd.cdb_buf;
}

static int aptpl_init(struct kunit *test)
{
	struct aptpl_fixture *f;

	test->priv = NULL;
	if (kunit_get_current_test() != test || !kunit_hooks.get_static_stub_address)
		return -EINVAL;
	kunit_activate_static_stub(test, scst_sysfs_queue_wait_work, aptpl_queue);
	if (kunit_hooks.get_static_stub_address(test, scst_sysfs_queue_wait_work) != aptpl_queue)
		return -ENOMEM;

	f = kzalloc_obj(*f);
	if (!f)
		return -ENOMEM;
	/* Keep the release callback and the lock holder pinned with the fixture. */
	__module_get(THIS_MODULE);
	kobject_init(&f->dev.dev_kobj, &aptpl_device_type);
	aptpl_init_device(f);
	list_add(&f->td.dev_tgt_dev_list_entry, &f->dev.dev_tgt_dev_list);
	test->priv = f;
	return 0;
}

/* Only no-follow lookup sees this inode. All I/O uses the backing file. */
static struct file *aptpl_symlink(struct kunit *test)
{
	struct file *link = shmem_file_setup("link", 0, mk_vma_flags(VMA_NORESERVE_BIT));
	struct inode *inode;

	KUNIT_ASSERT_NOT_ERR_OR_NULL(test, link);
	inode = file_inode(link);
	inode->i_mode = (inode->i_mode & ~S_IFMT) | S_IFLNK;
	set_nlink(inode, 1);
	return link;
}

static void aptpl_put_symlink(struct file *link)
{
	struct inode *inode;

	if (!link)
		return;
	inode = file_inode(link);
	clear_nlink(inode);
	inode->i_mode = (inode->i_mode & ~S_IFMT) | S_IFREG;
	fput(link);
}

static void aptpl_exit(struct kunit *test)
{
	struct aptpl_fixture *f = test->priv;

	if (!f)
		return;
	if (kref_read(&f->dev.dev_kobj.kref) != 1) {
		scst_kunit_retain(test, "APTPL device reference leaked");
		return;
	}
	aptpl_put_symlink(f->primary_link);
	aptpl_put_symlink(f->backup_link);
	if (!IS_ERR_OR_NULL(f->link_parent))
		fput(f->link_parent);
	if (!IS_ERR_OR_NULL(f->primary)) {
		clear_nlink(file_inode(f->primary));
		fput(f->primary);
	}
	if (!IS_ERR_OR_NULL(f->backup)) {
		clear_nlink(file_inode(f->backup));
		fput(f->backup);
	}
	scst_pr_clear_dev(&f->dev);
	kobject_put(&f->dev.dev_kobj);
#ifdef CONFIG_DEBUG_KOBJECT_RELEASE
	/* Join the release callback before checking its result. */
	flush_delayed_work(&f->dev.dev_kobj.release);
#endif
	if (!f->dev_released) {
		scst_kunit_retain(test, "APTPL device release did not finish");
		return;
	}
	kfree(f);
	module_put(THIS_MODULE);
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

struct aptpl_case {
	bool force;
	bool requested;
	bool active;
};

static const struct aptpl_case aptpl_bits[] = {
	{ .force = true, .requested = false, .active = true },
	{ .force = true, .requested = true, .active = true },
	{ .force = false, .requested = false, .active = false },
	{ .force = false, .requested = true, .active = true },
};

static void aptpl_desc(const struct aptpl_case *p, char *desc)
{
	snprintf(desc, KUNIT_PARAM_DESC_SIZE, "force_%d_aptpl_%d", p->force, p->requested);
}

KUNIT_ARRAY_PARAM(aptpl, aptpl_bits, aptpl_desc);

static void aptpl_register_and_ignore(struct kunit *test)
{
	const struct aptpl_case *p = test->param_value;
	struct aptpl_fixture *f = test->priv;
	u8 params[24] = {};

	/* Start with the opposite PTPL_A so ignoring the bit cannot pass. */
	if (!p->active)
		aptpl_register(f, 0, 2, true);
	KUNIT_ASSERT_EQ(test, aptpl_store(f, p->force ? "1" : "0"), 1);
	KUNIT_ASSERT_NE(test, aptpl_report_active(f), p->active);
	put_unaligned_be64(1, params + 8);
	params[20] = p->requested;
	mutex_lock(&f->dev.dev_pr_mutex);
	scst_pr_register_and_ignore(&f->cmd, params, sizeof(params));
	mutex_unlock(&f->dev.dev_pr_mutex);
	KUNIT_ASSERT_EQ(test, f->cmd.status, SAM_STAT_GOOD);
	KUNIT_ASSERT_NOT_NULL(test, f->td.registrant);
	KUNIT_EXPECT_EQ(test, be64_to_cpu(f->td.registrant->key), 1ULL);
	KUNIT_EXPECT_EQ(test, aptpl_report_active(f), p->active);

	aptpl_register(f, 1, 0, false);
	KUNIT_EXPECT_EQ(test, f->cmd.status, SAM_STAT_GOOD);
	KUNIT_EXPECT_TRUE(test, list_empty(&f->dev.dev_registrants_list));
}

static void aptpl_register_and_move(struct kunit *test)
{
	const struct aptpl_case *p = test->param_value;
	struct aptpl_fixture *f = test->priv;
	u8 params[24 + TID_COMMON_SIZE] = {};

	aptpl_register(f, 0, 1, !p->active);
	KUNIT_ASSERT_NOT_NULL(test, f->td.registrant);
	KUNIT_ASSERT_EQ(test, aptpl_store(f, p->force ? "1" : "0"), 1);
	KUNIT_ASSERT_NE(test, aptpl_report_active(f), p->active);

	put_unaligned_be64(1, params);
	put_unaligned_be64(2, params + 8);
	params[17] = p->requested ? 1 : 2; /* Keep UNREG opposite to APTPL. */
	put_unaligned_be16(1, params + 18);
	put_unaligned_be32(TID_COMMON_SIZE, params + 20);
	params[24 + 8] = 1; /* A different FC port name */
	mutex_lock(&f->dev.dev_pr_mutex);
	scst_pr_set_holder(&f->dev, f->td.registrant, SCOPE_LU, TYPE_WRITE_EXCLUSIVE);
	scst_pr_register_and_move(&f->cmd, params, sizeof(params));
	mutex_unlock(&f->dev.dev_pr_mutex);
	KUNIT_ASSERT_EQ(test, f->cmd.status, SAM_STAT_GOOD);
	KUNIT_EXPECT_EQ(test, !!f->td.registrant, p->requested);
	KUNIT_ASSERT_NOT_NULL(test, f->dev.pr_holder);
	KUNIT_EXPECT_EQ(test, be64_to_cpu(f->dev.pr_holder->key), 2ULL);
	KUNIT_EXPECT_EQ(test, aptpl_report_active(f), p->active);
}

static void aptpl_rejected_updates(struct kunit *test)
{
	struct aptpl_fixture *f = test->priv;
	static const char state[] = "version 1\ngeneration 0\n";
	struct scst_dev_registrant *reg;
	int ret;

	aptpl_register(f, 0, 1, false);
	KUNIT_ASSERT_NOT_NULL(test, f->td.registrant);
	KUNIT_ASSERT_EQ(test, aptpl_store(f, "1"), 1);
	aptpl_register(f, 2, 3, false);
	KUNIT_EXPECT_EQ(test, f->cmd.status, SAM_STAT_RESERVATION_CONFLICT);
	KUNIT_EXPECT_FALSE(test, aptpl_report_active(f));

	/* The sysfs worker only imports state on an unexported device. */
	mutex_lock(&scst_mutex);
	list_del_init(&f->td.dev_tgt_dev_list_entry);
	scst_pr_clear_tgt_dev(&f->td);
	KUNIT_EXPECT_FALSE(test, scst_device_is_exported(&f->dev));
	ret = scst_pr_state_store(&f->dev, state, strlen(state));
	mutex_unlock(&scst_mutex);
	KUNIT_EXPECT_EQ(test, ret, -EOPNOTSUPP);
	KUNIT_ASSERT_TRUE(test, list_is_singular(&f->dev.dev_registrants_list));
	reg = list_first_entry(&f->dev.dev_registrants_list, struct scst_dev_registrant,
			       dev_registrants_list_entry);
	KUNIT_EXPECT_NULL(test, reg->tgt_dev);
	KUNIT_EXPECT_EQ(test, be64_to_cpu(reg->key), 1ULL);
}

static int aptpl_hold_pr_lock(void *data)
{
	struct aptpl_fixture *f = data;

	mutex_lock(&f->dev.dev_pr_mutex);
	complete(&f->locked);
	/* Let a regressed blocking store return instead of hanging the suite. */
	wait_for_completion_timeout(&f->release, 5 * HZ);
	mutex_unlock(&f->dev.dev_pr_mutex);
	kthread_complete_and_exit(&f->done, 0);
}

static void aptpl_busy(struct kunit *test)
{
	struct aptpl_fixture *f = test->priv;
	struct task_struct *task;
	unsigned long locked;
	ssize_t res = 0;

	init_completion(&f->locked);
	init_completion(&f->release);
	init_completion(&f->done);
	task = kthread_run(aptpl_hold_pr_lock, f, "scst-kunit-aptpl");
	if (IS_ERR(task)) {
		KUNIT_FAIL(test, "Could not start PR lock holder");
		return;
	}
	locked = wait_for_completion_timeout(&f->locked, 5 * HZ);
	if (locked)
		res = aptpl_store(f, "1");
	complete(&f->release);
	if (!wait_for_completion_timeout(&f->done, 5 * HZ)) {
		test->priv = NULL;
		scst_kunit_retain(test, "APTPL lock holder did not finish");
		return;
	}
	KUNIT_ASSERT_NE(test, locked, 0UL);
	KUNIT_EXPECT_EQ(test, res, -EBUSY);
	KUNIT_EXPECT_FALSE(test, f->dev.force_pr_aptpl);
	KUNIT_EXPECT_EQ(test, aptpl_store(f, "1"), 1);
	KUNIT_EXPECT_TRUE(test, f->dev.force_pr_aptpl);
}

#if (defined(CONFIG_DLM) || defined(CONFIG_DLM_MODULE)) && !defined(CONFIG_SCST_NO_DLM)
static int aptpl_unexpected_join(char **entries)
{
	*entries = NULL;
	KUNIT_FAIL(kunit_get_current_test(), "forced APTPL reached DLM membership lookup");
	return -EIO;
}
#endif

static void aptpl_cluster_mode(struct kunit *test)
{
	struct aptpl_fixture *f = test->priv;
	const struct scst_cl_ops *ops = f->dev.cl_ops;
	int res;

#if (defined(CONFIG_DLM) || defined(CONFIG_DLM_MODULE)) && !defined(CONFIG_SCST_NO_DLM)
	kunit_activate_static_stub(test, scst_dlm_read_nodeids, aptpl_unexpected_join);
	KUNIT_ASSERT_PTR_EQ(test, kunit_hooks.get_static_stub_address(test, scst_dlm_read_nodeids),
			    &aptpl_unexpected_join);
#endif
	f->dev.cluster_mode = 1;
	KUNIT_EXPECT_EQ(test, aptpl_store(f, "1"), -EOPNOTSUPP);
	KUNIT_EXPECT_FALSE(test, f->dev.force_pr_aptpl);
	f->dev.cluster_mode = 0;
	KUNIT_ASSERT_EQ(test, aptpl_store(f, "1"), 1);
	mutex_lock(&scst_mutex);
	res = scst_pr_set_cluster_mode(&f->dev, true, "test");
	mutex_unlock(&scst_mutex);
	KUNIT_EXPECT_EQ(test, res, -EOPNOTSUPP);
	KUNIT_EXPECT_TRUE(test, f->dev.force_pr_aptpl);
	KUNIT_EXPECT_PTR_EQ(test, f->dev.cl_ops, ops);
	KUNIT_EXPECT_NULL(test, f->dev.pr_dlm);
}

static const char aptpl_backup_target[] = "/pr/store/target";

static struct file *aptpl_file(const char *name)
{
	const struct aptpl_fixture *f = kunit_get_current_test()->priv;

	if (!strcmp(name, "/pr/primary") || !strcmp(name, "peer-primary"))
		return f->primary;
	if (!strcmp(name, "/pr/backup") || !strcmp(name, "peer-backup") ||
	    !strcmp(name, aptpl_backup_target))
		return f->backup;
	return NULL;
}

static loff_t aptpl_file_size(const char *name)
{
	const struct aptpl_fixture *f = kunit_get_current_test()->priv;
	const struct file *file = aptpl_file(name);

	if (!file || !(file == f->primary ? f->primary_exists : f->backup_exists))
		return -ENOENT;
	return i_size_read(file_inode(file));
}

static struct file *aptpl_open(const char *name, int flags, umode_t mode)
{
	struct kunit *test = kunit_get_current_test();
	struct aptpl_fixture *f = test->priv;
	struct file *file = aptpl_file(name);

	if ((flags & O_ACCMODE) != O_RDONLY)
		f->write_opens++;
	if ((flags & O_TMPFILE) == O_TMPFILE) {
		if (f->tmpfile_error)
			return ERR_PTR(f->tmpfile_error);
		if (!f->primary_link) {
			KUNIT_EXPECT_STREQ(test, name, "/pr/");
			KUNIT_EXPECT_FALSE(test, f->primary_exists);
			return get_file(f->primary);
		}
		KUNIT_EXPECT_STREQ(test, name, f->backup_link ? "/pr/store/" : "/pr/");
		KUNIT_EXPECT_FALSE(test, f->backup_exists);
		return get_file(f->backup);
	}
	if (flags & O_EXCL) {
		const char *prefix = f->backup_link ? "/pr/store/.scst-pr-" : "/pr/.scst-pr-";

		f->tmp_creates++;
		KUNIT_EXPECT_EQ(test, flags, O_WRONLY | O_CREAT | O_EXCL);
		KUNIT_EXPECT_TRUE(test, strstarts(name, prefix));
		KUNIT_EXPECT_EQ(test, f->tmp_name[0], 0);
		if (f->reject_create)
			return ERR_PTR(-EEXIST);
		KUNIT_EXPECT_GT(test, strscpy(f->tmp_name, name, sizeof(f->tmp_name)), 0);
		file = f->primary_link ? f->backup : f->primary;
		set_nlink(file_inode(file), 1);
		return get_file(file);
	}
	if (!file)
		return ERR_PTR(-ENOENT);
	if (f->fail_primary_read && file == f->primary && (flags & O_ACCMODE) == O_RDONLY)
		return ERR_PTR(-EIO);
	if (flags & O_NOFOLLOW)
		return ERR_PTR(-ELOOP);
	if (flags & O_CREAT) {
		if (file == f->primary)
			f->primary_exists = true;
		else
			f->backup_exists = true;
	} else if (aptpl_file_size(name) == -ENOENT) {
		return ERR_PTR(-ENOENT);
	}
	return get_file(file);
}

static int aptpl_lookup(const char *name, unsigned int flags, struct path *path)
{
	struct kunit *test = kunit_get_current_test();
	struct aptpl_fixture *f = test->priv;
	const struct file *file = aptpl_file(name);
	const struct file *link;

	if (flags & LOOKUP_DIRECTORY) {
		KUNIT_EXPECT_STREQ(test, name, "/pr/");
		KUNIT_EXPECT_TRUE(test, flags & LOOKUP_FOLLOW);
		path->mnt = f->primary->f_path.mnt;
		path->dentry = f->primary->f_path.dentry->d_parent;
		path_get(path);
		return 0;
	}
	if (!file)
		return -ENOENT;
	link = file == f->primary ? f->primary_link : f->backup_link;
	if ((flags & LOOKUP_FOLLOW) || !strcmp(name, aptpl_backup_target))
		link = NULL;
	if (!link && aptpl_file_size(name) == -ENOENT)
		return -ENOENT;
	if (file == f->backup)
		f->backup_lookups++;
	else
		f->primary_lookups++;
	*path = link ? link->f_path : file->f_path;
	path_get(path);
	return 0;
}

/* The KUnit stub must match the mutable dentry argument of scst_pr_readlink(). */
/* cppcheck-suppress constParameterCallback symbolName=dentry */
static char *aptpl_readlink(struct dentry *dentry)
{
	struct kunit *test = kunit_get_current_test();
	const struct aptpl_fixture *f = test->priv;
	char *target;

	if (!f->backup_link)
		return ERR_PTR(-EINVAL);
	KUNIT_EXPECT_PTR_EQ(test, dentry, f->backup_link->f_path.dentry);
	target = kstrdup("store/target", GFP_KERNEL);
	return target ? target : ERR_PTR(-ENOMEM);
}

static struct dentry *aptpl_start_creating(const char *name, struct path *parent)
{
	struct kunit *test = kunit_get_current_test();
	const struct aptpl_fixture *f = test->priv;
	const struct file *target = f->primary_link ? f->backup : f->primary;

	if (target == f->primary)
		KUNIT_EXPECT_STREQ(test, name, "/pr/primary");
	else
		KUNIT_EXPECT_STREQ(test, name, f->backup_link ? aptpl_backup_target : "/pr/backup");

	/* Use a private inode for the lock and the target's dentry to identify the name. */
	*parent = f->link_parent->f_path;
	path_get(parent);
	inode_lock(parent->dentry->d_inode);
	return dget(target->f_path.dentry);
}

static void aptpl_end_creating(struct path *parent, struct dentry *child)
{
	dput(child);
	inode_unlock(parent->dentry->d_inode);
	path_put(parent);
}

static int aptpl_link(const struct file *file, const struct path *parent, struct dentry *child)
{
	const struct path target = { .mnt = parent->mnt, .dentry = child };
	struct kunit *test = kunit_get_current_test();
	struct aptpl_fixture *f = test->priv;
	bool *exists;

	KUNIT_EXPECT_TRUE(test, path_equal(parent, &f->link_parent->f_path));
	KUNIT_EXPECT_TRUE(test, pr_parent_write_locked(parent->dentry->d_inode));
	KUNIT_EXPECT_TRUE(test, path_equal(&target, &file->f_path));
	f->links++;
	if (f->tmpfile_error)
		KUNIT_EXPECT_NE(test, f->tmp_name[0], 0);
	if (file == f->primary) {
		KUNIT_EXPECT_NULL(test, f->primary_link);
		exists = &f->primary_exists;
	} else {
		KUNIT_EXPECT_PTR_EQ(test, file, f->backup);
		KUNIT_EXPECT_EQ(test, i_size_read(file_inode(file)), 20);
		KUNIT_EXPECT_FALSE(test, f->primary_exists);
		exists = &f->backup_exists;
	}
	if (f->reject_link)
		*exists = true;
	if (*exists)
		return -EEXIST;
	*exists = true;
	/* A named staging file now has both the temporary and published names. */
	if (f->tmp_name[0])
		inc_nlink(file_inode(file));
	return 0;
}

/* Anonymous shmem files have no directory entry to remove. */
static int aptpl_unlink(const struct path *path, const struct dentry *parent, const char *name)
{
	struct kunit *test = kunit_get_current_test();
	struct aptpl_fixture *f = test->priv;

	KUNIT_EXPECT_PTR_EQ(test, parent, path->dentry->d_parent);
	KUNIT_EXPECT_TRUE(test, pr_parent_write_locked(parent->d_inode));
	if (f->tmp_name[0] && name && !strcmp(name, f->tmp_name)) {
		const struct file *file = f->primary_link ? f->backup : f->primary;

		KUNIT_EXPECT_TRUE(test, path_equal(path, &file->f_path));
		drop_nlink(file_inode(file));
		f->tmp_name[0] = 0;
		f->tmp_unlinks++;
		return 0;
	}
	/* Only unlinking an ordinary file removes the peer's image. */
	f->unlinks++;
	if (path_equal(path, &f->primary->f_path)) {
		KUNIT_EXPECT_STREQ(test, name, f->dev.pr_file_name);
		f->primary_exists = false;
		f->primary_unlink_pending = true;
	} else {
		KUNIT_EXPECT_TRUE(test, path_equal(path, &f->backup->f_path));
		KUNIT_EXPECT_STREQ(test, name, f->dev.pr_file_name1);
		f->backup_exists = false;
	}
	return 0;
}

static int aptpl_sync_directory(const struct path *parent)
{
	struct kunit *test = kunit_get_current_test();
	struct aptpl_fixture *f = test->priv;

	KUNIT_EXPECT_FALSE(test, inode_is_locked(parent->dentry->d_inode));
	if (path_equal(parent, &f->link_parent->f_path)) {
		f->link_syncs++;
		KUNIT_EXPECT_EQ(test, f->link_syncs, f->links);
		KUNIT_EXPECT_FALSE(test, f->reject_link);
		return f->primary_link ? f->backup_sync_error : f->primary_sync_error;
	}
	KUNIT_EXPECT_PTR_EQ(test, parent->mnt, f->primary->f_path.mnt);
	if (!f->primary_exists && parent->dentry == f->primary->f_path.dentry->d_parent) {
		if (!f->dir_sync_error)
			f->primary_unlink_pending = false;
		if (f->dir_syncs == f->unlinks) {
			/* The backup must still contain the original registration. */
			KUNIT_EXPECT_GT(test, i_size_read(file_inode(f->backup)), 20);
			f->primary_retries++;
			return f->dir_sync_error;
		}
	}
	if (f->dir_syncs < f->unlinks) {
		f->dir_syncs++;
		KUNIT_EXPECT_EQ(test, f->dir_syncs, f->unlinks);
		return f->dir_sync_error;
	}

	/* Each anonymous file has a distinct parent, separate from the symlinks. */
	if (parent->dentry == f->primary->f_path.dentry->d_parent) {
		loff_t pos = 0;
		u8 first = 0;

		KUNIT_EXPECT_EQ(test, kernel_read(f->primary, &first, sizeof(first), &pos), 1);
		KUNIT_EXPECT_NE(test, first, 0);
		f->primary_syncs++;
		return f->primary_sync_error;
	}
	KUNIT_EXPECT_PTR_EQ(test, parent->dentry, f->backup->f_path.dentry->d_parent);
	f->backup_syncs++;
	return f->backup_sync_error;
}

static void aptpl_reconnect(struct kunit *test, struct aptpl_fixture *f, u16 rel_tgt_id,
			    u64 port_name)
{
	int res;

	f->tgt.rel_tgt_id = rel_tgt_id;
	put_unaligned_be64(port_name, f->tid + 8);
	mutex_lock(&scst_mutex);
	res = scst_pr_init_tgt_dev(&f->td);
	mutex_unlock(&scst_mutex);
	KUNIT_EXPECT_EQ(test, res, 0);
}

static void aptpl_prepare_files(struct kunit *test, u64 port_name)
{
	struct aptpl_fixture *f = test->priv;
	struct scst_device *dev = &f->dev;
	vma_flags_t flags = mk_vma_flags(VMA_NORESERVE_BIT);

	if (!IS_ENABLED(CONFIG_TMPFS))
		kunit_skip(test, "shmem file I/O requires CONFIG_TMPFS");
	f->primary = shmem_file_setup("primary", 0, flags);
	KUNIT_ASSERT_NOT_ERR_OR_NULL(test, f->primary);
	f->backup = shmem_file_setup("backup", 0, flags);
	KUNIT_ASSERT_NOT_ERR_OR_NULL(test, f->backup);
	f->link_parent = shmem_file_setup("parent", 0, flags);
	KUNIT_ASSERT_NOT_ERR_OR_NULL(test, f->link_parent);
	kunit_activate_static_stub(test, scst_file_or_bdev_size, aptpl_file_size);
	kunit_activate_static_stub(test, scst_filp_open, aptpl_open);
	kunit_activate_static_stub(test, scst_kern_path, aptpl_lookup);
	kunit_activate_static_stub(test, scst_unlink_locked, aptpl_unlink);
	kunit_activate_static_stub(test, scst_sync_directory, aptpl_sync_directory);
	kunit_activate_static_stub(test, scst_pr_readlink, aptpl_readlink);
	kunit_activate_static_stub(test, scst_start_creating_path, aptpl_start_creating);
	kunit_activate_static_stub(test, scst_link_locked, aptpl_link);
	kunit_activate_static_stub(test, scst_end_creating_path, aptpl_end_creating);
	/* Never let a failed stub allocation expose real files to O_TRUNC or unlink. */
	KUNIT_ASSERT_PTR_EQ(test, kunit_hooks.get_static_stub_address(test, scst_file_or_bdev_size),
			    &aptpl_file_size);
	KUNIT_ASSERT_PTR_EQ(test, kunit_hooks.get_static_stub_address(test, scst_filp_open),
			    &aptpl_open);
	KUNIT_ASSERT_PTR_EQ(test, kunit_hooks.get_static_stub_address(test, scst_kern_path),
			    &aptpl_lookup);
	KUNIT_ASSERT_PTR_EQ(test, kunit_hooks.get_static_stub_address(test, scst_unlink_locked),
			    &aptpl_unlink);
	KUNIT_ASSERT_PTR_EQ(test, kunit_hooks.get_static_stub_address(test, scst_sync_directory),
			    &aptpl_sync_directory);
	KUNIT_ASSERT_PTR_EQ(test, kunit_hooks.get_static_stub_address(test, scst_pr_readlink),
			    &aptpl_readlink);
	KUNIT_ASSERT_PTR_EQ(test,
			    kunit_hooks.get_static_stub_address(test, scst_start_creating_path),
			    &aptpl_start_creating);
	KUNIT_ASSERT_PTR_EQ(test, kunit_hooks.get_static_stub_address(test, scst_link_locked),
			    &aptpl_link);
	KUNIT_ASSERT_PTR_EQ(test, kunit_hooks.get_static_stub_address(test, scst_end_creating_path),
			    &aptpl_end_creating);

	dev->pr_file_name = kstrdup("/pr/primary", GFP_KERNEL);
	dev->pr_file_name1 = kstrdup("/pr/backup", GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, dev->pr_file_name);
	KUNIT_ASSERT_NOT_NULL(test, dev->pr_file_name1);
	put_unaligned_be64(port_name, f->tid + 8);
}

static void aptpl_prepare_registration(struct kunit *test, u64 port_name)
{
	struct aptpl_fixture *f = test->priv;

	aptpl_prepare_files(test, port_name);
	KUNIT_ASSERT_EQ(test, aptpl_store(f, "1"), 1);
	aptpl_register(f, 0, 1, false);
	KUNIT_ASSERT_EQ(test, f->cmd.status, SAM_STAT_GOOD);
	KUNIT_ASSERT_NOT_NULL(test, f->td.registrant);
}

static void aptpl_save_holder(struct kunit *test, u64 port_name)
{
	struct aptpl_fixture *f = test->priv;
	struct scst_device *dev = &f->dev;

	aptpl_prepare_registration(test, port_name);
	mutex_lock(&dev->dev_pr_mutex);
	scst_pr_set_holder(dev, f->td.registrant, SCOPE_LU, TYPE_EXCLUSIVE_ACCESS);
	scst_pr_sync_device_file(dev);
	mutex_unlock(&dev->dev_pr_mutex);
}

/* The peer has not been published or attached to a handler yet. */
static int aptpl_load_peer(struct scst_device *dev)
{
	int res;

	dev->pr_file_name = "peer-primary";
	dev->pr_file_name1 = "peer-backup";
	res = scst_pr_init_dev(dev);
	dev->pr_file_name = NULL;
	dev->pr_file_name1 = NULL;
	return res;
}

static struct aptpl_fixture *aptpl_restore(struct kunit *test, bool from_backup)
{
	struct aptpl_fixture *fresh;

	/* Only the file pair survives the controller change. */
	fresh = kunit_kzalloc(test, sizeof(*fresh), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, fresh);
	aptpl_init_device(fresh);
	KUNIT_EXPECT_EQ(test, aptpl_load_peer(&fresh->dev), 0);
	KUNIT_EXPECT_EQ(test, fresh->dev.pr_loaded_from_backup, from_backup);
	return fresh;
}

static void aptpl_reload(struct kunit *test)
{
	struct aptpl_fixture *f = test->priv, *fresh;
	const u64 port_name = 0x5102030405060708ULL;
	struct scst_device *dev;

	aptpl_save_holder(test, port_name);
	fresh = aptpl_restore(test, false);
	dev = &fresh->dev;
	KUNIT_EXPECT_TRUE(test, aptpl_report_active(fresh));
	KUNIT_EXPECT_TRUE(test, dev->pr_is_set);
	KUNIT_EXPECT_EQ(test, dev->pr_type, TYPE_EXCLUSIVE_ACCESS);
	KUNIT_EXPECT_NOT_NULL(test, dev->pr_holder);
	if (dev->pr_holder)
		KUNIT_EXPECT_EQ(test, be64_to_cpu(dev->pr_holder->key), 1ULL);

	/* Only the returning nexus should regain exclusive access. */
	fresh->cmd.cdb[0] = WRITE_10;
	aptpl_reconnect(test, fresh, 2, port_name);
	KUNIT_EXPECT_NULL(test, fresh->td.registrant);
	KUNIT_EXPECT_FALSE(test, scst_pr_is_cmd_allowed(&fresh->cmd));

	aptpl_reconnect(test, fresh, f->tgt.rel_tgt_id, port_name + 1);
	KUNIT_EXPECT_NULL(test, fresh->td.registrant);
	KUNIT_EXPECT_FALSE(test, scst_pr_is_cmd_allowed(&fresh->cmd));

	aptpl_reconnect(test, fresh, f->tgt.rel_tgt_id, port_name);
	KUNIT_EXPECT_PTR_EQ(test, dev->pr_holder, fresh->td.registrant);
	KUNIT_EXPECT_TRUE(test, scst_pr_is_cmd_allowed(&fresh->cmd));
	scst_pr_clear_dev(dev);
}

static void aptpl_named_primary(struct kunit *test)
{
	struct aptpl_fixture *f = test->priv, *fresh;
	struct scst_device *dev = &f->dev;
	u8 params[24] = {};

	/* NFS supports exclusive creation and hard links but not O_TMPFILE. */
	aptpl_prepare_files(test, 1);
	f->tmpfile_error = -EOPNOTSUPP;
	KUNIT_ASSERT_FALSE(test, dev->force_pr_aptpl);
	aptpl_register(f, 0, 1, true);
	KUNIT_ASSERT_EQ(test, f->cmd.status, SAM_STAT_GOOD);
	KUNIT_ASSERT_NOT_NULL(test, f->td.registrant);
	mutex_lock(&dev->dev_pr_mutex);
	scst_pr_sync_device_file(dev);
	mutex_unlock(&dev->dev_pr_mutex);
	KUNIT_ASSERT_TRUE(test, f->primary_exists);
	KUNIT_EXPECT_FALSE(test, f->backup_exists);
	KUNIT_EXPECT_EQ(test, f->tmp_creates, 1U);
	KUNIT_EXPECT_EQ(test, f->tmp_unlinks, 1U);
	KUNIT_EXPECT_EQ(test, f->links, 1U);
	KUNIT_EXPECT_EQ(test, file_inode(f->primary)->i_nlink, 1U);

	put_unaligned_be64(1, params);
	f->cmd.cdb[2] = TYPE_EXCLUSIVE_ACCESS;
	mutex_lock(&dev->dev_pr_mutex);
	scst_pr_reserve(&f->cmd, params, sizeof(params));
	scst_pr_sync_device_file(dev);
	mutex_unlock(&dev->dev_pr_mutex);
	KUNIT_ASSERT_EQ(test, f->cmd.status, SAM_STAT_GOOD);
	KUNIT_EXPECT_TRUE(test, f->backup_exists);
	KUNIT_EXPECT_EQ(test, f->tmp_creates, 1U);
	fresh = aptpl_restore(test, false);
	KUNIT_EXPECT_TRUE(test, fresh->dev.pr_aptpl);
	KUNIT_EXPECT_TRUE(test, fresh->dev.pr_is_set);
	KUNIT_EXPECT_EQ(test, fresh->dev.pr_type, TYPE_EXCLUSIVE_ACCESS);
	KUNIT_EXPECT_NOT_NULL(test, fresh->dev.pr_holder);
	if (fresh->dev.pr_holder)
		KUNIT_EXPECT_EQ(test, be64_to_cpu(fresh->dev.pr_holder->key), 1ULL);
	scst_pr_clear_dev(&fresh->dev);
}

static void aptpl_check_copies(struct kunit *test, bool reserved)
{
	struct aptpl_fixture *f = test->priv;
	int i;

	/* Read each copy as the primary. A fallback would mask a broken copy. */
	for (i = 0; i < 2; i++) {
		struct aptpl_fixture *fresh = aptpl_restore(test, false);
		struct scst_device *dev = &fresh->dev;

		KUNIT_EXPECT_GT_MSG(test, i_size_read(file_inode(f->primary)), 0,
				    "empty %s file", i ? "backup" : "primary");
		KUNIT_EXPECT_EQ_MSG(test, !!dev->pr_is_set, reserved, "copy %d", i);
		KUNIT_EXPECT_EQ_MSG(test, !!dev->pr_aptpl, reserved, "copy %d", i);
		if (reserved) {
			KUNIT_EXPECT_TRUE(test, list_is_singular(&dev->dev_registrants_list));
			KUNIT_EXPECT_NOT_NULL(test, dev->pr_holder);
			if (dev->pr_holder)
				KUNIT_EXPECT_EQ(test, be64_to_cpu(dev->pr_holder->key), 1ULL);
		} else {
			KUNIT_EXPECT_TRUE(test, list_empty(&dev->dev_registrants_list));
			KUNIT_EXPECT_NULL(test, dev->pr_holder);
		}
		scst_pr_clear_dev(dev);
		swap(f->primary, f->backup);
	}
}

static void aptpl_save_pair(struct kunit *test)
{
	struct aptpl_fixture *f = test->priv;
	struct scst_device *dev = &f->dev;

	aptpl_save_holder(test, 1);
	/* The second save backs up the active reservation. */
	mutex_lock(&dev->dev_pr_mutex);
	scst_pr_sync_device_file(dev);
	mutex_unlock(&dev->dev_pr_mutex);
}

static void aptpl_check_policy_change(struct kunit *test, bool force)
{
	struct aptpl_fixture *f = test->priv;
	const struct scst_device *dev = &f->dev;
	unsigned int write_opens = f->write_opens;

	KUNIT_ASSERT_EQ(test, aptpl_store(f, force ? "1" : "0"), 1);
	KUNIT_EXPECT_EQ(test, dev->force_pr_aptpl, force);
	KUNIT_EXPECT_TRUE(test, dev->pr_aptpl);
	KUNIT_EXPECT_TRUE(test, dev->pr_is_set);
	KUNIT_EXPECT_EQ(test, dev->pr_type, TYPE_EXCLUSIVE_ACCESS);
	KUNIT_ASSERT_NOT_NULL(test, f->td.registrant);
	KUNIT_EXPECT_PTR_EQ(test, dev->pr_holder, f->td.registrant);
	/* Saving the same holder again would leave both copies identical. */
	KUNIT_EXPECT_EQ(test, f->write_opens, write_opens);
	aptpl_check_copies(test, true);
}

static void aptpl_remove_holder(struct kunit *test, bool clear)
{
	struct aptpl_fixture *f = test->priv;
	struct scst_device *dev = &f->dev;
	u8 params[24] = {};

	aptpl_save_pair(test);
	f->primary_link = aptpl_symlink(test);
	f->backup_link = aptpl_symlink(test);
	aptpl_check_copies(test, true);
	KUNIT_ASSERT_GT(test, f->write_opens, 0U);
	aptpl_check_policy_change(test, false);
	aptpl_check_policy_change(test, true);

	put_unaligned_be64(1, params);
	mutex_lock(&dev->dev_pr_mutex);
	if (clear)
		scst_pr_clear(&f->cmd, params, sizeof(params));
	else
		scst_pr_register(&f->cmd, params, sizeof(params));
	if (f->cmd.status == SAM_STAT_GOOD)
		scst_pr_sync_device_file(dev);
	mutex_unlock(&dev->dev_pr_mutex);
	KUNIT_ASSERT_EQ(test, f->cmd.status, SAM_STAT_GOOD);
	KUNIT_EXPECT_NULL(test, f->td.registrant);
	KUNIT_EXPECT_FALSE(test, dev->pr_is_set);
	KUNIT_EXPECT_GT(test, f->primary_lookups, 0U);
	KUNIT_EXPECT_GT(test, f->backup_lookups, 0U);
	KUNIT_EXPECT_EQ(test, f->unlinks, 0U);
	aptpl_check_copies(test, false);
}

static void aptpl_last_unregister(struct kunit *test)
{
	aptpl_remove_holder(test, false);
}

static void aptpl_clear(struct kunit *test)
{
	aptpl_remove_holder(test, true);
}

static void aptpl_clear_named_files(struct kunit *test, unsigned int links)
{
	struct aptpl_fixture *f = test->priv;
	struct scst_device *dev = &f->dev;
	u8 params[24] = {};

	aptpl_save_pair(test);
	aptpl_check_copies(test, true);
	put_unaligned_be64(1, params);
	mutex_lock(&dev->dev_pr_mutex);
	set_nlink(file_inode(f->primary), links);
	set_nlink(file_inode(f->backup), links);
	scst_pr_clear(&f->cmd, params, sizeof(params));
	scst_pr_sync_device_file(dev);
	clear_nlink(file_inode(f->backup));
	clear_nlink(file_inode(f->primary));
	mutex_unlock(&dev->dev_pr_mutex);

	KUNIT_ASSERT_EQ(test, f->cmd.status, SAM_STAT_GOOD);
}

static void aptpl_clear_regular_files(struct kunit *test, int sync_error)
{
	struct aptpl_fixture *f = test->priv, *fresh;

	f->dir_sync_error = sync_error;
	aptpl_clear_named_files(test, 1);
	KUNIT_EXPECT_EQ(test, f->unlinks, sync_error ? 1U : 2U);
	KUNIT_EXPECT_EQ(test, f->dir_syncs, f->unlinks);
	KUNIT_EXPECT_FALSE(test, f->backup_exists);
	KUNIT_EXPECT_EQ(test, f->primary_exists, !!sync_error);
	/* Replay the old backup name if its removal did not reach disk. */
	if (sync_error)
		f->backup_exists = true;
	fresh = aptpl_restore(test, false);
	KUNIT_EXPECT_TRUE(test, list_empty(&fresh->dev.dev_registrants_list));
	KUNIT_EXPECT_NULL(test, fresh->dev.pr_holder);
	KUNIT_EXPECT_FALSE(test, fresh->dev.pr_is_set);
	KUNIT_EXPECT_FALSE(test, fresh->dev.pr_aptpl);
	scst_pr_clear_dev(&fresh->dev);
}

static void aptpl_clear_unlinked(struct kunit *test)
{
	aptpl_clear_regular_files(test, 0);
}

static void aptpl_clear_unsynced(struct kunit *test)
{
	aptpl_clear_regular_files(test, -EIO);
}

static void aptpl_clear_hard_links(struct kunit *test)
{
	struct aptpl_fixture *f = test->priv;

	aptpl_clear_named_files(test, 2);
	KUNIT_EXPECT_EQ(test, f->unlinks, 0U);
	KUNIT_EXPECT_EQ(test, f->dir_syncs, 0U);
	aptpl_check_copies(test, false);
}

static void aptpl_clear_failed_release(struct kunit *test, int sync_error)
{
	struct aptpl_fixture *f = test->priv, *fresh;
	u8 params[24] = {};

	/* Keep the old image in shmem to model replay of an unsynced unlink. */
	aptpl_save_holder(test, 1);
	f->backup_link = aptpl_symlink(test);
	f->dir_sync_error = sync_error;
	f->primary->f_mode &= ~FMODE_CAN_WRITE;
	put_unaligned_be64(1, params);
	f->cmd.cdb[2] = TYPE_EXCLUSIVE_ACCESS;
	mutex_lock(&f->dev.dev_pr_mutex);
	scst_pr_release(&f->cmd, params, sizeof(params));
	set_nlink(file_inode(f->primary), 1);
	scst_pr_sync_device_file(&f->dev);
	clear_nlink(file_inode(f->primary));
	mutex_unlock(&f->dev.dev_pr_mutex);

	KUNIT_ASSERT_EQ(test, f->cmd.status, SAM_STAT_GOOD);
	KUNIT_ASSERT_FALSE(test, f->dev.pr_is_set);
	KUNIT_ASSERT_NOT_NULL(test, f->td.registrant);
	KUNIT_EXPECT_EQ(test, f->unlinks, 1U);
	KUNIT_EXPECT_EQ(test, f->dir_syncs, 1U);
	KUNIT_EXPECT_EQ(test, f->primary_unlink_pending, !!sync_error);
	KUNIT_EXPECT_FALSE(test, f->primary_exists);
	KUNIT_EXPECT_TRUE(test, f->backup_exists);
	KUNIT_EXPECT_TRUE(test, f->dev.pr_loaded_from_backup);

	/* Syncing the backup through its symlink cannot commit the primary unlink. */
	f->dir_sync_error = 0;
	f->cmd.cdb[2] = 0;
	mutex_lock(&f->dev.dev_pr_mutex);
	scst_pr_clear(&f->cmd, params, sizeof(params));
	scst_pr_sync_device_file(&f->dev);
	mutex_unlock(&f->dev.dev_pr_mutex);
	KUNIT_ASSERT_EQ(test, f->cmd.status, SAM_STAT_GOOD);
	KUNIT_EXPECT_EQ(test, f->primary_retries, 1U);
	KUNIT_EXPECT_EQ(test, f->unlinks, 1U);
	KUNIT_EXPECT_TRUE(test, f->backup_exists);

	f->primary_exists = f->primary_unlink_pending;
	fresh = aptpl_restore(test, true);
	KUNIT_EXPECT_TRUE(test, list_empty(&fresh->dev.dev_registrants_list));
	KUNIT_EXPECT_FALSE(test, fresh->dev.pr_is_set);
	KUNIT_EXPECT_FALSE(test, fresh->dev.pr_aptpl);
	KUNIT_EXPECT_NULL(test, fresh->dev.pr_holder);
	scst_pr_clear_dev(&fresh->dev);
}

static void aptpl_failed_update(struct kunit *test)
{
	aptpl_clear_failed_release(test, 0);
}

static void aptpl_unsynced_update(struct kunit *test)
{
	aptpl_clear_failed_release(test, -EIO);
}

static void aptpl_recover_holder(struct kunit *test, bool from_backup)
{
	struct aptpl_fixture *f = test->priv;
	struct scst_device *dev = &f->dev;
	int res;

	mutex_lock(&scst_mutex);
	list_del_init(&f->td.dev_tgt_dev_list_entry);
	scst_pr_clear_tgt_dev(&f->td);
	res = scst_pr_init_dev(dev);
	mutex_unlock(&scst_mutex);
	KUNIT_ASSERT_EQ(test, res, 0);
	KUNIT_ASSERT_EQ(test, dev->pr_loaded_from_backup, from_backup);
	aptpl_reconnect(test, f, 1, 1);
	KUNIT_ASSERT_NOT_NULL(test, f->td.registrant);
	KUNIT_ASSERT_PTR_EQ(test, f->td.registrant, dev->pr_holder);
}

static void aptpl_clear_and_reload(struct kunit *test, u64 key, bool from_backup)
{
	struct aptpl_fixture *f = test->priv;
	struct scst_device *dev = &f->dev;
	u8 params[24] = {};
	int res;

	put_unaligned_be64(key, params);
	mutex_lock(&dev->dev_pr_mutex);
	scst_pr_clear(&f->cmd, params, sizeof(params));
	scst_pr_sync_device_file(dev);
	mutex_unlock(&dev->dev_pr_mutex);
	KUNIT_ASSERT_EQ(test, f->cmd.status, SAM_STAT_GOOD);
	/* Even a single-link recovery image must bypass the unlink path. */
	KUNIT_EXPECT_EQ(test, from_backup ? f->backup_lookups : f->primary_lookups, 0U);
	KUNIT_EXPECT_EQ(test, f->unlinks, 0U);

	mutex_lock(&dev->dev_pr_mutex);
	res = scst_pr_init_dev(dev);
	mutex_unlock(&dev->dev_pr_mutex);
	KUNIT_ASSERT_EQ(test, res, 0);
	KUNIT_EXPECT_EQ(test, dev->pr_loaded_from_backup, from_backup);
	KUNIT_EXPECT_TRUE(test, list_empty(&dev->dev_registrants_list));
	KUNIT_EXPECT_FALSE(test, dev->pr_aptpl);
	KUNIT_EXPECT_FALSE(test, dev->pr_is_set);
	KUNIT_EXPECT_NULL(test, dev->pr_holder);
}

static void aptpl_clear_interrupted_save(struct kunit *test, bool from_backup)
{
	struct aptpl_fixture *f = test->priv;
	struct file *unsigned_file;
	loff_t pos = 0;
	u64 sign = 0;

	/* Model an interruption before signing one of the two images. */
	aptpl_save_pair(test);
	unsigned_file = from_backup ? f->primary : f->backup;
	KUNIT_ASSERT_EQ(test, kernel_write(unsigned_file, &sign, sizeof(sign), &pos), sizeof(sign));
	aptpl_recover_holder(test, from_backup);
	aptpl_clear_and_reload(test, 1, from_backup);
	pos = 0;
	KUNIT_ASSERT_EQ(test, kernel_read(unsigned_file, &sign, sizeof(sign), &pos), sizeof(sign));
	KUNIT_EXPECT_EQ(test, sign, 0ULL);
}

static void aptpl_clear_after_recovery(struct kunit *test)
{
	aptpl_clear_interrupted_save(test, true);
}

static void aptpl_clear_unsigned_backup(struct kunit *test)
{
	aptpl_clear_interrupted_save(test, false);
}

static ssize_t aptpl_short_write(struct kiocb *iocb, struct iov_iter *iter)
{
	struct aptpl_fixture *f = kunit_get_current_test()->priv;

	/* Observe the namespace before the first byte or any error cleanup. */
	if (f->peer)
		f->peer_result = aptpl_load_peer(f->peer);
	iov_iter_truncate(iter, 1);
	return f->saved_ops->write_iter(iocb, iter);
}

static void aptpl_fail_write(struct aptpl_fixture *f, struct file *file)
{
	static const struct file_operations short_ops = {
		.write_iter = aptpl_short_write,
	};

	mutex_lock(&f->dev.dev_pr_mutex);
	f->saved_ops = file->f_op;
	file->f_op = &short_ops;
	scst_pr_sync_device_file(&f->dev);
	file->f_op = f->saved_ops;
	mutex_unlock(&f->dev.dev_pr_mutex);
}

static void aptpl_failed_first_save(struct kunit *test)
{
	struct aptpl_fixture *f = test->priv, *fresh;
	loff_t pos = 0;
	u8 first;

	/* Only the primary symlink exists when the first REGISTER arrives. */
	aptpl_prepare_registration(test, 1);
	f->primary_link = aptpl_symlink(test);
	aptpl_fail_write(f, f->primary);
	KUNIT_EXPECT_EQ(test, f->links, 1U);
	KUNIT_ASSERT_EQ(test, kernel_read(f->primary, &first, sizeof(first), &pos), 1);
	KUNIT_ASSERT_EQ(test, first, 0);
	KUNIT_EXPECT_EQ(test, f->unlinks, 0U);

	/* Restart without another sync or CLEAR. */
	fresh = aptpl_restore(test, true);
	KUNIT_EXPECT_TRUE(test, list_empty(&fresh->dev.dev_registrants_list));
	KUNIT_EXPECT_FALSE(test, fresh->dev.pr_aptpl);
	KUNIT_EXPECT_FALSE(test, fresh->dev.pr_is_set);
	KUNIT_EXPECT_NULL(test, fresh->dev.pr_holder);
	scst_pr_clear_dev(&fresh->dev);
}

static void aptpl_failed_first_backup(struct kunit *test)
{
	struct aptpl_fixture *f = test->priv, *fresh;

	/* Both names are dangling links. Fail while creating the .1 target. */
	aptpl_prepare_registration(test, 1);
	f->primary_link = aptpl_symlink(test);
	f->backup_link = aptpl_symlink(test);
	aptpl_fail_write(f, f->backup);
	KUNIT_EXPECT_EQ(test, i_size_read(file_inode(f->backup)), 1);
	KUNIT_EXPECT_EQ(test, i_size_read(file_inode(f->primary)), 0);
	KUNIT_EXPECT_FALSE(test, f->backup_exists);
	KUNIT_EXPECT_EQ(test, f->links, 0U);
	KUNIT_EXPECT_EQ(test, f->unlinks, 0U);

	/* The open file still holds the partial header, but neither name resolves. */
	fresh = aptpl_restore(test, false);
	KUNIT_EXPECT_TRUE(test, list_empty(&fresh->dev.dev_registrants_list));
	KUNIT_EXPECT_FALSE(test, fresh->dev.pr_aptpl);
	KUNIT_EXPECT_FALSE(test, fresh->dev.pr_is_set);
	KUNIT_EXPECT_NULL(test, fresh->dev.pr_holder);
	scst_pr_clear_dev(&fresh->dev);
}

static void aptpl_named_backup_short_write(struct kunit *test)
{
	struct aptpl_fixture *f = test->priv;

	aptpl_prepare_registration(test, 1);
	f->tmpfile_error = -EOPNOTSUPP;
	f->primary_link = aptpl_symlink(test);
	f->backup_link = aptpl_symlink(test);
	aptpl_fail_write(f, f->backup);
	KUNIT_EXPECT_EQ(test, f->tmp_creates, 1U);
	KUNIT_EXPECT_EQ(test, f->tmp_unlinks, 1U);
	KUNIT_EXPECT_EQ(test, f->links, 0U);
	KUNIT_EXPECT_EQ(test, file_inode(f->backup)->i_nlink, 0U);
	KUNIT_EXPECT_FALSE(test, f->backup_exists);
	KUNIT_EXPECT_FALSE(test, f->primary_exists);
}

static void aptpl_named_primary_collisions(struct kunit *test)
{
	struct aptpl_fixture *f = test->priv;

	aptpl_prepare_registration(test, 1);
	/* Only lack of filesystem support should select the named path. */
	f->tmpfile_error = -EACCES;
	mutex_lock(&f->dev.dev_pr_mutex);
	scst_pr_sync_device_file(&f->dev);
	mutex_unlock(&f->dev.dev_pr_mutex);
	KUNIT_EXPECT_EQ(test, f->tmp_creates, 0U);
	KUNIT_EXPECT_FALSE(test, f->primary_exists);

	f->tmpfile_error = -EOPNOTSUPP;
	f->reject_create = true;
	mutex_lock(&f->dev.dev_pr_mutex);
	scst_pr_sync_device_file(&f->dev);
	mutex_unlock(&f->dev.dev_pr_mutex);
	KUNIT_EXPECT_EQ(test, f->tmp_creates, 1U);
	KUNIT_EXPECT_EQ(test, f->tmp_unlinks, 0U);
	KUNIT_EXPECT_EQ(test, f->links, 0U);
	KUNIT_EXPECT_FALSE(test, f->primary_exists);

	/* A collision at publication must only remove our temporary name. */
	f->reject_create = false;
	f->reject_link = true;
	mutex_lock(&f->dev.dev_pr_mutex);
	scst_pr_sync_device_file(&f->dev);
	mutex_unlock(&f->dev.dev_pr_mutex);
	KUNIT_EXPECT_EQ(test, f->tmp_creates, 2U);
	KUNIT_EXPECT_EQ(test, f->tmp_unlinks, 1U);
	KUNIT_EXPECT_EQ(test, f->links, 1U);
	KUNIT_EXPECT_EQ(test, file_inode(f->primary)->i_nlink, 0U);
	KUNIT_EXPECT_EQ(test, f->primary_lookups, 0U);
	KUNIT_EXPECT_EQ(test, f->unlinks, 0U);
	KUNIT_EXPECT_TRUE(test, f->primary_exists);
}

static void aptpl_fenced_first_backup(struct kunit *test)
{
	struct aptpl_fixture *f = test->priv;
	struct aptpl_fixture *fresh;
	struct scst_device *peer;

	aptpl_prepare_registration(test, 1);
	f->primary_link = aptpl_symlink(test);
	fresh = kunit_kzalloc(test, sizeof(*fresh), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, fresh);
	aptpl_init_device(fresh);
	peer = &fresh->dev;

	/* An existing zero-byte .1 must still fail validation. */
	f->backup_exists = true;
	KUNIT_EXPECT_EQ(test, aptpl_load_peer(peer), -EINVAL);
	f->backup_exists = false;

	/* A takeover after open but before write must see a missing pair. */
	f->peer = peer;
	f->peer_result = -EINPROGRESS;
	aptpl_fail_write(f, f->backup);
	f->peer = NULL;
	KUNIT_EXPECT_EQ(test, f->peer_result, 0);
	KUNIT_EXPECT_FALSE(test, peer->pr_loaded_from_backup);
	KUNIT_EXPECT_TRUE(test, list_empty(&peer->dev_registrants_list));
	KUNIT_EXPECT_FALSE(test, f->backup_exists);
	KUNIT_EXPECT_FALSE(test, f->primary_exists);
	KUNIT_EXPECT_EQ(test, f->links, 0U);
	scst_pr_clear_dev(peer);
}

static ssize_t aptpl_seed_write(struct kiocb *iocb, struct iov_iter *iter)
{
	const struct aptpl_fixture *f = kunit_get_current_test()->priv;

	return f->saved_ops->write_iter(iocb, iter);
}

static int aptpl_observe_primary(struct file *file, loff_t start, loff_t end, int datasync)
{
	struct kunit *test = kunit_get_current_test();
	struct aptpl_fixture *f = test->priv;
	int res;

	res = f->saved_ops->fsync(file, start, end, datasync);
	f->syncs++;
	KUNIT_EXPECT_FALSE(test, f->primary_exists);
	KUNIT_EXPECT_EQ(test, f->links, 0U);
	/* The first sync has flushed the records but the signature is still zero. */
	if (f->syncs == 1)
		f->peer_result = aptpl_load_peer(f->peer);
	return res;
}

static void aptpl_fenced_first_primary(struct kunit *test)
{
	static const struct file_operations ops = {
		.write_iter = aptpl_seed_write,
		.fsync = aptpl_observe_primary,
	};
	struct aptpl_fixture *f = test->priv, *fresh;

	aptpl_prepare_registration(test, 1);
	fresh = kunit_kzalloc(test, sizeof(*fresh), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, fresh);
	aptpl_init_device(fresh);
	f->peer = &fresh->dev;
	f->peer_result = -EINPROGRESS;
	mutex_lock(&f->dev.dev_pr_mutex);
	f->saved_ops = f->primary->f_op;
	f->primary->f_op = &ops;
	scst_pr_sync_device_file(&f->dev);
	f->primary->f_op = f->saved_ops;
	mutex_unlock(&f->dev.dev_pr_mutex);

	KUNIT_EXPECT_EQ(test, f->peer_result, 0);
	KUNIT_EXPECT_TRUE(test, list_empty(&f->peer->dev_registrants_list));
	KUNIT_EXPECT_FALSE(test, f->peer->pr_aptpl);
	scst_pr_clear_dev(f->peer);
	f->peer = NULL;

	KUNIT_EXPECT_EQ(test, f->syncs, 2U);
	KUNIT_EXPECT_EQ(test, f->links, 1U);
	KUNIT_EXPECT_EQ(test, f->link_syncs, 1U);
	KUNIT_EXPECT_TRUE(test, f->primary_exists);
	KUNIT_EXPECT_FALSE(test, f->backup_exists);
	fresh = aptpl_restore(test, false);
	KUNIT_EXPECT_TRUE(test, list_is_singular(&fresh->dev.dev_registrants_list));
	KUNIT_EXPECT_TRUE(test, fresh->dev.pr_aptpl);
	scst_pr_clear_dev(&fresh->dev);
}

static void aptpl_primary_link_collision(struct kunit *test)
{
	struct aptpl_fixture *f = test->priv;

	aptpl_prepare_registration(test, 1);
	/* A competing writer owns the name by the time link returns. */
	f->reject_link = true;
	mutex_lock(&f->dev.dev_pr_mutex);
	set_nlink(file_inode(f->primary), 1);
	scst_pr_sync_device_file(&f->dev);
	clear_nlink(file_inode(f->primary));
	mutex_unlock(&f->dev.dev_pr_mutex);
	KUNIT_EXPECT_EQ(test, f->links, 1U);
	KUNIT_EXPECT_EQ(test, f->link_syncs, 0U);
	KUNIT_EXPECT_FALSE(test, inode_is_locked(file_inode(f->link_parent)));
	KUNIT_EXPECT_TRUE(test, f->primary_exists);
	KUNIT_EXPECT_FALSE(test, f->backup_exists);
	KUNIT_EXPECT_EQ(test, f->primary_lookups, 0U);
	KUNIT_EXPECT_EQ(test, f->unlinks, 0U);
}

static int aptpl_fail_fsync(struct file *file, loff_t start, loff_t end, int datasync)
{
	struct aptpl_fixture *f = kunit_get_current_test()->priv;

	f->syncs++;
	return -EIO;
}

static void aptpl_unsynced_first_backup(struct kunit *test)
{
	static const struct file_operations ops = {
		.write_iter = aptpl_seed_write,
		.fsync = aptpl_fail_fsync,
	};
	struct aptpl_fixture *f = test->priv;

	aptpl_prepare_registration(test, 1);
	f->primary_link = aptpl_symlink(test);
	mutex_lock(&f->dev.dev_pr_mutex);
	f->saved_ops = f->backup->f_op;
	f->backup->f_op = &ops;
	scst_pr_sync_device_file(&f->dev);
	f->backup->f_op = f->saved_ops;
	mutex_unlock(&f->dev.dev_pr_mutex);
	KUNIT_EXPECT_EQ(test, f->syncs, 1U);
	KUNIT_EXPECT_EQ(test, f->links, 0U);
	KUNIT_EXPECT_FALSE(test, f->backup_exists);
	KUNIT_EXPECT_FALSE(test, f->primary_exists);
}

static void aptpl_unsynced_backup_directory(struct kunit *test)
{
	struct aptpl_fixture *f = test->priv;

	aptpl_prepare_registration(test, 1);
	f->primary_link = aptpl_symlink(test);
	f->backup_link = aptpl_symlink(test);
	f->backup_sync_error = -EIO;
	mutex_lock(&f->dev.dev_pr_mutex);
	scst_pr_sync_device_file(&f->dev);
	mutex_unlock(&f->dev.dev_pr_mutex);

	/* The backup is visible but not durable. Do not follow the primary symlink. */
	KUNIT_EXPECT_EQ(test, f->links, 1U);
	KUNIT_EXPECT_EQ(test, f->link_syncs, 1U);
	KUNIT_EXPECT_TRUE(test, f->backup_exists);
	KUNIT_EXPECT_EQ(test, f->write_opens, 1U);
	KUNIT_EXPECT_FALSE(test, f->primary_exists);

	/* A visible .1 must still pass the failed sync on the next save. */
	mutex_lock(&f->dev.dev_pr_mutex);
	scst_pr_set_holder(&f->dev, f->td.registrant, SCOPE_LU, TYPE_EXCLUSIVE_ACCESS);
	scst_pr_sync_device_file(&f->dev);
	mutex_unlock(&f->dev.dev_pr_mutex);
	KUNIT_EXPECT_EQ(test, f->links, 1U);
	KUNIT_EXPECT_EQ(test, f->backup_syncs, 1U);
	KUNIT_EXPECT_EQ(test, f->write_opens, 1U);
	KUNIT_EXPECT_FALSE(test, f->primary_exists);

	f->backup_sync_error = 0;
	mutex_lock(&f->dev.dev_pr_mutex);
	scst_pr_sync_device_file(&f->dev);
	mutex_unlock(&f->dev.dev_pr_mutex);
	KUNIT_EXPECT_EQ(test, f->links, 1U);
	KUNIT_EXPECT_EQ(test, f->backup_syncs, 2U);
	KUNIT_EXPECT_EQ(test, f->primary_syncs, 1U);
	KUNIT_EXPECT_TRUE(test, f->primary_exists);
	aptpl_recover_holder(test, false);
}

static void aptpl_unsynced_primary_directory(struct kunit *test)
{
	struct aptpl_fixture *f = test->priv, *fresh;

	aptpl_prepare_registration(test, 1);
	f->primary_link = aptpl_symlink(test);
	f->primary_sync_error = -EIO;
	mutex_lock(&f->dev.dev_pr_mutex);
	scst_pr_sync_device_file(&f->dev);
	mutex_unlock(&f->dev.dev_pr_mutex);
	KUNIT_EXPECT_EQ(test, f->link_syncs, 1U);
	KUNIT_EXPECT_EQ(test, f->primary_syncs, 1U);
	KUNIT_EXPECT_TRUE(test, f->primary_exists);
	KUNIT_EXPECT_TRUE(test, f->dev.pr_loaded_from_backup);

	/* Do not truncate the durable backup while the primary name can disappear. */
	mutex_lock(&f->dev.dev_pr_mutex);
	scst_pr_sync_device_file(&f->dev);
	mutex_unlock(&f->dev.dev_pr_mutex);
	KUNIT_EXPECT_EQ(test, f->primary_syncs, 2U);
	KUNIT_EXPECT_EQ(test, f->write_opens, 2U);
	KUNIT_EXPECT_TRUE(test, f->dev.pr_loaded_from_backup);

	f->primary_sync_error = 0;
	mutex_lock(&f->dev.dev_pr_mutex);
	scst_pr_sync_device_file(&f->dev);
	mutex_unlock(&f->dev.dev_pr_mutex);
	KUNIT_EXPECT_FALSE(test, f->dev.pr_loaded_from_backup);
	KUNIT_EXPECT_EQ(test, f->backup_syncs, 1U);
	fresh = aptpl_restore(test, false);
	KUNIT_EXPECT_TRUE(test, list_is_singular(&fresh->dev.dev_registrants_list));
	scst_pr_clear_dev(&fresh->dev);
}

static void aptpl_unsynced_primary_reload(struct kunit *test)
{
	struct aptpl_fixture *f = test->priv;

	f->primary_sync_error = -EIO;
	aptpl_save_holder(test, 1);
	KUNIT_EXPECT_EQ(test, f->link_syncs, 1U);
	KUNIT_EXPECT_TRUE(test, f->primary_exists);
	KUNIT_EXPECT_FALSE(test, f->backup_exists);
	aptpl_recover_holder(test, false);

	/* A reload sees the signed primary but cannot tell if its name is durable. */
	mutex_lock(&f->dev.dev_pr_mutex);
	scst_pr_sync_device_file(&f->dev);
	mutex_unlock(&f->dev.dev_pr_mutex);
	KUNIT_EXPECT_EQ(test, f->primary_syncs, 1U);
	KUNIT_EXPECT_FALSE(test, f->backup_exists);
	KUNIT_EXPECT_EQ(test, f->write_opens, 1U);
}

static void aptpl_unsynced_rotation(struct kunit *test)
{
	struct aptpl_fixture *f = test->priv;

	aptpl_save_holder(test, 1);
	KUNIT_ASSERT_FALSE(test, f->backup_exists);
	f->backup_sync_error = -EIO;
	mutex_lock(&f->dev.dev_pr_mutex);
	scst_pr_sync_device_file(&f->dev);
	mutex_unlock(&f->dev.dev_pr_mutex);
	KUNIT_EXPECT_TRUE(test, f->backup_exists);
	KUNIT_EXPECT_EQ(test, f->backup_syncs, 1U);
	KUNIT_EXPECT_EQ(test, f->write_opens, 2U);
	aptpl_recover_holder(test, false);
}

static void aptpl_backup_link_collision(struct kunit *test)
{
	struct aptpl_fixture *f = test->priv;

	aptpl_prepare_registration(test, 1);
	f->primary_link = aptpl_symlink(test);
	f->backup_link = aptpl_symlink(test);
	f->reject_link = true;
	mutex_lock(&f->dev.dev_pr_mutex);
	/* The competing writer owns the regular file behind the symlink. */
	set_nlink(file_inode(f->backup), 1);
	scst_pr_sync_device_file(&f->dev);
	clear_nlink(file_inode(f->backup));
	mutex_unlock(&f->dev.dev_pr_mutex);
	KUNIT_EXPECT_EQ(test, f->links, 1U);
	KUNIT_EXPECT_EQ(test, f->link_syncs, 0U);
	KUNIT_EXPECT_FALSE(test, f->primary_exists);
	KUNIT_EXPECT_TRUE(test, f->backup_exists);
	KUNIT_EXPECT_EQ(test, f->unlinks, 0U);
}

static void aptpl_clear_failed_rotation(struct kunit *test)
{
	struct aptpl_fixture *f = test->priv;
	struct scst_device *dev = &f->dev;
	loff_t pos = 0;
	u8 first;

	/* Load the backup while the signed primary is temporarily unreadable. */
	aptpl_save_pair(test);
	f->fail_primary_read = true;
	aptpl_recover_holder(test, true);
	f->fail_primary_read = false;

	/* The next REGISTER reads the primary but leaves the backup unsigned. */
	aptpl_register(f, 1, 2, true);
	KUNIT_ASSERT_EQ(test, f->cmd.status, SAM_STAT_GOOD);
	KUNIT_ASSERT_NOT_NULL(test, f->td.registrant);
	aptpl_fail_write(f, f->backup);
	KUNIT_ASSERT_EQ(test, kernel_read(f->backup, &first, sizeof(first), &pos), 1);
	KUNIT_ASSERT_EQ(test, first, 0);
	KUNIT_EXPECT_FALSE(test, dev->pr_loaded_from_backup);

	/* CLEAR must protect the primary without an intervening reload. */
	aptpl_clear_and_reload(test, 2, false);
}

static struct kunit_case aptpl_cases[] = {
	KUNIT_CASE(aptpl_policy),
	KUNIT_CASE_PARAM(aptpl_register_and_ignore, aptpl_gen_params),
	KUNIT_CASE_PARAM(aptpl_register_and_move, aptpl_gen_params),
	KUNIT_CASE(aptpl_rejected_updates),
	KUNIT_CASE(aptpl_busy),
	KUNIT_CASE(aptpl_cluster_mode),
	KUNIT_CASE(aptpl_reload),
	KUNIT_CASE(aptpl_named_primary),
	KUNIT_CASE(aptpl_named_primary_collisions),
	KUNIT_CASE(aptpl_named_backup_short_write),
	KUNIT_CASE(aptpl_last_unregister),
	KUNIT_CASE(aptpl_clear),
	KUNIT_CASE(aptpl_clear_unlinked),
	KUNIT_CASE(aptpl_clear_unsynced),
	KUNIT_CASE(aptpl_clear_hard_links),
	KUNIT_CASE(aptpl_failed_update),
	KUNIT_CASE(aptpl_unsynced_update),
	KUNIT_CASE(aptpl_clear_after_recovery),
	KUNIT_CASE(aptpl_clear_unsigned_backup),
	KUNIT_CASE(aptpl_failed_first_save),
	KUNIT_CASE(aptpl_failed_first_backup),
	KUNIT_CASE(aptpl_fenced_first_backup),
	KUNIT_CASE(aptpl_fenced_first_primary),
	KUNIT_CASE(aptpl_primary_link_collision),
	KUNIT_CASE(aptpl_unsynced_first_backup),
	KUNIT_CASE(aptpl_unsynced_backup_directory),
	KUNIT_CASE(aptpl_unsynced_primary_directory),
	KUNIT_CASE(aptpl_unsynced_primary_reload),
	KUNIT_CASE(aptpl_unsynced_rotation),
	KUNIT_CASE(aptpl_backup_link_collision),
	KUNIT_CASE(aptpl_clear_failed_rotation),
	{}
};

scst_kunit_suite(aptpl_suite, "LIB", "-aptpl",
		 .init = aptpl_init,
		 .exit = aptpl_exit,
		 .test_cases = aptpl_cases,
);
