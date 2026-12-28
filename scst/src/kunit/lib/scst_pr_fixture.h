/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef SCST_PR_FIXTURE_H
#define SCST_PR_FIXTURE_H

#include <linux/fs.h>
#include <linux/lockdep.h>

static inline bool pr_parent_write_locked(struct inode *dir)
{
#ifdef CONFIG_LOCKDEP
	int held = lockdep_is_held_type(&dir->i_rwsem, 0);

	if (held != LOCK_STATE_UNKNOWN)
		return held == LOCK_STATE_HELD;
#endif
	/* Only a writer can exclude a reader on the fixture's private shmem inode. */
	if (!inode_trylock_shared(dir))
		return true;
	inode_unlock_shared(dir);
	return false;
}

#endif /* SCST_PR_FIXTURE_H */
