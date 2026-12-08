/*
 * Retain the original licensing text; SPDX conversion requires a separate license audit.
 */
/* checkpatch-suppress-file SPDX_LICENSE_TAG ; See the contract above. */
#ifndef SCST_QLA2XXX_H
#define SCST_QLA2XXX_H

#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/version.h>

struct scst_tgt;
struct qla_tgt;
#if LINUX_VERSION_CODE < KERNEL_VERSION(3, 12, 0) &&	\
	!(defined(RHEL_MAJOR) && RHEL_MAJOR - 0 >= 7)
#define QLT_USE_PERCPU_IDA 0
#define QLT_USE_SBITMAP 0
#include <linux/bitmap.h>
#elif LINUX_VERSION_CODE < KERNEL_VERSION(4, 19, 0) &&	\
	!(defined(RHEL_MAJOR) && RHEL_MAJOR - 0 >= 8)
#define QLT_USE_PERCPU_IDA 1
#define QLT_USE_SBITMAP 0
/* See also commit 798ab48eecdf ("idr: Percpu ida") # v3.12 */
#include <linux/percpu_ida.h>
#else
#define QLT_USE_PERCPU_IDA 0
#define QLT_USE_SBITMAP 1
/* See also commit 693ba15c9202 ("scsi: Remove percpu_ida") # v4.19. */
#include <linux/sbitmap.h>
#endif

/* Driver version number */
#define Q2T_VERSION(a, b, c, d)	(((a) << 030) + ((b) << 020) + (c) << 010 + (d))
#define Q2T_VERSION_CODE	Q2T_VERSION(3, 11, 0, 0)
#define Q2T_VERSION_STRING	"3.11.0-pre"

#define SQA_DEFAULT_TAGS 2048

size_t qlt_add_vtarget(u64 port_name, u64 node_name, u64 parent_host);
size_t qlt_del_vtarget(u64 port_name);

struct sqa_scst_tgt {
	struct list_head list;
	struct scst_tgt *scst_tgt;
	struct qla_tgt *qla_tgt;
	/*
	 * Serializes enable/disable against each other and against the
	 * stop paths in this driver; stop_requests is changed under it.
	 */
	struct mutex enable_mutex;
	/*
	 * Number of pending stops; enables are refused while nonzero. Each
	 * stop path removes only its own request, and only if it fails.
	 */
	unsigned int stop_requests;
	/*
	 * Copies of the port name and of whether this is an NPIV port, so a
	 * lookup by WWN need not follow qla_tgt, which qlt_release() frees on
	 * physical port removal while the sqa_tgt stays on sqa_tgt_glist.
	 */
	u64 wwpn;
	bool npiv;
	/*
	 * Unique per sqa_tgt, assigned under sqa_mutex. Starts at 1 and is
	 * 64-bit, so it doesn't wrap back to 0 in practice.
	 */
	u64 id;
	void *tgt_cmd_map;
#if QLT_USE_PERCPU_IDA
	struct percpu_ida tgt_tag_pool;
#elif QLT_USE_SBITMAP
	struct sbitmap_queue tgt_tag_pool;
#else
	unsigned long *tgt_tag_pool;
	unsigned int tag_num;
#endif
};

#endif /* SCST_QLA2XXX_H */
