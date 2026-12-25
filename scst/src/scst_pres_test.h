/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef SCST_PRES_TEST_H
#define SCST_PRES_TEST_H

#include "scst_test.h"

#ifdef SCST_KUNIT_ENABLED
struct scst_dev_registrant *scst_pr_alloc_registrant(u32 tid_len, u16 rel_tgt_id,
						     __be64 key, gfp_t gfp_flags);
#endif

#endif /* SCST_PRES_TEST_H */
