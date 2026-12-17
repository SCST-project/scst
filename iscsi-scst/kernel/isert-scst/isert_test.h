/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef SCST_ISERT_TEST_H
#define SCST_ISERT_TEST_H

#ifdef INSIDE_KERNEL_TREE
#include "../../scst_test.h"
#else
#include "../../../scst/src/scst_test.h"
#endif

#ifdef SCST_KUNIT_ENABLED

struct iscsi_cmnd;

void isert_req_release_force(struct iscsi_cmnd *req);

#endif /* SCST_KUNIT_ENABLED */
#endif /* SCST_ISERT_TEST_H */
