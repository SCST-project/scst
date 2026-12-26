/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef SCST_PRES_TEST_H
#define SCST_PRES_TEST_H

#include "scst_test.h"

#ifdef SCST_KUNIT_ENABLED
int scst_pr_write_empty_header(struct file *file);
#endif

#endif /* SCST_PRES_TEST_H */
