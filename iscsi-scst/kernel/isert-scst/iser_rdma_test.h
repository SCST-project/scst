/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef SCST_ISER_RDMA_TEST_H
#define SCST_ISER_RDMA_TEST_H

#ifdef INSIDE_KERNEL_TREE
#include "../../scst_test.h"
#else
#include "../../../scst/src/scst_test.h"
#endif

#ifdef SCST_KUNIT_ENABLED

struct ib_wc;
struct isert_conn;
struct isert_cq;
struct isert_wr;

int isert_poll_cq(struct isert_cq *cq);
void isert_handle_wc(struct ib_wc *wc);
void isert_handle_wc_error(struct ib_wc *wc);
bool isert_sq_reserve(struct isert_conn *isert_conn, int num_wr);
void isert_sq_complete(struct isert_wr *wr);
void isert_rdma_rd_failed(struct isert_wr *wr);

#endif /* SCST_KUNIT_ENABLED */
#endif /* SCST_ISER_RDMA_TEST_H */
