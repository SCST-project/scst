# SPDX-License-Identifier: GPL-2.0-only
# Test objects relative to each owning module; shared by both Kbuild modes.

scst-kunit-scst := \
	kunit/alua/suites/scst_kunit_alua.o \
	kunit/cdb/suites/scst_kunit_cdb.o \
	kunit/cdb/suites/scst_kunit_tape.o \
	kunit/cm/suites/scst_kunit_cm.o \
	kunit/event/scst_event_fixture.o \
	kunit/event/suites/scst_kunit_event_import.o \
	kunit/event/suites/scst_kunit_event_delivery.o \
	kunit/lib/suites/scst_kunit_capacity.o \
	kunit/lib/suites/scst_kunit_pr_ports.o \
	kunit/lib/suites/scst_kunit_lib.o \
	kunit/lib/suites/scst_kunit_pr_full_status.o \
	kunit/lib/suites/scst_kunit_percpu_ref.o \
	kunit/lib/suites/scst_kunit_pr_file.o \
	kunit/lib/suites/scst_kunit_sgv.o \
	kunit/lib/suites/scst_kunit_pr_state.o \
	kunit/lib/suites/scst_kunit_write_same.o \
	kunit/lifecycle/suites/scst_kunit_lifecycle.o \
	kunit/lifecycle/suites/scst_kunit_blocking.o \
	kunit/order/suites/scst_kunit_order.o \
	kunit/tm/suites/scst_kunit_tm.o \
	kunit/unmap/suites/scst_kunit_unmap.o

scst-kunit-fcst := kunit/ft_response_test.o

scst-kunit-iscsi-scst := \
	kunit/suites/iscsi_close_test.o \
	kunit/suites/iscsi_tx_test.o

scst-kunit-isert-scst := \
	kunit/suites/iser_cq_test.o \
	kunit/suites/iser_rd_test.o \
	kunit/suites/iser_sq_test.o

scst-kunit-qla2x00tgt := \
	kunit/suites/scst_qla_pool_test.o

scst-kunit-scst_user := \
	kunit/user/suites/scst_user_buffer_test.o \
	kunit/user/suites/scst_user_cdb_test.o \
	kunit/user/suites/scst_user_cleanup_test.o

scst-kunit-scst_vdisk := \
	kunit/vdisk/scst_vdisk_fixture.o \
	kunit/vdisk/suites/scst_vdisk_blockio_test.o \
	kunit/vdisk/suites/scst_vdisk_capacity_test.o \
	kunit/vdisk/suites/scst_vdisk_flush_test.o \
	kunit/vdisk/suites/scst_vdisk_io_test.o \
	kunit/vdisk/suites/scst_vdisk_mode_pages_test.o \
	kunit/vdisk/suites/scst_vdisk_protocol_test.o \
	kunit/vdisk/suites/scst_vdisk_sync_test.o \
	kunit/vdisk/suites/scst_vdisk_sysfs_test.o
