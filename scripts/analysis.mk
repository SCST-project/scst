# SPDX-License-Identifier: GPL-2.0-only
# Resolve test objects against their owning modules before invoking Kbuild.
include scst/src/kunit/modules.mk
include scst/src/kunit/objects.mk

.PHONY: kunit-sources
kunit-sources:
	@printf '%s\n' $(foreach module,$(SCST_KUNIT_MODULES), \
		$(addprefix $(dir $(module)),$(scst-kunit-$(basename $(notdir $(module))):.o=.c)))
