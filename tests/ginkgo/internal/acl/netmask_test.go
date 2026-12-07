// SPDX-License-Identifier: GPL-2.0-only
package acl

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"scst-component-tests/internal/admin"
	"scst-component-tests/internal/cprobe"
)

func TestCIDRPrefix(t *testing.T) {
	source := os.Getenv("SCST_TEST_SOURCE_DIR")
	if source == "" {
		_, file, _, ok := runtime.Caller(0)
		if !ok {
			t.Fatal("cannot locate SCST source tree")
		}
		source = filepath.Clean(filepath.Join(filepath.Dir(file), "../../../.."))
	}
	dir := t.TempDir()
	if err := cprobe.PrepareISCSIHeaders(source, dir); err != nil {
		t.Fatal(err)
	}
	probe := filepath.Join(dir, "netmask")
	client := &admin.Client{}
	compile := []string{"cc", "-D_GNU_SOURCE", "-O2", "-ffunction-sections", "-fdata-sections",
		"-I" + dir, "-I" + filepath.Join(source, "iscsi-scst/usr"),
		"-I" + filepath.Join(source, "iscsi-scst/include"), "-I" + filepath.Join(source, "scst/include"),
		filepath.Join(source, "tests/ginkgo/internal/acl/testdata/netmask.c"), "-Wl,--gc-sections", "-o", probe}
	for _, argv := range [][]string{compile, {probe}} {
		r, err := client.RunProgram(t.Context(), 30*time.Second, argv...)
		if err != nil || r.ExitCode != 0 {
			t.Fatalf("%s: %v\n%s", argv[0], err, r.String())
		}
	}
}
