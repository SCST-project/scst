# SPDX-License-Identifier: GPL-2.0-only
"""Compare applied, specialized patches with the C preprocessor."""

from difflib import unified_diff
from pathlib import Path
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).with_name("specialize-patch").resolve()
HEADER = SCRIPT.parents[2] / "scst/include/backport.h"
MODES = ("delete_disabled_code", "blank_deleted_code")


def specialize(source, mode, version, defines=()):
    patch = "".join(unified_diff([], source.splitlines(keepends=True),
                                 "/dev/null", "linux/probe.h", "old", "new"))
    result = subprocess.run(
        [SCRIPT, "-v", mode + "=1", "-v", "kernel_version=" + version,
         *[arg for define in defines for arg in ("-v", define)]],
        input=patch, text=True, stdout=subprocess.PIPE, check=True)
    with tempfile.TemporaryDirectory() as root:
        subprocess.run(["patch", "--batch", "-s", "-p1"], cwd=root,
                       input=result.stdout, text=True, check=True)
        return (Path(root) / "probe.h").read_text()


def preprocess(source, version, defines=(), abi=None):
    major, minor, patch = map(int, version.split("."))
    options = ["-DKERNEL_VERSION(a,b,c)=((a)*65536+(b)*256+(c))",
               f"-DLINUX_VERSION_CODE={major * 65536 + minor * 256 + patch}"]
    options.extend("-D" + define for define in defines)
    if abi is not None:
        options.append(f"-DUTS_UBUNTU_RELEASE_ABI={abi}")
    return subprocess.check_output(["cpp", "-P", "-nostdinc", *options, "-"],
                                   text=True, input=source).split()


class SpecializePatchTests(unittest.TestCase):
    def test_linux_5_14_backports(self):
        header = HEADER.read_text()
        block = header[header.index("/* <linux/blkdev.h> */"):
                       header.index("/* <linux/byteorder/generic.h> */")]
        scsi = header[header.index("/* <scsi/scsi_cmnd.h> */"):
                      header.index("/* <scsi/scsi_host.h> */")]
        section = block + scsi
        defines = ("RHEL_RELEASE_VERSION(a,b)=((a)*256+(b))",)
        # Upstream 5.13.19 lacks both bio_multiple_segments and scsi_build_sense.
        for version, fallback in [("5.13.19", True), ("5.14.21", False)]:
            for mode in MODES:
                with self.subTest(version=version, mode=mode):
                    for source in (section, specialize(section, mode, version)):
                        code = " ".join(preprocess(source, version, defines))
                        self.assertEqual("void scsi_build_sense(" in code, fallback)
                        self.assertEqual("int blk_validate_block_size(" in code, fallback)

    def test_el7_byteorder_backports(self):
        header = HEADER.read_text()
        section = header[header.index("/* <linux/byteorder/generic.h> */"):
                         header.index("/* <linux/compiler.h> */")]
        for minor in (5, 6):
            release = ("RHEL_MAJOR=7", f"RHEL_MINOR={minor}")
            defines = (*release, f"RHEL_RELEASE_CODE={7 * 256 + minor}",
                       "RHEL_RELEASE_VERSION(a,b)=((a)*256+(b))")
            for mode in MODES:
                with self.subTest(minor=minor, mode=mode):
                    for source in (section, specialize(section, mode, "3.10.0", release)):
                        code = " ".join(preprocess(source, "3.10.0", defines))
                        for helper in ("be32_to_cpu_array", "cpu_to_be32_array"):
                            self.assertEqual(f"void {helper}(" in code, minor == 5)

    def test_scsi_backports(self):
        header = HEADER.read_text()
        section = header[header.index("/* <scsi/scsi_cmnd.h> */"):
                         header.index("/* <scsi/scsi_proto.h> */")]
        section += header[header.index("/* <scsi/scsi_sense.h> */"):
                          header.index("/* <scsi/scsi_transport_fc.h> */")]
        probe = "SCST_QUEUECOMMAND_RET queuecommand();\nLOGICAL_BLOCK_GUARD_CHECK_FAILED\n"
        # Kernel, vendor, queuecommand return type, fallback helper and sense code.
        cases = [
            ("5.14.0", ("RHEL_MAJOR=9", "RHEL_MINOR=10"), "int", True, True),
            ("6.12.0", ("RHEL_MAJOR=10", "RHEL_MINOR=3"), "int", True, True),
            ("6.12.0", ("RHEL_MAJOR=10", "RHEL_MINOR=4"), "enum scsi_qc_status", False, False),
            ("6.12.0", ("UEK_KABI_RENAME=1",), "int", True, False),
            ("6.12.123", (), "int", False, False),
            ("7.0.14", (), "enum scsi_qc_status", True, True),
        ]
        for version, vendor, result, helper, code in cases:
            defines = (*vendor, "RHEL_RELEASE_VERSION(a,b)=((a)*256+(b))")
            if vendor and vendor[0].startswith("RHEL_MAJOR="):
                defines += ("RHEL_RELEASE_CODE=RHEL_RELEASE_VERSION(RHEL_MAJOR,RHEL_MINOR)",)
            for mode in MODES:
                with self.subTest(version=version, vendor=vendor, mode=mode):
                    for source in (section, specialize(section, mode, version, vendor)):
                        tokens = preprocess(source + probe, version, defines)
                        self.assertIn(result + " queuecommand();", " ".join(tokens))
                        self.assertEqual("void scsi_set_sense(" in " ".join(tokens), helper)
                        self.assertEqual(tokens[-1], "0x1001" if code else
                                         "LOGICAL_BLOCK_GUARD_CHECK_FAILED")

    def test_slab_backports(self):
        header = HEADER.read_text()
        slab = header[header.index("/* <linux/slab.h> */"):header.index("/* <linux/sockptr.h> */")]
        helpers = ["default_gfp", "__alloc_objs", "__alloc_flex",
                   "kmalloc_obj", "kmalloc_objs", "kzalloc_obj", "kzalloc_objs",
                   "kvmalloc_obj", "kvmalloc_objs", "kvzalloc_obj", "kvzalloc_objs"]
        probe = "".join(f"#ifdef {name}\n{name}\n#endif\n" for name in helpers)
        cases = [
            ("6.12.0", ("RHEL_MAJOR=10", "RHEL_MINOR=0"), [(None, helpers)]),
            ("6.12.0", ("RHEL_MAJOR=10", "RHEL_MINOR=2"), [(None, helpers)]),
            ("6.12.0", ("RHEL_MAJOR=10", "RHEL_MINOR=3"), [(None, [])]),
            ("6.12.0", ("UEK_KABI_RENAME=1",), [(None, [])]),
            ("6.12.123", (), [(None, [])]),
            ("6.8.0", (), [(None, helpers), (146, helpers), (147, []),
                           (998, []), (999, helpers)]),
        ]
        for mode in MODES:
            for version, defines, boundaries in cases:
                # The Ubuntu ABI is known only when compiling the generated patch.
                output = specialize(slab, mode, version, defines)
                for abi, expected in boundaries:
                    with self.subTest(mode=mode, version=version, defines=defines, abi=abi):
                        for source in (slab, output):
                            self.assertEqual(preprocess(source + probe, version, defines, abi),
                                             expected)

    def test_decisive_operand_on_either_side(self):
        unknown = "(VENDOR_ABI - 0 < 147)"
        for op, comparison, branch in [("&&", "<", "off"), ("||", ">=", "on")]:
            known = f"LINUX_VERSION_CODE {comparison} KERNEL_VERSION(6, 12, 0)"
            for left, right in [(known, unknown), (unknown, known)]:
                source = f"#if {left} {op} {right}\non\n#else\noff\n#endif\ntail\n"
                for mode in MODES:
                    with self.subTest(mode=mode, source=source):
                        output = specialize(source, mode, "6.12.0")
                        self.assertEqual(output.split(), [branch, "tail"])

    def test_conditional_chain(self):
        source = """\
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 0, 0)
old
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(6, 8, 0) && UTS_UBUNTU_RELEASE_ABI - 0 < 147
#if defined(UEK_KABI_RENAME)
uek
#else
early
#endif
#elif defined(UEK_KABI_RENAME)
unreachable
#elif UTS_UBUNTU_RELEASE_ABI - 0 == 147
boundary
#elif LINUX_VERSION_CODE >> 8 == KERNEL_VERSION(6, 8, 0) >> 8
late
#else
unreachable
#endif
tail
"""
        for mode in MODES:
            output = specialize(source, mode, "6.8.0")
            self.assertNotIn("unreachable", output)
            self.assertNotIn("LINUX_VERSION_CODE", output)
            for abi, branch in [(146, "early"), (147, "boundary"), (148, "late")]:
                with self.subTest(mode=mode, abi=abi):
                    self.assertEqual(preprocess(output, "6.8.0", abi=abi), [branch, "tail"])

    def test_unsupported_syntax_preserves_the_directive(self):
        source = """\
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 8, 0) && \\
    (UTS_UBUNTU_RELEASE_ABI & 1)
odd
#else
even
#endif
"""
        for mode in MODES:
            self.assertEqual(specialize(source, mode, "6.8.0"), source)


if __name__ == "__main__":
    unittest.main()
