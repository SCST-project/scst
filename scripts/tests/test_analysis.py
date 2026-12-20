# SPDX-License-Identifier: GPL-2.0-only
"""Test SCST build operations without compiling modules or invoking native checkers."""

import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import analysis


class BuildOperations(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.kernel = self.root / "build"
        self.kernel.mkdir()
        (self.kernel / ".config").write_text("CONFIG_KUNIT=m\n")
        self.enterContext(patch.dict(os.environ, KERNEL_BUILD=str(self.kernel), KVER="kernel",
                                     BUILD_JOBS="2", MAKEFLAGS="-s", MAKELEVEL="4"))

    def test_selected_kernel_and_all_kunit_suites(self):
        release = self.kernel / "include/config/kernel.release"
        release.parent.mkdir(parents=True)
        release.write_text("test-kernel\n")
        with patch.dict(os.environ, KDIR=str(self.kernel), KUNIT_TEST="n", KUNIT_LABEL="LIB"):
            env = analysis.context()["environment"]
        self.assertEqual(env["KERNEL_BUILD"], str(self.kernel))
        self.assertEqual(env["KVER"], "test-kernel")
        self.assertEqual((env["KUNIT_TEST"], env["KUNIT_LABEL"]), ("y", "ALL"))

    def test_requires_kunit_before_starting_kbuild(self):
        (self.kernel / ".config").write_text("# CONFIG_KUNIT is not set\n")
        with patch.object(analysis, "make") as make, self.assertRaisesRegex(ValueError, "CONFIG_KUNIT"):
            analysis.check(analysis.ROOT / "scst", "checker")
        make.assert_not_called()

    def test_each_component_forces_a_visible_check_and_preserves_checker_arguments(self):
        project = json.loads(analysis.PROJECT.read_text())
        self.assertEqual(project["modules"],
                         ["scst", "iscsi-scst", "qla2x00t-32gbit", "srpt", "scst_local", "fcst"])
        for module in project["modules"]:
            with self.subTest(module=module), patch.object(subprocess, "run") as run:
                analysis.check(analysis.ROOT / module, "checker", "file $arg")
                argv = run.call_args.args[0]
                self.assertIn("CHECK=checker 'file $$arg'", argv)
                self.assertIn("quiet_cmd_force_checksrc=CHECK $(abspath $<)", argv)
                self.assertIn("C=2", argv)
                self.assertIn("-j2", argv)
                self.assertNotIn("MAKEFLAGS", run.call_args.kwargs["env"])
                self.assertTrue(run.call_args.kwargs["check"])
                if module == "iscsi-scst":
                    self.assertIn("mods", argv)
                if module == "qla2x00t-32gbit":
                    self.assertIn("BUILD_2X_MODULE=y", argv)
                    self.assertIn(module + "/qla2x00-target", argv)

    def test_mismatched_cwd_duplicate_and_empty_inventories_fail(self):
        entry = dict(directory=str(self.root), file="one.c")
        expected = [(self.root, self.root / "one.c")]
        analysis.verify_inputs(expected, [entry])
        wrong = dict(directory=str(self.kernel), file=str(self.root / "one.c"))
        for wanted, rows in (([], []), (expected, []), (expected, [entry, entry]),
                             (expected, [wrong]), (expected * 2, [entry])):
            with self.subTest(rows=rows), self.assertRaisesRegex(ValueError, "inventory"):
                analysis.verify_inputs(wanted, rows)

    def prepare_kbuild(self):
        project = self.root / "project.json"
        project.write_text(json.dumps({"modules": ["component"]}))
        generator = self.kernel / "scripts/clang-tools/gen_compile_commands.py"
        generator.parent.mkdir(parents=True)
        generator.write_text(
            "from pathlib import Path\n"
            "import sys\n"
            "_, d, cwd, out, database, order = sys.argv\n"
            "assert (d, out, Path(cwd)) == ('-d', '-o', Path.cwd())\n"
            "assert Path(order) == Path.cwd() / 'modules.order'\n"
            "Path(database).write_bytes(Path(order).read_bytes())\n")
        self.enterContext(patch.object(analysis, "PROJECT", project))
        self.enterContext(patch.object(analysis, "ROOT", self.root))

    def test_each_kbuild_directory_must_supply_its_own_complete_inventory(self):
        self.prepare_kbuild()
        directories = [self.root / "component" / name for name in ("driver", "transport")]
        for cwd in directories:
            cwd.mkdir(parents=True)
            (cwd / "main.o").touch()
            row = dict(directory=str(cwd), file="main.c", command="cc -c main.c")
            (cwd / "modules.order").write_text(json.dumps([row]))

        def check(module, checker, label, log):
            for cwd in directories:
                log.write(f"  SCST_CC {cwd} {cwd}/main.c {cwd}/main.o\n".encode())

        with patch.object(analysis, "kbuild", side_effect=check), tempfile.TemporaryFile() as log:
            rows = analysis.kernel_commands(self.root, log)
            self.assertEqual([Path(row["directory"]) for row in rows], directories)
            obj = directories[-1] / "main.o"
            obj.unlink()
            with self.assertRaisesRegex(ValueError, "Missing Kbuild object"):
                analysis.kernel_commands(self.root, log)
            obj.touch()
            order = directories[-1] / "modules.order"
            order.write_text("[]")
            with self.assertRaisesRegex(ValueError, "missing="):
                analysis.kernel_commands(self.root, log)
            order.unlink()
            with self.assertRaisesRegex(ValueError, "modules.order"):
                analysis.kernel_commands(self.root, log)

    def test_kbuild_preserves_repeated_commands_and_flag_order(self):
        self.prepare_kbuild()
        cwd = self.root / "component"
        cwd.mkdir()
        argv = ["aarch64-linux-gnu-gcc", "-DMSG=two words", "-Wno-sign-compare",
                "-Werror=sign-compare", "-Ione", "-Itwo", "-Ione", "-c", "one.c"]
        outputs = ("one.o", "other.o", "one.o")
        for out in outputs:
            (cwd / out).touch()
        rows = [dict(directory=str(cwd), file="one.c",
                     command=shlex.join(["/usr/bin/env", "ccache", *argv, "-o", out]))
                for out in outputs]
        (cwd / "modules.order").write_text(json.dumps(rows))

        def check(module, checker, label, log):
            for out in outputs:
                log.write(f"SCST_CC {cwd} {cwd}/one.c {cwd / out}\n".encode())

        with patch.object(analysis, "kbuild", side_effect=check):
            output = self.root / "actions.json"
            analysis.export("kernel", output, self.root / "build.log")
        commands = json.loads(output.read_text())["commands"]
        self.assertEqual(commands, [dict(target="kernel", entry=row) for row in rows])

    def test_userspace_record_keeps_real_flags(self):
        argv = ["/bin/sccache", "gcc", "-DFLAG=two words", "-c", "one.c"]
        with patch.object(Path, "cwd", return_value=self.root):
            analysis.record(self.root, "one.c", *argv)
        path, = self.root.glob("*.json")
        row = json.loads(path.read_text())
        self.assertEqual(row["arguments"], argv)
        self.assertNotIn("command", row)
        self.assertEqual(row["directory"], str(self.root))
        with self.assertRaises(ValueError):
            analysis.record(self.root, "one.c", "gcc", "-c", "other.c")

    def test_failed_userspace_build_does_not_publish_partial_kernel_export(self):
        output = self.root / "actions.json"
        log = self.root / "build.log"
        failure = subprocess.CalledProcessError(2, ["make"])
        with (patch.object(analysis, "kernel_commands", return_value=[{"file": "module.c"}]),
              patch.object(analysis, "userspace_commands", side_effect=failure),
              self.assertRaises(subprocess.CalledProcessError)):
            analysis.export("all", output, log)
        self.assertFalse(output.exists())
        self.assertTrue(log.is_file())

    def test_userspace_only_export_skips_kernel(self):
        output = self.root / "actions.json"
        entry = dict(file="tool.c")
        with (patch.object(analysis, "kernel_commands") as kernel,
              patch.object(analysis, "userspace_commands", return_value=[entry])):
            analysis.export("userspace", output, self.root / "build.log")
        kernel.assert_not_called()
        self.assertEqual(json.loads(output.read_text()),
                         dict(scope="userspace", commands=[dict(target="userspace", entry=entry)]))


class Policy(unittest.TestCase):
    def test_each_analyzer_requires_its_full_source_selection(self):
        project = json.loads(analysis.PROJECT.read_text())
        modules = ["core", "handlers", "iscsi", "iser", "qla", "srpt", "local", "fcst",
                   "core-kunit", "user-kunit", "vdisk-kunit", "iscsi-kunit", "iser-kunit", "qla-kunit"]
        programs = ["daemon", "admin", "events", "fileio", "stpgd"]
        kernel = ["sparse", "smatch"]
        mixed = ["cppcheck", "csa", "clang-tidy", "checkpatch", "coccicheck"]
        self.assertCountEqual(project["analyzers"], kernel + mixed)
        self.assertCountEqual(project["source_groups"], modules + programs)
        for tool in kernel + mixed:
            with self.subTest(tool=tool):
                path = analysis.PROJECT.parent / tool / "config.json"
                names = json.loads(path.read_text())["required_coverage"]
                self.assertCountEqual(names, modules if tool in kernel else modules + programs)

    def test_project_anchors_are_unique_and_still_present(self):
        for tool in ("csa", "clang-tidy"):
            path = analysis.PROJECT.parent / tool / "config.json"
            for item in json.loads(path.read_text())["anchors"]:
                if item["origin"] != "project":
                    continue
                with self.subTest(tool=tool, file=item["file"], rule=item["rule"]):
                    lines = (analysis.ROOT / item["file"]).read_text().splitlines()
                    lines = [line.strip() for line in lines]
                    excerpt = item["source"]
                    self.assertEqual(sum(lines[i:i + len(excerpt)] == excerpt
                                         for i in range(len(lines))), 1)
