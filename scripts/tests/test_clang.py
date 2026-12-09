"""Compilation context, exception matching and incomplete Clang scan fixtures."""

import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from clang import analyze
from clang.commands import frontend_args
from clang.exceptions import source_exceptions


class ClangTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.source = self.root / "scst/file.c"
        self.source.parent.mkdir()
        self.source.touch()
        self.args = ["cc", "--target=arm-linux-gnueabi", "-include", "scst/context.h",
                     "-DNAME=one two", "-c", "-o", "file.o", "-Wp,-MMD,.file.d", "scst/file.c"]
        self.entry = dict(file=str(self.source), directory=str(self.root), arguments=self.args)

    def test_target_include_macro_and_unknown_options_survive_replay(self):
        self.args += ["-fconserve-stack", "-munrecognized-target-option"]
        self.assertEqual(frontend_args(self.entry), [
            "--target=arm-linux-gnueabi", "-include", "scst/context.h", "-DNAME=one two",
            "-munrecognized-target-option", "-fno-color-diagnostics"])

    def test_joined_and_separate_dependency_outputs_preserve_context(self):
        args = self.args + ["-MMD"]
        expected = frontend_args(dict(self.entry, arguments=args + ["-DKEEP"]))
        for opt, value in (("-MF", "dep.d"), ("-MT", "file.o"), ("-MQ", "quoted file.o"),
                           ("-MJ", "fragment.json")):
            for output in ([opt, value], [opt + value]):
                with self.subTest(output=output):
                    self.assertEqual(frontend_args(dict(self.entry, arguments=args + output +
                                                        ["-DKEEP"])), expected)

    def test_compound_dependency_flags_do_not_change_preprocessor_context(self):
        for arg in ("-Wp,-MMD,file.d,-DNAME=1", "-Wp,-DNAME=1,-MD,file.d",
                    "-Wp,-MD,", "-Wp,-MMD"):
            with self.subTest(arg=arg), self.assertRaisesRegex(ValueError, "dependency options"):
                frontend_args(dict(self.entry, arguments=self.args + [arg]))

    def test_ambiguous_compile_actions_do_not_run(self):
        for extra in (["@response"], ["-S"], ["-M"], ["-MM"], ["-MF"], ["other.c"],
                      ["-include"], ["-fplugin=test.so"]):
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                frontend_args(dict(self.entry, arguments=self.args + extra))

    def test_macro_exception_requires_exact_token_location_and_check(self):
        self.source.write_text(" list_for_each_entry_rcu(item, head, member) {}\n")
        rule = dict(macro="list_for_each_entry_rcu", check="example-check",
                    message="size", reason="pointer load")
        policy = dict(macro_exceptions=[rule])
        finding = dict(file=str(self.source), line=1, column=2, check="example-check", message="size")
        for change, expected in (({}, "pointer load"), ({"column": 3}, None),
                                 ({"message": "other"}, None), ({"check": "other"}, None)):
            self.assertEqual(analyze.diagnostic_exception({**finding, **change}, self.root, None,
                                                         policy, {}), expected)

    def test_kernel_exceptions_require_the_configured_external_header(self):
        with tempfile.TemporaryDirectory() as temp:
            tree = Path(temp)
            config = tree / "include/linux/kconfig.h"
            config.parent.mkdir(parents=True)
            config.touch()
            kernel = analyze.forced_kernel_root(["-include", "include/linux/kconfig.h"],
                                                tree, tree / "external/scst")
            self.assertEqual(kernel, tree)
            header = tree / "include/linux/asm.h"
            header.write_text("before\nasm();\nafter\n")
            finding = dict(file=str(header), line=2, column=1, check="core.Test", message="value")
            rule = dict(file="include/linux/asm.h", source=["asm();"], check="core.Test",
                        message="value", reason="inline asm")
            policy = dict(kernel_exceptions=[rule])
            for change, expected in (({}, "inline asm"), ({"line": 3}, None),
                                     ({"file": str(self.source)}, None)):
                self.assertEqual(analyze.diagnostic_exception({**finding, **change}, self.root,
                                                             kernel, policy, {}), expected)
            self.assertIsNone(analyze.diagnostic_exception(finding.copy(), self.root, None, policy, {}))
            policy = dict(kernel_header_checks=[dict(check="core.Test", reason="kernel")])
            for path, expected in ((header, "kernel"), (tree / "drivers/test.h", None),
                                   (self.source, None), (header.with_suffix(".c"), None)):
                self.assertEqual(analyze.diagnostic_exception(dict(finding, file=str(path)),
                                                             self.root, kernel, policy, {}), expected)

    def test_source_excerpts_move_but_must_remain_unique(self):
        rule = dict(file="scst/file.c", source=["if (b)", "return 1;"], check="test-check",
                    message="duplicate", reason="distinct modes")
        policy = dict(source_exceptions=[rule])
        finding = dict(file=str(self.source), check=rule["check"], message=rule["message"])
        original = "if (a)\n  return 1;\nif (b)\n  return 1;\n"
        for source, line, expected in ((original, 4, rule["reason"]), (original, 2, None),
                                       ("\n" + original, 5, rule["reason"]),
                                       (original * 2, 4, None),
                                       (original.replace("if (b)", "if (c)"), 4, None)):
            self.source.write_text(source)
            self.assertEqual(analyze.diagnostic_exception(dict(finding, line=line), self.root,
                                                         None, policy, {}), expected)

    def test_tidy_requires_one_enabled_check_and_a_reason(self):
        checks = ["bugprone-branch-clone"]
        for marker in ("NOLINT", "NOLINTBEGIN", "NOLINTNEXTLINE(*) broad",
                       "NOLINTNEXTLINE(clang-diagnostic-error) wrong check",
                       "NOLINTNEXTLINE(bugprone-branch-clone)"):
            with self.subTest(marker=marker), self.assertRaises(ValueError):
                source_exceptions(f"/* {marker} */\nint i;\n", "test.c", "clang-tidy", checks)
        self.assertEqual(source_exceptions('char *s = "NOLINT";', "test.c", "clang-tidy", checks), [])

    def test_malformed_database_reports_an_incomplete_scan(self):
        db = self.root / "compile_commands.json"
        db.write_text(json.dumps([{"file": str(self.source), "arguments": self.args}]))
        for tool in ("clang", "clang-tidy"):
            with self.subTest(tool=tool), patch.dict(os.environ, LINT_DEFER_REPORTS="1"), \
                    patch.object(analyze, "tracked_sources", return_value=[self.source]), \
                    patch.object(analyze, "prepare"):
                self.assertEqual(analyze.execute(self.root, tool, db), 2)
                report = json.loads((self.root / f".cache/lint/{tool}.json").read_text())
                self.assertEqual((report["outcome"], report["exit_code"]), ("incomplete", 2))
                self.assertIn("directory", report["failures"][0])
                self.assertEqual(report["completed_commands"], [])

    def test_duplicate_contexts_and_exact_exceptions(self):
        db = self.root / "compile_commands.json"
        db.write_text(json.dumps([self.entry, dict(self.entry, arguments=self.args + ["-DSECOND"])]))
        self.source.write_text("/*\n * Reviewed fixture.\n * clang-suppress core.Example: warning\n"
                               " */\ncall();\ncall();\n")
        warning = dict(file=str(self.source), line=5, column=7, check="core.Example", message="warning")
        for second, status in (([warning, dict(warning, line=6), dict(warning, message="other"),
                                dict(warning, check="core.Other")], 1), (ValueError("broken"), 2)):
            with self.subTest(second=second), patch.dict(os.environ, LINT_DEFER_REPORTS="1"), \
                    patch.object(analyze, "tracked_sources", return_value=[self.source]), \
                    patch.object(analyze, "load_policy", return_value={}), \
                    patch.object(analyze, "prepare"), \
                    patch.object(analyze, "analyze_unit", side_effect=[[dict(warning)], second]):
                self.assertEqual(analyze.execute(self.root, "clang", db), status)
                report = json.loads((self.root / ".cache/lint/clang.json").read_text())
                self.assertEqual(report["selected_commands"], ["scst/file.c"] * 2)
                if status == 1:
                    self.assertEqual(report["completed_commands"], report["selected_commands"])
                    self.assertEqual((report["ignored"], report["remaining"]), (2, 3))
                else:
                    self.assertEqual(len(report["completed_commands"]), 1)
                    self.assertIn("broken", report["failures"][0])


if __name__ == "__main__":
    unittest.main()
