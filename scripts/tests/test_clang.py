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

    def test_ambiguous_compile_actions_do_not_run(self):
        for extra in (["@response"], ["-S"], ["other.c"], ["-include"], ["-fplugin=test.so"]):
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                frontend_args(dict(self.entry, arguments=self.args + extra))

    def test_duplicate_contexts_and_exact_exceptions(self):
        db = self.root / "compile_commands.json"
        db.write_text(json.dumps([self.entry, dict(self.entry, arguments=self.args + ["-DSECOND"])]))
        warning = dict(file=str(self.source), line=3, column=7, check="core.Example", message="warning")
        policy = dict(exceptions=[dict(warning, file="scst/file.c", reason="fixture")])
        for second, status in (([warning, dict(warning, line=4)], 1), (ValueError("broken"), 2)):
            with self.subTest(second=second), patch.dict(os.environ, LINT_DEFER_REPORTS="1"), \
                    patch.object(analyze, "tracked_sources", return_value=[self.source]), \
                    patch.object(analyze, "load_policy", return_value=policy), \
                    patch.object(analyze, "prepare"), \
                    patch.object(analyze, "analyze_unit", side_effect=[[dict(warning)], second]):
                self.assertEqual(analyze.execute(self.root, "clang", db), status)
                report = json.loads((self.root / ".cache/lint/clang.json").read_text())
                self.assertEqual(report["selected_commands"], ["scst/file.c"] * 2)
                if status == 1:
                    self.assertEqual(report["completed_commands"], report["selected_commands"])
                    self.assertEqual((report["ignored"], report["remaining"]), (2, 1))
                else:
                    self.assertEqual(len(report["completed_commands"]), 1)
                    self.assertIn("broken", report["failures"][0])


if __name__ == "__main__":
    unittest.main()
