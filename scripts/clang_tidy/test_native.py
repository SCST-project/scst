"""Exercise clang-tidy profiling and diagnostic export without building SCST."""

import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from analyzer_policy import load_policy
from clang.analyze import analyze_unit, execute, prepare


class NativeTidyTests(unittest.TestCase):
    def test_named_suppression_moves_with_its_macro_call(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "probe.c"
            entry = dict(file=str(path), directory=tmp, arguments=["cc", "-c", path.name])
            policy = load_policy("clang-tidy")
            check = "bugprone-branch-clone"
            for shift in (0, 3):
                path.write_text("\n" * shift + "#define PICK(x) ((x) ? 1 : 1)\n"
                                "int a(int x) {\n"
                                "  /* NOLINTNEXTLINE(bugprone-branch-clone) Reviewed macro. */\n"
                                "  return PICK(x);\n}\n"
                                "int b(int x) { return PICK(x); }\n")
                found = analyze_unit("clang-tidy", entry, root / str(shift), policy, root / "run.log")
                self.assertEqual([item["line"] for item in found if item["check"] == check], [6 + shift])

    def test_distinct_commands_for_one_file_and_frontend_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "probe.c"
            policy = load_policy("clang-tidy")
            prepare("clang-tidy", policy, root / "run.log")
            path.write_text("#ifdef BAD\nint f(int *p) { return sizeof(p) / sizeof(*p); }\n"
                            "#else\nint f(void) { return 0; }\n#endif\n")
            for mode in ("GOOD", "BAD"):
                entry = dict(file=str(path), directory=tmp,
                             arguments=["cc", "-c", "-D" + mode, path.name])
                found = analyze_unit("clang-tidy", entry, root / mode, policy, root / "run.log")
                if mode == "GOOD":
                    self.assertEqual(found, [])
                else:
                    self.assertIn("bugprone-sizeof-expression", [item["check"] for item in found])
            # Dependency-only commands cannot analyze the branch selected by -DBAD.
            database = root / "compile_commands.json"
            flags = ("--dependencies", "--user-dependencies")
            database.write_text(json.dumps([
                dict(file=str(path), directory=tmp, arguments=["cc", flag, "-DBAD", "-c", path.name])
                for flag in flags]))
            with patch("clang.analyze.tracked_sources", return_value=[path]):
                self.assertEqual(execute(root, "clang-tidy", database), 2)
            report = json.loads((root / ".cache/lint/clang-tidy.json").read_text())
            self.assertEqual(report["outcome"], "incomplete")
            self.assertEqual(report["completed_commands"], [])
            self.assertEqual(len(report["failures"]), len(flags))
            for failure, flag in zip(report["failures"], flags):
                self.assertIn("Unsupported compiler action or side output: " + flag, failure)
            path.write_text('#error incomplete')
            with self.assertRaisesRegex(ValueError, "exited with status"):
                analyze_unit("clang-tidy", entry, root / "broken", policy, root / "run.log")


if __name__ == "__main__":
    unittest.main()
