"""Exercise clang-tidy profiling and diagnostic export without building SCST."""

from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from analyzer_policy import load_policy
from clang.analyze import analyze_unit, prepare


class NativeTidyTests(unittest.TestCase):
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
            path.write_text('#error incomplete')
            with self.assertRaisesRegex(ValueError, "exited with status"):
                analyze_unit("clang-tidy", entry, root / "broken", policy, root / "run.log")


if __name__ == "__main__":
    unittest.main()
