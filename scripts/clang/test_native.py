"""Probe the production Clang Static Analyzer invocation on a temporary C file."""

from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from clang.analyze import analyze_unit


class NativeClangTests(unittest.TestCase):
    def test_completed_clean_finding_and_frontend_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "probe.c"
            entry = dict(file=str(path), directory=tmp, arguments=["cc", "-DVALUE=17",
                         "-Wp,-MMD,probe.d", "-c", "-o", "probe.o", path.name])
            for index, (body, expected) in enumerate((
                    ("int f(void) { return VALUE; }", []),
                    ("int f(void) { int *p = 0; return *p; }", ["core.NullDereference"]))):
                path.write_text(body)
                found = analyze_unit("clang", entry, root / str(index), {}, root / "run.log")
                self.assertEqual([item["check"] for item in found], expected)
            path.write_text('#include "absent.h"')
            with self.assertRaisesRegex(ValueError, "exited with status"):
                analyze_unit("clang", entry, root / "broken", {}, root / "run.log")
            self.assertFalse((root / "probe.o").exists())
            self.assertFalse((root / "probe.d").exists())


if __name__ == "__main__":
    unittest.main()
