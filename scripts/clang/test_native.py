"""Probe the production Clang Static Analyzer invocation on a temporary C file."""

import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from clang.analyze import analyze_unit, execute


class NativeClangTests(unittest.TestCase):
    def test_source_suppression_moves_and_preserves_native_reports(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "probe.c"
            db = root / "compile_commands.json"
            entry = dict(file=str(path), directory=tmp, arguments=["cc", "-c", path.name])
            db.write_text(json.dumps([entry]))
            for shift in (0, 3):
                path.write_text("\n" * shift + "int a(void) { int *p = 0;\n"
                                "/* Reviewed fixture.\n"
                                " * clang-suppress core.NullDereference: Dereference of null pointer "
                                "(loaded from variable 'p')\n */\n"
                                "return *p; }\nint b(void) { int *p = 0; return *p; }\n")
                with patch("clang.analyze.tracked_sources", return_value=[path]):
                    self.assertEqual(execute(root, "clang", db), 1)
                report = json.loads((root / ".cache/lint/clang.json").read_text())
                self.assertEqual((report["ignored"], report["remaining"]), (1, 1))
                self.assertEqual(sorted((r["line"], bool(r["exception"])) for r in report["diagnostics"]),
                                 [(5 + shift, True), (6 + shift, False)])

    def test_save_temps_leaves_preprocessed_input_intact(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "probe.c"
            source.write_text("int f(void) { return 0; }")
            preprocessed = root / "probe.i"
            preprocessed.write_bytes(b"existing build output\n")
            for flag in ("--save-temps", "--save-temps=cwd", "--save-temps=obj"):
                with self.subTest(flag=flag):
                    entry = dict(file=str(source), directory=tmp,
                                 arguments=["cc", flag, "-c", source.name])
                    with self.assertRaisesRegex(ValueError, "Unsupported compiler action"):
                        analyze_unit("clang", entry, root / flag, {}, root / "run.log")
                    self.assertEqual(preprocessed.read_bytes(), b"existing build output\n")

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
