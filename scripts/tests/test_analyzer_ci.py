"""Exercise Make exit mapping and CI reports without a build or container."""

import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest


class AnalyzerCiTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="scst-analyzer-ci-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        repository = Path(__file__).resolve().parents[2]
        shutil.copytree(repository / "scripts", self.root / "scripts",
                        ignore=shutil.ignore_patterns("__pycache__"))
        self.bin = self.root / "bin"
        self.bin.mkdir()
        (self.bin / "make").symlink_to(shutil.which("make"))
        # Exercise real GNU Make's mapping of recipe failures to status 2.
        # The fixture driver below produces reports without compiling SCST.
        (self.root / "Makefile").write_text(
            "SHELL := /bin/sh\n.PHONY: sparse smatch coccicheck cppcheck checkpatch clang clang-tidy\n"
            "sparse smatch coccicheck cppcheck checkpatch clang clang-tidy:\n"
            f"\t@FIXTURE_TOOL=$@ {shlex.quote(sys.executable)} -B scripts/analyzer_run.py $@\n"
            "\t@exit $(FIXTURE_MAKE_TAIL_EXIT)\n")
        for name in ("git", "sparse", "smatch", "spatch", "cppcheck", "cpp", "clang", "clang-tidy"):
            path = self.bin / name
            path.write_text(f"#!{sys.executable}\nprint('fixture-version')\n")
            path.chmod(0o755)
        kernel = self.root / "kernel"
        kernel.mkdir()
        (kernel / "Module.symvers").touch()
        (kernel / ".config").write_text("CONFIG_KUNIT=y\n")
        checker = kernel / "scripts/checkpatch.pl"
        checker.parent.mkdir()
        checker.write_text(f"#!{sys.executable}\nprint('Version: fixture-version')\n")
        checker.chmod(0o755)
        for name in ("spelling.txt", "const_structs.checkpatch"):
            checker.with_name(name).touch()
        rules = kernel / "scripts/coccinelle"
        rules.mkdir()
        (rules / "fixture.cocci").write_text("// fixture rule\n")
        self.env = dict(os.environ, KDIR=str(kernel), SCST_LINT_KDIR=str(kernel),
                        PATH=str(self.bin), MAKEFLAGS="", MFLAGS="", MAKEOVERRIDES="",
                        GNUMAKEFLAGS="", FIXTURE_STATUS="0", FIXTURE_MAKE_TAIL_EXIT="0",
                        CPPCHECK_PROJECT="stale-kernel.json", CPPCHECK_USERSPACE_PROJECT="stale-cli.json",
                        FIXTURE_OUTCOME="clean", FIXTURE_COVERAGE="full")
        self.env.pop("GITHUB_STEP_SUMMARY", None)
        self.env.pop("CHECKPATCH_PATH", None)
        self.env.pop("COCCI_RULES_PATH", None)
        driver = self.root / "scripts/sparse_smatch/smp.py"
        driver.write_text('''import json, os, sys
from pathlib import Path
root = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(root / 'scripts'))
from lint_common import report_lock
tool = os.environ['FIXTURE_TOOL']
if tool in ('sparse', 'smatch', 'cppcheck', 'clang', 'clang-tidy'):
    assert os.environ['KUNIT_TEST'] == 'y'
    assert os.environ['KUNIT_LABEL'] == 'ALL'
else:
    assert not any(name in os.environ for name in
                   ('KDIR', 'SCST_LINT_KDIR', 'KVER', 'KUNIT_TEST', 'KUNIT_LABEL'))
assert os.environ['LINT_DEFER_REPORTS'] == '1'
assert os.environ['CPPCHECK_PROJECT'] == ''
assert os.environ['CPPCHECK_USERSPACE_PROJECT'] == ''
status = int(os.environ['FIXTURE_STATUS'])
directory = root / '.cache/lint'
directory.mkdir(parents=True, exist_ok=True)
with report_lock(root, tool) as lock_fd:
    assert lock_fd == int(os.environ['LINT_REPORT_LOCK_FD'])
if os.environ.get('FIXTURE_NO_REPORT'):
    sys.exit(2)
checked = [p + '/fixture.c' for p in ('scst', 'iscsi-scst',
    'qla2x00t-32gbit/qla2x00-target', 'srpt', 'fcst', 'scst_local')]
checked += ['scst/src/kunit/fixture.c']
if tool in ('coccicheck', 'cppcheck', 'checkpatch', 'clang', 'clang-tidy'):
    checked += ['usr/fileio/fixture.c', 'iscsi-scst/usr/fixture.c']
if os.environ['FIXTURE_COVERAGE'] != 'full':
    checked = checked[:1]
report = dict(tool=os.environ.get('FIXTURE_REPORT_TOOL', tool), run_id=os.environ['SCST_LINT_RUN_ID'],
    outcome=os.environ['FIXTURE_OUTCOME'], exit_code=status, make_status=0,
    errors=0, unchecked_files=[], unrecorded_checks=[],
    translation_units=len(checked), checked_files=checked,
    remaining=1 if status == 1 else 0)
report['rules'] = [dict(rule='fixture.cocci', complete=True, native_status=0, failures=[], handled=checked)]
if tool == 'coccicheck' and status == 1:
    report['rules'][0]['diagnostics'] = [dict(native='scst/source.c:8:1: ERROR: finding')]
report['kernel_make_status'] = report['userspace_make_status'] = 0
report['profiles'] = [dict(profile=profile, complete=True, native_status=0, failures=[],
    translation_units=1, checked_files=checked) for profile in ('kernel', 'userspace')]
report.update(complete=True, native_status=status, failures=[], selected_files=checked,
    completed_files=[str((root / path).resolve()) for path in checked])
if tool in ('clang', 'clang-tidy'):
    report.update(selected_commands=checked + checked[:1], completed_commands=checked + checked[:1],
                  checked_files=sorted(checked), diagnostics=[])
    if status == 1:
        report['diagnostics'].append(dict(file=checked[0], line=1, column=1, message='fixture',
                                          check='fixture-check', exception=None))
if os.environ.get('FIXTURE_EXEMPT'):
    report.update(native_status=1, findings=1, ignored=1, remaining=0)
if os.environ.get('FIXTURE_NATIVE_INCOMPLETE'):
    report['rules'][0]['complete'] = False
    report['profiles'][0]['complete'] = False
    report['complete'] = False
    if tool in ('clang', 'clang-tidy'):
        report['completed_commands'].pop()
if os.environ.get('FIXTURE_MISSING_COMPLETION'):
    report['completed_files'].pop()
if os.environ.get('FIXTURE_STALE'):
    report['run_id'] = 'previous run'
if os.environ.get('FIXTURE_BAD_RENDER'):
    if tool in ('clang', 'clang-tidy'):
        del report['diagnostics'][0]['exception']
    else:
        report['profiles'][0]['diagnostics'] = [dict(unexpected='shape')]
(directory / (tool + '.json')).write_text(json.dumps(report))
(directory / (tool + '.log')).write_text('raw diagnostic fixture\\n')
print('summary fixture')
sys.exit(status)
''')
        for name in ('style/checkpatch.py', 'cppcheck/cppcheck.py', 'coccinelle/coccicheck.py', 'clang/analyze.py'):
            target = self.root / 'scripts' / name
            # Keep importable helpers for common metadata and policy discovery.
            source = target.read_text().split('if __name__ == "__main__":')[0]
            target.write_text(source + '\nif __name__ == "__main__":\n    exec(' +
                              repr(driver.read_text()) + ')\n')

    def run_ci(self, tool="sparse"):
        return subprocess.run([sys.executable, "-B", str(self.root / "scripts/ci/run-analyzer.py"),
                               tool], cwd=self.root, env=self.env,
                              capture_output=True, text=True, timeout=10)

    def test_findings_fail_separately_from_incomplete_analysis(self):
        for tool in ("sparse", "smatch", "coccicheck", "cppcheck", "checkpatch", "clang", "clang-tidy"):
            for status, outcome, expected in (
                    (0, "clean", 0), (1, "findings", 1), (2, "incomplete", 2),
                    (1, "incomplete", 2), (0, "skipped", 2), (0, "findings", 2)):
                with self.subTest(tool=tool, status=status, outcome=outcome):
                    self.env.update(FIXTURE_STATUS=str(status), FIXTURE_OUTCOME=outcome)
                    result = self.run_ci(tool)
                    self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
                    self.assertEqual(result.stdout.count("Start | " + tool), 1)
                    self.assertEqual(result.stdout.count("Result | " + tool), 1)
                    self.assertEqual(result.stdout.count("Reports | " + tool), 1)
                    self.assertEqual("::error::" in result.stdout, expected == 1)
                    self.assertNotIn("::warning::", result.stdout)
                    make_status = 0 if status == 0 and outcome in {"clean", "skipped"} else 2
                    self.assertIn(f"make exit={make_status}", result.stdout)
                    self.assertIn(f"job exit={expected}", result.stdout)

    def test_make_failure_after_clean_analysis_cannot_pass(self):
        self.env["FIXTURE_MAKE_TAIL_EXIT"] = "7"
        result = self.run_ci()
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("make exit=2, job exit=2", result.stdout)

    def test_job_summary_contains_findings_and_coverage_after_validation(self):
        summary = self.root / 'github-summary'
        self.env.update(FIXTURE_STATUS='1', FIXTURE_OUTCOME='findings',
                        GITHUB_STEP_SUMMARY=str(summary), GITHUB_ACTIONS='true')
        result = self.run_ci('coccicheck')
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        text = summary.read_text()
        self.assertEqual(text.count('Coccinelle: FAIL'), 1)
        self.assertIn('scst/source.c:8:1: ERROR: finding', text)
        self.assertIn('Coverage and completion', text)
        self.assertIn('CI validation: FAIL', text)
        self.assertNotIn('::group::', text)

    def test_job_summary_cannot_publish_pass_after_a_late_make_failure(self):
        summary = self.root / 'github-summary'
        self.env.update(FIXTURE_MAKE_TAIL_EXIT='7', GITHUB_STEP_SUMMARY=str(summary))
        result = self.run_ci()
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn('CI validation: FAIL', summary.read_text())
        self.assertNotIn('PASS', summary.read_text())

    def test_failed_frontend_is_not_completed_source_findings(self):
        self.env.update(FIXTURE_STATUS="1", FIXTURE_OUTCOME="findings", FIXTURE_BAD_RENDER="1")
        for tool in ("cppcheck", "clang", "clang-tidy"):
            with self.subTest(tool=tool):
                result = self.run_ci(tool)
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertIn("analysis incomplete", result.stdout)
                self.assertNotIn("::error::", result.stdout)

    def test_basic_analyzers_cannot_report_incomplete_scans_as_findings(self):
        self.env.update(FIXTURE_STATUS="1", FIXTURE_OUTCOME="findings", FIXTURE_NATIVE_INCOMPLETE="1")
        for tool in ("coccicheck", "cppcheck", "checkpatch", "clang", "clang-tidy"):
            with self.subTest(tool=tool):
                result = self.run_ci(tool)
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertNotIn("::error::", result.stdout)

    def test_checkpatch_requires_every_native_file_completion(self):
        self.env.update(FIXTURE_STATUS="1", FIXTURE_OUTCOME="findings",
                        FIXTURE_MISSING_COMPLETION="1")
        result = self.run_ci("checkpatch")
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertNotIn("::error::", result.stdout)

    def test_checkpatch_clean_after_exceptions_requires_native_completion(self):
        self.env["FIXTURE_EXEMPT"] = "1"
        result = self.run_ci("checkpatch")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.env["FIXTURE_MISSING_COMPLETION"] = "1"
        result = self.run_ci("checkpatch")
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)

    def test_checkpatch_needs_only_its_own_tool_and_data(self):
        assets = self.root / "checkpatch"
        (self.root / "kernel/scripts").rename(assets)
        shutil.rmtree(self.root / "kernel")
        self.env["CHECKPATCH_PATH"] = str(assets)
        for name in ("sparse", "smatch", "cppcheck", "spatch"):
            (self.bin / name).unlink()
        result = self.run_ci("checkpatch")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertFalse((self.root / ".cache/lint/kernel.config").exists())
        (assets / "spelling.txt").unlink()
        result = self.run_ci("checkpatch")
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("missing Checkpatch tool/data", result.stderr)

    def test_coccicheck_needs_no_prepared_kernel_or_other_analyzers(self):
        rules = self.root / "rules"
        (self.root / "kernel/scripts/coccinelle").rename(rules)
        shutil.rmtree(self.root / "kernel")
        self.env["COCCI_RULES_PATH"] = str(rules)
        for name in ("sparse", "smatch", "cppcheck"):
            (self.bin / name).unlink()
        result = self.run_ci("coccicheck")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertFalse((self.root / ".cache/lint/kernel.config").exists())
        (rules / "fixture.cocci").unlink()
        result = self.run_ci("coccicheck")
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("no kernel Coccinelle rules", result.stderr)

    def test_build_analyzers_need_only_the_selected_checker(self):
        for tool in ("sparse", "smatch", "cppcheck"):
            with self.subTest(tool=tool):
                for name in ("sparse", "smatch", "cppcheck", "spatch"):
                    (self.bin / name).chmod(0o755 if name == tool else 0o644)
                result = self.run_ci(tool)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        (self.root / "kernel/Module.symvers").unlink()
        for tool in ("sparse", "smatch", "cppcheck"):
            with self.subTest(tool=tool):
                result = self.run_ci(tool)
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertIn("prepared kernel build tree", result.stderr)

    def test_make_failure_without_a_new_report_cannot_reuse_previous_results(self):
        self.assertEqual(self.run_ci().returncode, 0)
        self.env["FIXTURE_NO_REPORT"] = "1"
        result = self.run_ci()
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertNotIn("raw diagnostic fixture", result.stdout)

    def test_report_from_another_tool_is_not_accepted(self):
        self.env["FIXTURE_REPORT_TOOL"] = "smatch"
        result = self.run_ci("sparse")
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertNotIn("raw diagnostic fixture", result.stdout)

    def test_missing_components_or_kunit_cannot_pass(self):
        self.env["FIXTURE_COVERAGE"] = "partial"
        result = self.run_ci()
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("every module component and KUnit", result.stderr)

    def test_previous_report_is_not_printed_or_accepted(self):
        self.env["FIXTURE_STALE"] = "1"
        result = self.run_ci()
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertNotIn("raw diagnostic fixture", result.stdout)

    def test_failed_preparation_does_not_dump_old_logs(self):
        self.assertEqual(self.run_ci().returncode, 0)
        (self.root / "kernel/.config").write_text("# CONFIG_KUNIT is not set\n")
        result = self.run_ci()
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertNotIn("raw diagnostic fixture", result.stdout)


if __name__ == "__main__":
    unittest.main()
