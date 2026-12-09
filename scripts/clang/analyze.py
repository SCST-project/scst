#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run the selected Clang tool once for each configured SCST C command."""

import argparse
import json
import os
from pathlib import Path
import plistlib
from xml.parsers.expat import ExpatError
import shutil
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
from analyzer_policy import CLANG_TOOLS, load_policy  # noqa: E402
from analyzer_report import show_result  # noqa: E402
from clang.commands import frontend_args  # noqa: E402
from clang.exceptions import anchored_exception, declarations  # noqa: E402
from compile_commands import collect, read_database, write_json  # noqa: E402
from lint_common import entrypoint, forced_kernel_root, log_path, report_lock, run  # noqa: E402
from lint_kbuild import build_lock  # noqa: E402
from lint_scope import tracked_sources  # noqa: E402


def plist_findings(path, cwd):
    data = plistlib.loads(path.read_bytes())
    if (not isinstance(data, dict) or not data.get("clang_version") or
            not isinstance(data.get("files"), list) or not isinstance(data.get("diagnostics"), list)):
        raise ValueError(f"Incomplete Clang analyzer report: {path}")
    for item in data["diagnostics"]:
        loc = item["location"]
        yield dict(file=str((cwd / data["files"][loc["file"]]).resolve()),
                   line=loc["line"], column=loc["col"], check=item["check_name"],
                   message=item["description"])


def tidy_findings(directory, source, cwd):
    # A clean run need not produce fixes. The native timing profile proves
    # clang-tidy actually ran checks on this input even in that case.
    profiles = list((directory / "profile").glob("*.json"))
    if len(profiles) != 1:
        raise ValueError("Missing or ambiguous clang-tidy check profile")
    profile = json.loads(profiles[0].read_bytes())
    if (cwd / profile["file"]).resolve() != source or not profile["profile"]:
        raise ValueError("clang-tidy profile does not match the selected source")
    export = directory / "diagnostics.yaml"
    if not export.exists():
        return
    import yaml

    try:
        data = yaml.safe_load(export.read_bytes())
    except yaml.YAMLError as error:
        raise ValueError(f"Invalid clang-tidy export: {export}") from error
    if (cwd / data["MainSourceFile"]).resolve() != source or not isinstance(data["Diagnostics"], list):
        raise ValueError("clang-tidy diagnostics do not match the selected source")
    for item in data["Diagnostics"]:
        if item["Level"] != "Warning" or item["DiagnosticName"] == "clang-diagnostic-error":
            raise ValueError(f"clang-tidy frontend error: {export}")
        message = item["DiagnosticMessage"]
        path = (Path(item["BuildDirectory"]) / message["FilePath"]).resolve()
        offset = message["FileOffset"]
        content = path.read_bytes()
        if not 0 <= offset <= len(content):
            raise ValueError(f"Invalid diagnostic offset: {path}:{offset}")
        yield dict(file=str(path), line=content.count(b"\n", 0, offset) + 1,
                   column=offset - content.rfind(b"\n", 0, offset),
                   check=item["DiagnosticName"], message=message["Message"])


def tidy_configuration(policy):
    return "--config=" + json.dumps({"Checks": "-*," + ",".join(policy["checks"]),
                                     "HeaderFilterRegex": ".*", "UseColor": False,
                                     "SystemHeaders": True, "InheritParentConfig": False})


def prepare(tool, policy, log):
    if not shutil.which(tool):
        raise ValueError(f"{tool} is not installed")
    if tool == "clang-tidy":
        try:
            import yaml  # noqa: F401
        except ImportError as error:
            raise ValueError("clang-tidy report collection requires PyYAML") from error
        command = [tool, tidy_configuration(policy), "--list-checks"]
        result = run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        log.write_bytes(result.stdout)
        enabled = set(result.stdout.decode().split())
        if result.returncode or not set(policy["checks"]).issubset(enabled):
            raise ValueError("Configured clang-tidy checks are unavailable; see the native log")


def analyze_unit(tool, entry, directory, policy, log):
    directory.mkdir()
    cwd, source = Path(entry["directory"]), Path(entry["file"])
    args = frontend_args(entry)
    if tool == "clang":
        plist = directory / "diagnostics.plist"
        command = [tool, "--analyze", "--analyzer-output", "plist-multi-file", *args,
                   str(source), "-o", str(plist)]
    else:
        command = [tool, tidy_configuration(policy),
                   "--export-fixes=" + str(directory / "diagnostics.yaml"),
                   "--enable-check-profile", "--store-check-profile=" + str(directory / "profile"),
                   str(source), "--", *args]
    write_json(directory / "command.json", dict(directory=str(cwd), arguments=command))
    with (directory / "native.log").open("wb") as stream:
        result = run(command, cwd=cwd, stdout=stream, stderr=subprocess.STDOUT)
    with log.open("ab") as output, (directory / "native.log").open("rb") as stream:
        output.write(f"\n{directory.name}: {source} (exit {result.returncode})\n".encode())
        shutil.copyfileobj(stream, output)
    if result.returncode:
        raise ValueError(f"{tool} exited with status {result.returncode}")
    return list(plist_findings(plist, cwd) if tool == "clang" else tidy_findings(directory, source, cwd))


def diagnostic_exception(item, root, kernel, policy, source_rules):
    path = Path(item["file"])
    if path.is_relative_to(root):
        relative = str(path.relative_to(root))
        item["file"] = relative
        key = relative, item["line"], item["check"], item["message"]
        if key in source_rules:
            return source_rules[key]
        locations = policy.get("source_exceptions", [])
        for rule in policy.get("macro_exceptions", []):
            if rule["check"] == item["check"] and rule["message"] == item["message"]:
                line = path.read_bytes().splitlines()[item["line"] - 1]
                if line[item["column"] - 1:].startswith(rule["macro"].encode() + b"("):
                    return rule["reason"]
    elif kernel and path.is_relative_to(kernel):
        header = path.relative_to(kernel)
        relative = str(header)
        if path.suffix == ".h" and (header.parts[0] == "include" or
                                    header.parts[:1] == ("arch",) and header.parts[2:3] == ("include",)):
            for rule in policy.get("kernel_header_checks", []):
                if rule["check"] == item["check"]:
                    return rule["reason"]
        locations = policy.get("kernel_exceptions", [])
    else:
        return None
    return anchored_exception(item, path, relative, locations)


def execute(root, tool, database=None):
    with report_lock(root, tool), build_lock(root):
        log = log_path(root, tool + ".log")
        directory = Path(tempfile.mkdtemp(prefix=tool + "-", dir=log.parent))
        report = dict(tool=tool, run_id=os.environ.get("SCST_LINT_RUN_ID"), outcome="incomplete",
                      exit_code=2, records_directory=str(directory), remaining=0, ignored=0,
                      selected_commands=[], checked_files=[], completed_commands=[], diagnostics=[],
                      failures=[])
        try:
            policy = load_policy(tool)
            sources = tracked_sources(root, tool)
            inline = declarations(root, sources, tool, policy)
            report["inline_exceptions"] = inline
            source_rules = {(e["file"], e["line"], e["rule"], e["message"]): e["reason"]
                            for e in inline if e["message"] is not None}
            eligible = {p for p in sources if p.suffix == ".c"}
            if eligible:
                prepare(tool, policy, log)
                if database is None:
                    database = directory / "compile_commands.json"
                    build_log = directory / "build.log"
                    report["build_log"] = str(build_log)
                    collect(root, database, log=build_log, locked=True)
                entries = [row for row in read_database(database, root) if Path(row["file"]) in eligible]
            else:
                entries = []
            report["selected_commands"] = [str(Path(row["file"]).relative_to(root)) for row in entries]
            for index, (entry, name) in enumerate(zip(entries, report["selected_commands"])):
                unit = directory / f"{index:04d}"
                try:
                    findings = analyze_unit(tool, entry, unit, policy, log)
                    kernel = forced_kernel_root(entry["arguments"], Path(entry["directory"]), root)
                    for item in findings:
                        item["exception"] = diagnostic_exception(item, root, kernel, policy, source_rules)
                    report["diagnostics"].extend(findings)
                    report["completed_commands"].append(name)
                except (OSError, ValueError, TypeError, KeyError, IndexError,
                        plistlib.InvalidFileException, ExpatError) as error:
                    report["failures"].append(f"{name} ({unit.name}): {error}")
            report["checked_files"] = sorted(set(report["completed_commands"]))
            report["ignored"] = sum(bool(row["exception"]) for row in report["diagnostics"])
            report["remaining"] = len(report["diagnostics"]) - report["ignored"]
            if not report["failures"]:
                status = int(bool(report["remaining"]))
                outcome = "skipped" if not entries else "findings" if status else "clean"
                report.update(exit_code=status, outcome=outcome)
        except (OSError, ValueError, subprocess.CalledProcessError) as error:
            report["failures"].append(str(error))
        finally:
            write_json(log.with_suffix(".json"), report)
            if os.environ.get("LINT_DEFER_REPORTS") != "1":
                show_result(report, log)
        return report["exit_code"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tool", choices=CLANG_TOOLS)
    parser.add_argument("--database", type=Path, help="replay an existing SCST compilation database")
    args = parser.parse_args()
    return execute(ROOT, args.tool, args.database)


if __name__ == "__main__":
    sys.exit(entrypoint(main))
