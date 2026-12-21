# SPDX-License-Identifier: GPL-2.0-only
"""SCST build operations for OSA-K. Keep analyzer logic in the kit."""

from collections import Counter
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]
PROJECT = ROOT / "scripts/policy/project.json"


def make_environment():
    # The operation owns a fresh job pool. Do not inherit a parent make's
    # targets, jobserver descriptors, silent mode or command-line overrides.
    env = os.environ.copy()
    for name in ("MAKEFLAGS", "MFLAGS", "MAKEOVERRIDES", "MAKELEVEL"):
        env.pop(name, None)
    return env


def tracked_sources(*patterns):
    paths = subprocess.check_output(["git", "ls-files", "-z", "--", *patterns], cwd=ROOT)
    return [os.fsdecode(path) for path in paths.split(b"\0") if path]


def verify_inventory(name, expected, actual):
    wanted, found = Counter(expected), Counter(actual)
    if not wanted and not found:
        raise ValueError(f"Empty {name} inventory")
    if wanted != found:
        raise ValueError(f"Incomplete {name} inventory: missing={wanted - found}, "
                         f"unexpected={found - wanted}")


def context():
    release = os.environ.get("KVER", os.uname().release)
    kernel = os.environ.get("KDIR") or os.environ.get("KERNEL_BUILD")
    tree = Path(kernel or f"/lib/modules/{release}/build").resolve()
    version = tree / "include/config/kernel.release"
    if version.is_file():
        release = version.read_text().strip()
    sources = subprocess.check_output(
        ["make", "-s", "-f", "scripts/analysis.mk", "kunit-sources"], cwd=ROOT,
        env=make_environment(), text=True).strip().splitlines()
    # Kbuild and the analyzer both use objects.mk, so check it independently.
    verify_inventory("KUnit source", tracked_sources(":(glob)**/kunit/**/*.c"), sources)
    return {"required_sources": {"kernel": sources},
            "environment": {"KERNEL_BUILD": str(tree), "KVER": release,
                            "KUNIT_TEST": "y", "KUNIT_LABEL": "ALL"},
            "metadata": {"kernel": release}}


def make(*args, log=None):
    env = make_environment()
    subprocess.run(["make", "--no-silent", "-j" + env["BUILD_JOBS"], *args],
                   cwd=ROOT, env=env, stdout=log, stderr=subprocess.STDOUT, check=True)


def kbuild(module, checker, label, log=None):
    tree = Path(os.environ["KERNEL_BUILD"])
    if not {"CONFIG_KUNIT=y", "CONFIG_KUNIT=m"}.intersection((tree / ".config").read_text().splitlines()):
        raise ValueError(f"Kernel analysis requires CONFIG_KUNIT in {tree}")
    # The component recipes prepare headers, conftests and symbol dependencies.
    # A component can issue several M= builds in distinct working directories.
    directory = module
    options = []
    if module == "iscsi-scst":
        options.append("mods")
    elif module == "qla2x00t-32gbit":
        directory += "/qla2x00-target"
        options.append("BUILD_2X_MODULE=y")
    make("-C", directory, *options, "SCST_ANALYSIS=y", "KDIR=" + os.environ["KERNEL_BUILD"],
         "KVER=" + os.environ["KVER"], "KUNIT_TEST=y", "KUNIT_LABEL=ALL", "WERROR=n",
         "C=2", "V=0", "CHECK=" + checker, "quiet_cmd_force_checksrc=" + label, log=log)


def check(module, *checker):
    name = str(Path(module).relative_to(ROOT))
    if name not in json.loads(PROJECT.read_text())["modules"] or not checker:
        raise ValueError(f"Invalid Kbuild step for {name}")
    kbuild(name, shlex.join(checker).replace("$", "$$"), "CHECK $(abspath $<)")


def verify_inputs(expected, entries):
    actual = ((Path(row["directory"]), Path(row["directory"], row["file"]).resolve())
              for row in entries)
    verify_inventory("compiler", expected, actual)


def kernel_commands(work, log):
    generator = Path(os.environ["KERNEL_BUILD"]) / "scripts/clang-tools/gen_compile_commands.py"
    if not generator.is_file():
        raise ValueError(f"Missing Kbuild compilation database generator: {generator}")
    entries = []
    for module in json.loads(PROJECT.read_text())["modules"]:
        start = log.tell()
        # C=2 visits even up-to-date objects. Compare that inventory with
        # modules.order and .mod, never a recursive search for stale .cmd files.
        kbuild(module, "/bin/true", "SCST_CC $(CURDIR) $(abspath $<) $(abspath $@)", log)
        log.seek(start)
        expected = []
        for line in log:
            if line.lstrip().startswith(b"SCST_CC "):
                _, cwd, source, obj = os.fsdecode(line).split()
                if not Path(obj).is_file():
                    raise ValueError(f"Missing Kbuild object: {obj}")
                expected.append((Path(cwd), Path(source)))
        rows = []
        for cwd in dict.fromkeys(path for path, _ in expected):
            order = cwd / "modules.order"
            if not cwd.is_relative_to(ROOT / module) or not order.is_file():
                raise ValueError(f"Unexpected Kbuild module inventory: {order}")
            database = work / "module.json"
            subprocess.run([sys.executable, generator, "-d", cwd, "-o", database, order],
                           cwd=cwd, stdout=log, stderr=subprocess.STDOUT, check=True)
            # ProjectOps accepts Kbuild's quoted command and publishes direct argv.
            rows.extend(json.loads(database.read_text()))
            database.unlink()
        verify_inputs(expected, rows)
        entries.extend(rows)
    return entries


def record(directory, source, *argv):
    # Called by the same compile_c recipe as the real userspace object.
    if "-c" not in argv or source not in argv:
        raise ValueError(f"Not a compile command for {source}")
    entry = dict(directory=str(Path.cwd()), file=str(Path(source).resolve()), arguments=argv)
    with tempfile.NamedTemporaryFile("w", dir=directory, suffix=".json", delete=False) as out:
        json.dump(entry, out)


def userspace_commands(work, log):
    make("compile-commands-cli", f"COMPILE_COMMANDS_DIR={work}", log=log)
    entries = [json.loads(path.read_text()) for path in work.glob("*.json")]
    # usr/include/debug.c is included by each program's local debug.c.
    tracked = tracked_sources("iscsi-scst/usr/*.c", "usr/*/*.c", ":(exclude)usr/include/debug.c")
    sources = [ROOT / name for name in tracked]
    verify_inputs([(source.parent, source) for source in sources], entries)
    return sorted(entries, key=lambda row: row["file"])


def export(scope, output, log):
    commands = []
    with Path(log).open("w+b") as stream, tempfile.TemporaryDirectory() as directory:
        for target, collect in (("kernel", kernel_commands), ("userspace", userspace_commands)):
            if scope in (target, "all"):
                commands.extend(dict(target=target, entry=row)
                                for row in collect(Path(directory), stream))
        if not commands:
            raise ValueError(f"Unknown compilation target: {scope}")
    Path(output).write_text(json.dumps(dict(scope=scope, commands=commands)) + "\n")


if __name__ == "__main__":
    try:
        operation, *arguments = sys.argv[1:]
        if operation == "context":
            print(json.dumps(context()))
        else:
            {"check": check, "export": export, "record": record}[operation](*arguments)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(f"SCST build failed: {error}")
