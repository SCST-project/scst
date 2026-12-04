"""Replay a configured C compilation as a read-only Clang frontend action."""

import re
from functools import lru_cache
from pathlib import Path
import subprocess

from lint_common import run

# GCC Kbuild options for code generation and diagnostic presentation. Keep
# unknown options visible to Clang, including unsupported ABI or target flags.
GCC_ONLY = {
    "-fconserve-stack", "-fno-allow-store-data-races", "-fzero-init-padding-bits=all",
    "-mindirect-branch-register", "-mindirect-branch-cs-prefix", "-mrecord-mcount",
    "-mskip-rax-setup", "-Werror=designated-init",
}
GCC_NUMBER = re.compile(r"-(?:falign-jumps|fmin-function-alignment|fdiagnostics-show-context)=\d+")
REPLACE = {"-mpreferred-stack-boundary=2": "-mstack-alignment=4",
           "-mpreferred-stack-boundary=3": "-mstack-alignment=8",
           "-mindirect-branch=thunk-extern": "-mretpoline-external-thunk",
           "-fsanitize=bounds-strict": "-fsanitize=array-bounds",
           "-Wimplicit-fallthrough=5": "-Wimplicit-fallthrough"}
CONTEXT = {"-D", "-U", "-I", "-isystem", "-idirafter", "-iquote", "-include", "-imacros",
           "-x", "-target", "--target", "-isysroot", "--sysroot", "-B"}
JOINED_OUTPUT = ("-MF", "-MT", "-MQ", "-MJ")
OUTPUT = {"-o", *JOINED_OUTPUT}


@lru_cache(maxsize=32)
def compiler_target(compiler, cwd):
    result = run([compiler, "-dumpmachine"], cwd=cwd, stdout=subprocess.PIPE,
                 stderr=subprocess.PIPE, text=True)
    target = result.stdout.strip()
    if result.returncode or not re.fullmatch(r"[a-zA-Z0-9_.+-]+", target):
        raise ValueError(f"Cannot determine {compiler} target: {result.stderr.strip()}")
    return "--target=" + target


def frontend_args(entry):
    """Keep compiler cwd, target and header context, dropping object/dependency outputs."""
    cwd, source = Path(entry["directory"]), Path(entry["file"])
    args = iter(entry["arguments"])
    compiler = next(args)
    if Path(compiler).name in {"ccache", "sccache"}:
        compiler = next(args, "")
    if not re.fullmatch(r"(?:[\w.+-]+-)?(?:cc|gcc|clang)(?:-[\d.]+)?", Path(compiler).name):
        raise ValueError(f"Unsupported C compiler in database: {compiler}")
    flags, inputs = [], []
    for arg in args:
        if arg in CONTEXT | OUTPUT:
            value = next(args, None)
            if value is None:
                raise ValueError(f"Missing argument for {arg}")
            if arg in CONTEXT:
                flags.extend([arg, value])
        elif (arg in {"-c", "-MD", "-MMD", "-MP"} or arg.startswith(JOINED_OUTPUT) or
              re.fullmatch(r"-Wp,-MM?D,[^,]+", arg)):
            continue
        elif arg.startswith("-Wp,") and any(part.startswith("-M") for part in arg.split(",")[1:]):
            raise ValueError(f"Unsupported preprocessor dependency options: {arg}")
        elif arg in GCC_ONLY or GCC_NUMBER.fullmatch(arg):
            continue
        elif arg.startswith(("@", "-fplugin", "-save-temps", "--save-temps", "-fprofile-generate",
                             "-fprofile-arcs", "-ftest-coverage", "-gsplit-dwarf", "-M",
                             "-serialize-diagnostics", "-fdiagnostics-file", "-ftime-trace")) or arg in {
                "-S", "-E", "--", "--analyze", "-Xclang", "-Xanalyzer", "-Xpreprocessor",
                "-emit-llvm", "-fsyntax-only", "--dependencies", "--user-dependencies"}:
            raise ValueError(f"Unsupported compiler action or side output: {arg}")
        elif arg.startswith("-"):
            flags.append(REPLACE.get(arg, arg))
        else:
            inputs.append((cwd / arg).resolve())
    if inputs != [source]:
        raise ValueError(f"Expected one compilation of {source}, got {inputs}")
    if not any(arg in {"--target", "-target"} or arg.startswith("--target=") for arg in flags):
        flags.insert(0, compiler_target(compiler, str(cwd)))
    return [*flags, "-fno-color-diagnostics"]
