"""Record the compile command of every C file in a build, and replay it as a preprocessor run."""

from __future__ import annotations

import json
import os
import shlex
import shutil
import subprocess
import sys
from collections.abc import Iterable
from pathlib import Path

LOG = "binforge_compile_log.jsonl"
SHIMS = "binforge_shims"
DROP = {"-c", "-S", "-MD", "-MMD", "-MP", "-MG"}
NO_CODE = {"-M", "-MM", "-E", "-fsyntax-only"}
DROP_WITH_VALUE = {"-o", "-MF", "-MT", "-MQ"}

_SHIM = """#!{python} -IS
import json, os, sys
real = {real!r}
if any(a.endswith(".c") for a in sys.argv) and "-E" not in sys.argv:
    fd = os.open({log!r}, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644)
    os.write(fd, (json.dumps({{"directory": os.getcwd(), "arguments": [real, *sys.argv[1:]]}}) + "\\n").encode())
    os.close(fd)
os.execv(real, [real, *sys.argv[1:]])
"""


def install_shims(work_dir: Path, compilers: list[str], path: str) -> Path:
    """Directory to put first in PATH so that each compiler logs its command and then runs.

    Reading ``make`` output instead would miss commands hidden by libtool, silent rules
    and shell loops.
    """
    shims = work_dir / SHIMS
    shims.mkdir(exist_ok=True)
    for name in compilers:
        if real := shutil.which(name, path=path):
            shim = shims / name
            shim.write_text(_SHIM.format(python=sys.executable, real=real, log=str(work_dir / LOG)))
            shim.chmod(0o755)
    return shims


def _output(argv: list[str], source: str) -> str:
    named = [value for flag, value in zip(argv, argv[1:]) if flag == "-o"]
    return named[-1] if named else f"{Path(source).stem}.o" if "-c" in argv else "a.out"


def compile_commands(work_dir: Path) -> dict[str, list[dict]]:
    """Recorded commands per resolved source path: the last one for each file they wrote.

    One source can be compiled several times with different macros, for example for
    a static and a shared library.
    """
    log = work_dir / LOG
    entries = [json.loads(line) for line in log.read_text().splitlines()] if log.is_file() else []
    for database in (work_dir / "compile_commands.json", *work_dir.glob("bb_build_*/compile_commands.json")):
        entries += json.loads(database.read_text()) if database.is_file() else []
    commands: dict[str, dict[str, dict]] = {}
    for entry in entries:
        argv = entry.get("arguments") or shlex.split(entry["command"])
        if not NO_CODE.isdisjoint(argv):
            continue
        for source in (a for a in argv[1:] if a.endswith(".c")):
            path = os.path.realpath(os.path.join(entry["directory"], source))
            others = {a for a in argv[1:] if a.endswith(".c") and a != source}
            output = os.path.realpath(os.path.join(entry["directory"], _output(argv, source)))
            commands.setdefault(path, {})[output] = {
                "directory": entry["directory"], "arguments": [a for a in argv if a not in others], "output": output}
    return {path: list(outputs.values()) for path, outputs in commands.items()}


def distinct_sources(entries: Iterable[dict]) -> list[tuple[bytes, list[dict]]]:
    """Each different preprocessed text, with the commands that give it."""
    texts: dict[bytes, list[dict]] = {}
    for entry in entries:
        if (text := preprocess(entry)) is not None:
            texts.setdefault(text, []).append(entry)
    return list(texts.items())


def preprocess(entry: dict) -> bytes | None:
    """Preprocessed source for one command, or None if the compiler rejects it."""
    argv, skip = [], False
    for arg in entry["arguments"]:
        if skip:
            skip = False
        elif arg in DROP_WITH_VALUE:
            skip = True
        elif arg not in DROP:
            argv.append(arg)
    # Without these two, glibc headers turn printf into __printf_chk and atoi into an inline
    # strtol, neither of which the source calls.
    argv += ["-E", "-w", "-U_FORTIFY_SOURCE", "-D__NO_INLINE__=1"]
    result = subprocess.run(argv, cwd=entry["directory"], capture_output=True)
    return result.stdout if result.returncode == 0 else None
