"""Record the compile command of every C file in a build, and replay it as a preprocessor run."""

from __future__ import annotations

import json
import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

LOG = "binforge_compile_log.jsonl"
SHIMS = "binforge_shims"
DROP = {"-c", "-S", "-MD", "-MMD", "-MP", "-MG"}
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


def compile_commands(work_dir: Path) -> dict[str, dict]:
    """Last recorded command per source file, keyed by resolved source path."""
    log = work_dir / LOG
    entries = [json.loads(line) for line in log.read_text().splitlines()] if log.is_file() else []
    for database in (work_dir / "compile_commands.json", *work_dir.glob("bb_build_*/compile_commands.json")):
        entries += json.loads(database.read_text()) if database.is_file() else []
    commands = {}
    for entry in entries:
        argv = entry.get("arguments") or shlex.split(entry["command"])
        for source in (a for a in argv[1:] if a.endswith(".c")):
            path = os.path.realpath(os.path.join(entry["directory"], source))
            others = {a for a in argv[1:] if a.endswith(".c") and a != source}
            commands[path] = {"directory": entry["directory"], "arguments": [a for a in argv if a not in others]}
    return commands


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
