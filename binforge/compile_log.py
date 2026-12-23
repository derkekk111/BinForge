"""Record the compile command of every C file in a build, and replay it as a preprocessor run."""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import subprocess
import sys
from collections.abc import Iterable
from pathlib import Path

LOG = "binforge_compile_log.jsonl"
SHIMS = "binforge_shims"
DROP = {"-c", "-S", "-MD", "-MMD", "-MP", "-MG"}
DROP_WITH_VALUE = {"-o", "-MF", "-MT", "-MQ"}
LAUNCHER = "launch"
# The debug info of code compiled through a shim names its command with this flag. The flag
# changes nothing else: it only seeds names that gcc would otherwise make up at random.
STAMP = "-frandom-seed=binforge-"
UNIT_ID = re.compile(rf"{STAMP}([0-9a-f]{{16}})")

_SHIM = """#!{python} -IS
import hashlib, json, os, sys
real, *args = [*{real!r}, *sys.argv[1:]]
if any(a.endswith(".c") for a in args) and not {{"-E", "-M", "-MM", "-fsyntax-only"}} & set(args):
    entry = {{"directory": os.getcwd(), "arguments": [real, *args]}}
    entry["id"] = hashlib.sha256(json.dumps(entry).encode()).hexdigest()[:16]
    fd = os.open({log!r}, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644)
    os.write(fd, (json.dumps(entry) + "\\n").encode())
    os.close(fd)
    # clang only records its flags on request, gcc always does.
    args += ["-grecord-command-line"] * ("clang" in os.path.basename(real)) + [{stamp!r} + entry["id"]]
os.execvp(real, [real, *args])
"""


def install_shims(work_dir: Path, compilers: list[str], path: str) -> Path:
    """Directory to put first in PATH so that each compiler logs its command and then runs.

    Reading ``make`` output instead would miss commands hidden by libtool, silent rules
    and shell loops. ``LAUNCHER`` in the same directory takes the compiler as its first
    argument, for CMake, which calls compilers by absolute path.
    """
    shims = work_dir / SHIMS
    shims.mkdir(exist_ok=True)
    found = {name: [real] for name in compilers if (real := shutil.which(name, path=path))}
    for name, real in {**found, LAUNCHER: []}.items():
        shim = shims / name
        shim.write_text(_SHIM.format(python=sys.executable, real=real, log=str(work_dir / LOG), stamp=STAMP))
        shim.chmod(0o755)
    return shims


def compile_commands(work_dir: Path) -> dict[str, list[dict]]:
    """Recorded commands per resolved source path.

    One source can be compiled several times with different macros, for example for
    a static and a shared library. Commands that a shim logged have an ``id``; for the
    others only the last one is kept.
    """
    log = work_dir / LOG
    entries = [json.loads(line) for line in log.read_text().splitlines()] if log.is_file() else []
    database = work_dir / "compile_commands.json"
    entries += json.loads(database.read_text()) if database.is_file() else []
    commands: dict[str, dict[str | None, dict]] = {}
    for entry in entries:
        argv = entry.get("arguments") or shlex.split(entry["command"])
        for source in (a for a in argv[1:] if a.endswith(".c")):
            path = os.path.realpath(os.path.join(entry["directory"], source))
            others = {a for a in argv[1:] if a.endswith(".c") and a != source}
            commands.setdefault(path, {})[entry.get("id")] = {
                **entry, "arguments": [a for a in argv if a not in others]}
    return {path: list(found.values()) for path, found in commands.items()}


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
    # Many a config.h defines _FORTIFY_SOURCE unless it is defined already, so define it as off.
    argv += ["-E", "-w", "-U_FORTIFY_SOURCE", "-D_FORTIFY_SOURCE=0", "-D__NO_INLINE__=1"]
    result = subprocess.run(argv, cwd=entry["directory"], capture_output=True)
    return result.stdout if result.returncode == 0 else None
