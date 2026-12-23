"""Build a small project in several variants and turn the binaries into decompile-verify tasks.

Mimics what compile_manager does per variant (build with -g, copy binaries out, delete the
work directory) with the source-capture hook in place, then extracts tasks from the saved
sources only. Default compiler is zig's clang targeting x86_64 glibc, so it runs on macOS.

    python scripts/verify_tasks_demo.py --out /tmp/vt_demo
    cd /tmp/vt_demo && python ~/idioms-realtype/gradio_access.py --tasks decompile_verify.json
"""

from __future__ import annotations

import argparse
import itertools
import json
import shlex
import shutil
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from binforge.verify_tasks import ImportPrototypes, dedupe, extract_tasks, save_variant_sources  # noqa: E402

FIXTURE = Path(__file__).resolve().parent.parent / "tests" / "fixtures" / "verify_tasks"
# zig turns on UBSan for unoptimized builds; BinForge toolchains do not.
DEFAULT_CC = f"{shlex.quote(sys.executable)} -m ziglang cc -target x86_64-linux-gnu.2.31 -fno-sanitize=all"


def variants(full: bool):
    opts = ["O0", "O1", "O2", "O3"] if full else ["O0", "O2"]
    for opt, pie, no_inline, ssp in itertools.product(opts, [False, True], [False, True] if full else [False],
                                                      [False, True] if full else [False]):
        cflags = ["-g", f"-{opt}", "-fPIE" if pie else "-fno-PIE"]
        cflags += ["-fno-inline"] if no_inline else []
        cflags += ["-fstack-protector-all"] if ssp else ["-fno-stack-protector"]
        name = f"{opt}_{'pie' if pie else 'nopie'}" + ("_noinline" if no_inline else "") + ("_ssp" if ssp else "")
        yield {"name": name, "opt": opt, "pie": pie, "no_inline": no_inline, "stack_protector": ssp,
               "cflags": " ".join(cflags), "ldflags": "-pie" if pie else "-no-pie"}


def build(cc: list[str], variant: dict, work: Path) -> Path:
    shutil.copytree(FIXTURE, work)
    commands, objects = [], []
    for source in sorted(work.glob("*.c")):
        obj = source.with_suffix(".o")
        argv = cc + shlex.split(variant["cflags"]) + ["-c", source.name, "-o", obj.name]
        subprocess.run(argv, cwd=work, check=True)
        commands.append({"directory": str(work), "file": source.name, "arguments": argv})
        objects.append(obj.name)
    (work / "compile_commands.json").write_text(json.dumps(commands, indent=2))
    subprocess.run(cc + shlex.split(variant["ldflags"]) + objects + ["-o", "stats_demo"], cwd=work, check=True)
    return work / "stats_demo"


def probe_command(saved: Path, original_root: str):
    entries = json.loads((saved / "compile_commands.json").read_text())

    def command(source: Path) -> list[str]:
        for entry in entries:
            if Path(entry["file"]).name == source.name:
                argv, skip = [], False
                for arg in entry["arguments"]:
                    if skip or arg in ("-c", entry["file"]):
                        skip = False
                        continue
                    if arg == "-o":
                        skip = True
                        continue
                    argv.append(arg.replace(original_root, str(saved)))
                return argv
        raise FileNotFoundError(f"no compile command for {source}")

    return command


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, default=Path("/tmp/vt_demo"))
    parser.add_argument("--cc", default=DEFAULT_CC)
    parser.add_argument("--full", action="store_true", help="O0-O3 x PIE x -fno-inline x stack protector (32)")
    parser.add_argument("--no-dedupe", action="store_true")
    args = parser.parse_args()
    cc = shlex.split(args.cc)
    shutil.rmtree(args.out, ignore_errors=True)

    tasks, skipped = [], []
    for variant in variants(args.full):
        variant = {**variant, "project": "verify_tasks_fixture", "compiler": args.cc}
        with tempfile.TemporaryDirectory(prefix="bf_work_") as tmp:
            work = Path(tmp) / f"stats_{variant['name']}"
            binary = build(cc, variant, work)
            bins = args.out / "bins" / variant["name"]
            bins.mkdir(parents=True)
            shutil.copy2(binary, bins / binary.name)
            saved = save_variant_sources([binary], work, args.out / "sources" / variant["name"], variant)
            original_root = str(work.resolve())
        # work dir is gone here, exactly like after compile_manager's cleanup
        rel = str((bins / "stats_demo").relative_to(args.out))
        tasks += extract_tasks(args.out / rel, saved, variant=variant, binary_rel=rel,
                               import_prototypes=ImportPrototypes(probe_command(saved, original_root)),
                               original_root=original_root, skipped=skipped)

    total = len(tasks)
    if not args.no_dedupe:
        tasks = list(dedupe(lambda: tasks))
    (args.out / "decompile_verify.json").write_text(json.dumps(tasks, indent=2))
    (args.out / "skipped.json").write_text(json.dumps(skipped, indent=2))
    print(f"{total} function instances -> {len(tasks)} tasks after dedupe; {len(skipped)} skipped "
          f"{dict(Counter(s['reason'] for s in skipped))}")
    for task in tasks:
        f = task["features"]
        print(f"  {task['task_id']:<32} {task['e_type']:<7} {task['function_address']:>10}  "
              f"calls={f['has_calls']} fp={f['floating_point']} rec={f['recursion']} "
              f"shared_with={len(task['same_code_in'])}")


if __name__ == "__main__":
    main()
