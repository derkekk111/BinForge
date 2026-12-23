"""Checks for decompile-verify task extraction."""

import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from binforge.verify_tasks import (
    MANIFEST,
    _format_types,
    _source_format_types,
    _widen_format_types,
    build_candidate,
    code_generation_flags,
    compile_command_from_database,
    dedupe,
    read_tasks,
    reconcile_candidate_imports,
    top_level_items,
    write_tasks,
)
from scripts.extract_verify_tasks import collect

ROOT = Path(__file__).resolve().parent.parent
FIXTURE = ROOT / "tests" / "fixtures" / "verify_tasks"


class CandidateTests(unittest.TestCase):
    def test_splits_top_level_items(self):
        items = top_level_items((FIXTURE / "stats.c").read_text())
        functions = [i.name for i in items if i.kind == "func"]
        self.assertEqual(functions, ["bump", "clamp", "fib", "mean", "count_above", "record", "twice", "apply", "report"])

    def test_candidate_binds_other_functions_and_globals(self):
        candidate, original = build_candidate(
            FIXTURE / "stats.c", "count_above", {"bump", "clamp"}, {"g_threshold": 0}, [FIXTURE])
        self.assertIn("int bump(int amount);", candidate)  # static stripped, body removed
        self.assertIn("extern int g_threshold;", candidate)
        self.assertNotIn("g_threshold = 10", candidate)
        self.assertIn("#define MAX_ITEMS 16", candidate)  # local header inlined
        self.assertIn("bump(1);", original)

    def test_inlined_function_keeps_body(self):
        candidate, _ = build_candidate(FIXTURE / "stats.c", "record", {"fib"}, {"g_counter": 0}, [FIXTURE])
        self.assertIn("if (value < lo)", candidate)

    def test_format_types(self):
        self.assertEqual(_format_types("%.8s...: %d\n", False), ["char *", "int"])
        self.assertEqual(_format_types("%*d %lu %f %%", False), ["int", "int", "unsigned long", "double"])
        self.assertEqual(_format_types("%d %*s", True), ["void *"])
        source = 'if (x) printf("%s: %d\\n", a, b); else printf("(%s) %d", a, b);'
        self.assertEqual(_source_format_types(source, "printf"), ["char *", "int"])
        self.assertIsNone(_source_format_types('printf("%d", a); printf("%f", d);', "printf"))
        # Disagreeing %d / %f sites still produce one Space-ready vector.
        self.assertEqual(_widen_format_types([("int",), ("double",)]), ["double"])

    def test_atoi_macro_when_binary_imported_strtol(self):
        class _Bin:
            imports = {0x1000: "strtol"}

        callees: dict = {"strtol": 0x1000}
        candidate = "#undef _FORTIFY_SOURCE\n#define __NO_INLINE__ 1\n#include <stdlib.h>\nint main(){ return atoi(\"9\"); }\n"
        out = reconcile_candidate_imports(candidate, callees, _Bin())
        self.assertIn("#define atoi(s) ((int)strtol((s), 0, 10))", out)
        self.assertIn("strtol", callees)
        self.assertNotIn("atoi", callees)

    def test_codegen_flags(self):
        flags = "-m64 -O2 -g -fPIE -fPIC -fno-inline -fstack-protector-all -I/x -DFOO=1 -Wall"
        self.assertEqual(code_generation_flags(flags),
                         ["-m64", "-O2", "-g", "-fPIE", "-fPIC", "-fno-inline", "-fstack-protector-all"])


@unittest.skipUnless(importlib.util.find_spec("ziglang") and importlib.util.find_spec("capstone"),
                     "needs ziglang to cross-compile x86-64 Linux ELFs")
class DemoPipelineTests(unittest.TestCase):
    def test_demo_extracts_tasks_from_saved_sources(self):
        with tempfile.TemporaryDirectory() as out:
            subprocess.run([sys.executable, str(ROOT / "scripts" / "verify_tasks_demo.py"), "--out", out],
                           check=True, capture_output=True)
            tasks = {t["task_id"]: t for t in json.loads((Path(out) / "decompile_verify.json").read_text())}
        report = tasks["O2_pie-stats_demo-report"]
        self.assertEqual(report["e_type"], "ET_DYN")
        self.assertIn("printf", report["bindings"])  # reached through a tail call
        self.assertIn("variadic_types", report["interfaces"])
        record = tasks["O2_nopie-stats_demo-record"]
        self.assertIn("callees: {}", record["bindings"])  # clamp was inlined
        self.assertIn("g_counter", record["bindings"])
        main = tasks["O0_nopie-stats_demo-main"]
        self.assertIn("memory_ranges", main["interfaces"])
        self.assertIn("-g", main["variant"]["cflags"].split())


class DatasetCollectTests(unittest.TestCase):
    def test_task_stream_round_trips_and_dedupes(self):
        tasks = [{"task_id": i, "dedup_key": key, "candidate": "],\n[\n"} for i, key in enumerate("aba")]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "tasks.json"
            for expected in ([], tasks):
                self.assertEqual(write_tasks(path, iter(expected)), len(expected))
                self.assertEqual(json.loads(path.read_text()), expected)
                self.assertEqual(list(read_tasks(path)), expected)

            def interrupted():
                yield tasks[0]
                raise RuntimeError

            with self.assertRaises(RuntimeError):
                write_tasks(path, interrupted())
            self.assertEqual(list(read_tasks(path)), tasks)
            self.assertEqual([p.name for p in Path(tmp).iterdir()], ["tasks.json"])
            unique = list(dedupe(lambda: read_tasks(path)))
        self.assertEqual([(t["task_id"], t["same_code_in"]) for t in unique], [(0, [2]), (1, [])])

    def test_compile_command_rewrites_saved_root(self):
        with tempfile.TemporaryDirectory() as tmp:
            saved = Path(tmp)
            (saved / "compile_commands.json").write_text(json.dumps([{
                "directory": "/build/work",
                "file": "/build/work/stats.c",
                "arguments": ["clang", "-g", "-c", "/build/work/stats.c", "-o", "/build/work/stats.o"],
            }]))
            argv = compile_command_from_database(saved, "/build/work")(saved / "stats.c")
        self.assertEqual(argv, ["clang", "-g"])

    def test_collect_keeps_x86_64_tasks_and_records_other_arches(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sources = root / "sources"
            x86 = sources / "coreutils" / "gcc-13.3.0_x86_64_O2"
            arm = sources / "coreutils" / "gcc-13.3.0_arm_64_O2"
            x86.mkdir(parents=True)
            arm.mkdir(parents=True)
            task = {"task_id": "gcc-13.3.0_x86_64_O2-ls-main", "repo": "coreutils", "name": "main",
                    "dedup_key": "main:ET_DYN:abc", "binary_path": "/bins/ls", "function_address": "0x1000",
                    "candidate": "int main(void) { return 0; }", "bindings": "callees: {}\nglobals: {}\n",
                    "interfaces": ""}
            (x86 / "tasks.json").write_text(json.dumps([task, task]))
            (x86 / "skipped.json").write_text("[]")
            (x86 / MANIFEST).write_text(json.dumps({
                "work_dir": "/build/work",
                "variant": {"name": "gcc-13.3.0_x86_64_O2", "project": "coreutils", "arch": "x86_64"},
            }))
            (arm / "tasks.json").write_text("[]")
            (arm / "skipped.json").write_text(json.dumps([{"reason": "unsupported arch arm_64"}]))
            (arm / MANIFEST).write_text(json.dumps({
                "work_dir": "/build/work",
                "variant": {"name": "gcc-13.3.0_arm_64_O2", "project": "coreutils", "arch": "arm_64"},
            }))
            index = collect(root, sources, root / "out", dedupe_tasks=True)
            written = json.loads((root / "out" / "coreutils.json").read_text())
        self.assertEqual(index["tasks"], 1)
        self.assertEqual(index["variants"], 2)
        self.assertEqual(written[0]["task_id"], task["task_id"])
        self.assertEqual(written[0]["same_code_in"], [task["task_id"]])


if __name__ == "__main__":
    unittest.main()
