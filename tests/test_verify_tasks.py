"""Checks for decompile-verify task extraction."""

import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from binforge.compile_log import compile_commands, install_shims, preprocess
from binforge.source_unit import RememberedUnit, SourceUnit, Unsupported
from binforge.verify_tasks import (
    CALLS,
    MANIFEST,
    _format_types,
    _load_binary,
    _source_format_types,
    _widen_format_types,
    code_generation_flags,
    compile_error,
    dedupe,
    extract_tasks,
    read_tasks,
    reconcile_candidate_imports,
    save_variant_sources,
    unit_loader,
    write_tasks,
)
from scripts.extract_verify_tasks import collect

ROOT = Path(__file__).resolve().parent.parent
FIXTURE = ROOT / "tests" / "fixtures" / "verify_tasks"


def unit(source: str | Path) -> SourceUnit:
    text = source if isinstance(source, str) else preprocess({"directory": str(source.parent), "arguments": ["gcc", str(source)]})
    return SourceUnit(text.encode() if isinstance(text, str) else text)


@unittest.skipUnless(shutil.which("gcc"), "needs gcc to preprocess and check candidates")
class CandidateTests(unittest.TestCase):
    def standalone(self, source, target, out_of_line=(), bound=()):
        head, body, declared, externs = unit(source).standalone(target, set(out_of_line), set(bound))
        self.assertIsNone(compile_error(head + body), head + body)
        return head, body, declared, externs

    def test_binds_other_functions_and_globals(self):
        head, body, declared, externs = self.standalone(
            FIXTURE / "stats.c", "count_above", {"bump", "clamp", "count_above"}, {"g_threshold", "g_counter"})
        self.assertIn("int bump(int amount);", head)  # static stripped, body removed
        self.assertIn("extern int g_threshold;", head)
        self.assertNotIn("g_counter", head)  # unused
        self.assertIn("bump(1);", body)
        self.assertEqual((declared, externs), ({"bump"}, {"g_threshold"}))

    def test_inlined_function_keeps_body(self):
        _, body, _, _ = self.standalone(FIXTURE / "stats.c", "record", {"fib", "record"}, {"g_counter"})
        self.assertIn("if (value < lo)", body)

    def test_static_forward_declarations_are_exported(self):
        source = "static int f(int); static int g(int); static int g(int x) { return f(x); } static int f(int x) { return x ? g(x - 1) : 0; }"
        head, _, declared, _ = self.standalone(source, "g", {"f", "g"})
        self.assertNotIn("static", head)
        self.assertEqual(declared, {"f"})

    def test_types_are_cut_to_what_the_function_inspects(self):
        constants = ", ".join(f"C{i}" for i in range(100))
        source = f"""enum big {{ {constants} }};
            struct inner {{ int deep; }}; struct outer {{ struct inner *p; enum big kind; }};
            typedef struct outer outer_t;
            int is_two(outer_t *o) {{ return o->kind == C2; }}
            struct inner *pass(struct outer *o, struct inner *i) {{ return o ? i : 0; }}
            unsigned long size(void) {{ return sizeof(struct inner); }}
            typedef struct inner inner_t; unsigned long size_t_(void) {{ return sizeof(inner_t); }}
            struct inner *next(struct inner *i) {{ return i + 1; }}"""
        head, _, _, _ = self.standalone(source, "is_two")
        self.assertIn("{ C0 = 0, C2 = 2, C99 = 99 }", head)
        self.assertIn("kind", head)
        self.assertNotIn("deep", head)
        self.assertNotIn("kind", self.standalone(source, "pass")[0])
        for name in ("size", "size_t_", "next"):
            self.assertIn("deep", self.standalone(source, name)[0])

    def test_extern_array_keeps_its_length(self):
        head, *_ = self.standalone("static const int t[] = {1, 2, 3}; int n(void) { return sizeof t / sizeof *t; }", "n", (), {"t"})
        self.assertIn("extern const int t[3];", head)

    def test_kinds_missing_from_the_python_binding(self):
        self.standalone("enum __attribute__((flag_enum)) e { A = 1, B = 2 }; int f(enum e x) { return x & B; }", "f")
        self.standalone("_Float16 half(_Float16 x) { return x / 2; }", "half")

    def test_c23_keywords(self):
        source = """static_assert(sizeof(int) == 4); bool flip(bool x); void *none(void) { return nullptr; }
            bool both(bool a, bool *b) { return a && *b ? true : flip(false); }"""
        self.standalone(source, "none")
        head, *_ = self.standalone(source, "both", {"flip"})
        self.assertNotIn("nullptr", head)  # unused
        self.assertEqual(unit(source).prototype("flip"), "_Bool flip(_Bool x);")

    def test_standard_comes_from_the_compile_arguments(self):
        def head(*arguments):
            source = b"int f(void) { return 0; } int g(void) { return true; }"
            return SourceUnit(source, ["gcc", *arguments, "-c", "a.c"]).standalone("g", set(), set())[0]
        self.assertIn("#define true 1", head("-std=gnu99", "-std=gnu2x"))  # the last one counts
        self.assertNotIn("#define", head("-std=gnu2x", "-std=gnu99"))

    def test_compile_arguments_are_saved(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = (Path(tmp) / "work").resolve()
            work.mkdir()
            (work / "a.c").write_text("bool f(bool x) { return x ? true : false; }")
            command = ["gcc", "-g", "-std=gnu2x", "-c", "a.c"]
            subprocess.run([*command, "-o", "a.o"], cwd=work, check=True)
            (work / "compile_commands.json").write_text(json.dumps([{"directory": str(work), "file": "a.c", "arguments": command}]))
            saved = save_variant_sources([work / "a.o"], work, Path(tmp) / "saved", {"name": "v", "cflags": "-g"})
            (version,) = json.loads((saved / MANIFEST).read_text())["units"][str(work / "a.c")]
            self.assertEqual(version["arguments"], command)
            head, body, *_ = unit_loader(saved)(str(work / "a.c")).standalone("f", set(), set())
        self.assertIsNone(compile_error(head + body))

    def test_c17_source_may_define_c23_keywords(self):
        source = "typedef int bool; enum { false, true }; bool f(x) int x; { return x ? true : false; }"
        head, *_ = self.standalone(source, "f")
        self.assertNotIn("#define", head)

    def test_unnamed_struct_keeps_its_body(self):
        head, *_ = self.standalone("typedef struct {char b[6];} mac_t; mac_t *f(mac_t *m) { return m; }", "f")
        self.assertIn("char b[6]", head)

    def test_line_markers_inside_a_declaration_are_removed(self):
        head, *_ = self.standalone('static\n# 9 "x.h" 3 4\n_Bool\n# 9 "x.h"\n on; _Bool f(void) { return on; }', "f", (), {"on"})
        self.assertNotIn("#", head)

    def test_deallocator_attribute_is_dropped(self):
        source = "void drop(void *); void *make(int) __attribute__((malloc)) __attribute__((malloc(drop, 1))); void *f(void) { return make(1); }"
        self.assertNotIn("drop", self.standalone(source, "f")[0])

    def test_remembered_unit_parses_once_per_question(self):
        parses = []
        source = "int g; static int h(void) { return 1; } int f(void) { return g + h(); }"
        remembered = RememberedUnit(lambda: parses.append(1) or unit(source))
        first = remembered.standalone("f", {"f", "h", "elsewhere"}, {"g"})
        count = len(parses)
        self.assertEqual(remembered.standalone("f", dict.fromkeys("fh").keys(), {"g", "other"}), first)
        self.assertEqual(len(parses), count)
        self.assertNotEqual(remembered.standalone("f", {"f"}, {"g"})[:2], first[:2])  # h inlined
        for _ in range(2):
            with self.assertRaises(Unsupported):
                remembered.lines("missing")

    def test_all_globals_of_one_statement_become_extern(self):
        head, _, _, variables = self.standalone(
            "static int a = 1, *b = &a, c[] = {1, 2}; int f(void) { return a + *b + c[0]; }", "f", (), {"a", "b", "c"})
        self.assertIn("extern int a, *b, c[2];", head)
        self.assertEqual(variables, {"a", "b", "c"})

    def test_type_defined_in_return_type(self):
        source = """static enum { okay, bogus } check(int x) { return x ? bogus : okay; }
            static int next(void) { static int n[2] = {1, 2}; return n[0]; }
            int f(int x) { return check(x) == bogus ? next() : 0; }"""
        for out_of_line in ({"check", "next"}, {"next"}, set()):
            _, _, declared, _ = self.standalone(source, "f", out_of_line)
            self.assertEqual(declared, out_of_line)

    def test_edits_keywords_not_text(self):
        source = """static int g __attribute__((section(".static;=x"))) = 1, h[] = {1, 2};
            static __inline__ __attribute__((section("inline"), always_inline)) int k(int a[static 2]) { return a[0]; }
            static const char *s = "\u00e9"; int f(void) { return g + k(h) + *s; }"""
        head, *_ = self.standalone(source, "f", {"k"}, {"g", "h", "s"})
        for text in ('extern int g __attribute__((section(".static;=x"))), h[2];', "int k(int a[static 2])",
                     'section("inline")', "extern const char *s;"):
            self.assertIn(text, head)
        self.assertNotIn("always_inline", head)

    def test_portable_prototypes(self):
        u = unit("typedef struct s S; enum e {A}; char *f(const S *p, enum e k, const char *const *v, ...); void g(void); struct t {int x;} h(void);")
        self.assertEqual(u.prototype("f"), "char *f(void *p, int k, char **v, ...);")
        self.assertEqual(u.prototype("g"), "void g(void);")
        self.assertIsNone(u.prototype("h"))

    def test_aliased_import_compiles_after_its_declaration(self):
        class _Bin:
            imports = {0x1000: "strtol"}

        head, body, *_ = unit("extern int atoi(const char *); int f(char *s) { return atoi(s); }").standalone("f", set(), set())
        self.assertIsNone(compile_error(reconcile_candidate_imports(head + CALLS + body, {}, _Bin())))

    def test_original_lines(self):
        file, first, last = unit(FIXTURE / "stats.c").lines("bump")
        self.assertEqual(file, str(FIXTURE / "stats.c"))
        lines = (FIXTURE / "stats.c").read_text().splitlines()[first - 1:last]
        self.assertIn("bump(int amount)", lines[0])
        self.assertEqual(lines[-1], "}")

    def test_shims_record_real_commands(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp).resolve()
            (work / "sub").mkdir()
            (work / "sub" / "a.c").write_text("#include <stdio.h>\nint a = N;\n")
            shims = install_shims(work, ["gcc", "no-such-compiler"], os.environ["PATH"])
            self.assertEqual([p.name for p in shims.iterdir()], ["gcc"])
            subprocess.run("gcc -DN=3 -MD -MF a.d -c a.c -o a.o", shell=True, check=True, cwd=work / "sub",
                           env={**os.environ, "PATH": f"{shims}:{os.environ['PATH']}"})
            self.assertTrue((work / "sub" / "a.o").is_file())
            text = preprocess(*compile_commands(work)[str(work / "sub" / "a.c")])
        self.assertIn(b"int a = 3;", text)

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
        candidate = "int main(){ return atoi(\"9\"); }\n"
        out = reconcile_candidate_imports(candidate, callees, _Bin())
        self.assertIn("#define atoi(s) ((int)strtol((s), 0, 10))", out)
        self.assertIn("strtol", callees)
        self.assertNotIn("atoi", callees)

    def test_codegen_flags(self):
        flags = "-m64 -O2 -g -fPIE -fPIC -fno-inline -fstack-protector-all -I/x -DFOO=1 -Wall"
        self.assertEqual(code_generation_flags(flags),
                         ["-m64", "-O2", "-g", "-fPIE", "-fPIC", "-fno-inline", "-fstack-protector-all"])


@unittest.skipUnless(importlib.util.find_spec("ziglang") or shutil.which("clang"), "needs a C compiler")
class DemoPipelineTests(unittest.TestCase):
    def test_demo_extracts_tasks_from_saved_sources(self):
        with tempfile.TemporaryDirectory() as out:
            subprocess.run([sys.executable, str(ROOT / "scripts" / "verify_tasks_demo.py"), "--out", out,
                            *([] if importlib.util.find_spec("ziglang") else ["--cc", "clang"])],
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


class SameNameTests(unittest.TestCase):
    def test_static_names_resolve_within_their_file(self):
        source = """static int state[4] = {{{0}}}; __attribute__((noinline)) static int step(int x) {{ state[x & 3] += {0}; return state[{0}]; }}
            int run_{0}(int x) {{ return step(x) + {0}; }}"""
        with tempfile.TemporaryDirectory() as tmp:
            work, bins = Path(tmp) / "work", Path(tmp) / "bins"
            work.mkdir(), bins.mkdir()
            names = ["a.c", "b.c", "main.c"]
            for text, name in zip((source.format(1), source.format(2), "int run_1(int), run_2(int); int main(int c, char **v) { return run_1(c) + run_2(c); }"), names):
                (work / name).write_text(text)
            for opt in ("-O0", "-O2"):
                binary = bins / f"p{opt}"
                flags = ["gcc", "-g", opt, "-no-pie", "-fno-pie"]
                subprocess.run([*flags, *names, "-o", str(binary)], cwd=work, check=True)
                (work / "compile_commands.json").write_text(json.dumps(
                    [{"directory": str(work), "file": n, "arguments": [*flags, "-c", n]} for n in names]))
                saved = save_variant_sources([binary], work, Path(tmp) / f"saved{opt}",
                                             variant := {"name": "v", "cflags": f"-g {opt}"})
                skipped = []
                tasks = {(t["name"], Path(t["source_file"]).name): t for t in extract_tasks(
                    binary, saved, variant=variant, binary_rel="p", load_unit=unit_loader(saved),
                    original_root=str(work.resolve()), skipped=skipped)}
                self.assertEqual([s for s in skipped if "toolchain" not in s["reason"]], [])
                step = {f: tasks["step", f]["function_address"] for f in names[:2]}
                self.assertNotEqual(step["a.c"], step["b.c"])
                self.assertEqual(len({t["task_id"] for t in tasks.values()}), len(tasks))
                variables = set()
                for number, f in enumerate(names[:2], 1):
                    self.assertIn(f'step: "{step[f]}"', tasks[f"run_{number}", f]["bindings"])
                    variables.add(tasks["step", f]["bindings"])
                    self.assertIn(f"+= {number}", tasks["step", f]["candidate"])
                self.assertEqual(len(variables), 2)


def extract(source: str, *flags: str, compiler: str = "gcc", output: str = "a.o"):
    """Tasks by name, skipped functions, and the loaded binary for one source file."""
    with tempfile.TemporaryDirectory() as tmp:
        work = (Path(tmp) / "work").resolve()
        work.mkdir()
        (work / "a.c").write_text(source)
        binary, compile_ = work / output, [compiler, "-g", *flags]
        subprocess.run([*compile_, "a.c", "-o", str(binary)], cwd=work, check=True)
        (work / "compile_commands.json").write_text(json.dumps(
            [{"directory": str(work), "file": "a.c", "arguments": [*compile_, "-c", "a.c"]}]))
        saved = save_variant_sources([binary], work, Path(tmp) / "saved", variant := {"name": "v", "cflags": " ".join(["-g", *flags])})
        skipped = []
        tasks = {t["name"]: t for t in extract_tasks(
            binary, saved, variant=variant, binary_rel="a", load_unit=unit_loader(saved),
            original_root=str(work), skipped=skipped)}
        return tasks, skipped, _load_binary(binary)


class BinaryFactsTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("clang"), "needs clang")
    def test_clang_globals_are_bound(self):
        source = "static int quiet = 0; void hush(int x) { quiet = x; } int loud(void) { return !quiet; } int main(void) { return loud(); }"
        for dwarf in ("-gdwarf-4", "-gdwarf-5"):
            tasks, *_ = extract(source, "-O0", dwarf, compiler="clang", output="a")
            self.assertIn("extern int quiet;", tasks["loud"]["candidate"])
            self.assertIn("quiet:", tasks["loud"]["bindings"])
            self.assertEqual(tasks["loud"]["global_types"], {"quiet": {"type": "int quiet", "size": 4}})

    @unittest.skipUnless(shutil.which("gcc"), "needs gcc")
    def test_function_with_a_cold_part(self):
        source = """__attribute__((cold, noinline)) void fail(int x) { __asm__ volatile("" :: "r"(x)); }
            static __attribute__((noinline)) int split(int x) { if (x > 100) { fail(x); fail(x + 1); return -1; } return x * 3; }
            int caller(int x) { return split(x) + 1; }
            int main(int c, char **v) { return caller(c); }"""
        for dwarf in ("-gdwarf-4", "-gdwarf-5"):
            tasks, skipped, binary = extract(source, "-O2", dwarf, output="a")
            split = next(f for f in binary.functions if f.name == "split")
            self.assertEqual(len(split.parts), 2)
            self.assertIn(("split", split.low), binary.named)
            self.assertIn("fail:", tasks["split"]["bindings"])  # called only from the cold part
            self.assertNotIn(".cold", tasks["split"]["bindings"])
            self.assertFalse(tasks["split"]["features"]["has_loop"])
            self.assertIn(f'split: "{tasks["split"]["function_address"]}"', tasks["caller"]["bindings"])
            self.assertNotIn("* 3", tasks["caller"]["candidate"])

    @unittest.skipUnless(shutil.which("gcc"), "needs gcc")
    def test_addresses_loaded_from_the_got(self):
        source = """int shared = 1; int *table[] = {&shared};
            int twice(int x) { return x * 2; }
            int (*pick(void))(int) { return twice; }
            int read(void) { return shared; }
            int *first(void) { return table[0]; }"""
        tasks, _, _ = extract(source, "-O0", "-fPIC", "-shared", output="liba.so")
        self.assertIn(f'twice: "{tasks["twice"]["function_address"]}"', tasks["pick"]["bindings"])
        self.assertNotIn("* 2", tasks["pick"]["candidate"])
        self.assertIn("shared:", tasks["read"]["bindings"])
        self.assertIn("table:", tasks["first"]["bindings"])


@unittest.skipUnless(shutil.which("gcc"), "needs gcc")
class RepeatedCompileTests(unittest.TestCase):
    """One source file compiled several times with different macros."""

    def build(self, tmp: str, source: str, *variants: tuple[str, ...], extra: tuple[list[str], ...] = (), compiler: str = "gcc"):
        work = (Path(tmp) / "work").resolve()
        work.mkdir()
        (work / "a.c").write_text(source)
        commands, binaries = [], []
        for i, macros in enumerate(variants):
            commands.append([compiler, "-g", "-O0", *macros, "-c", "a.c", "-o", f"{i}.o"])
            subprocess.run(commands[-1], cwd=work, check=True)
            subprocess.run([compiler, f"{i}.o", "-o", f"p{i}"], cwd=work, check=True)
            binaries.append(work / f"p{i}")
        (work / "compile_commands.json").write_text(json.dumps(
            [{"directory": str(work), "file": "a.c", "arguments": c} for c in (*commands, *extra)]))
        saved = save_variant_sources(binaries, work, Path(tmp) / "saved", variant := {"name": "v", "cflags": "-g -O0"})
        load, results = unit_loader(saved), []
        for binary in binaries:
            skipped = []
            results.append(({t["name"]: t for t in extract_tasks(
                binary, saved, variant=variant, binary_rel=binary.name, load_unit=load,
                original_root=str(work), skipped=skipped)}, {s["name"]: s["reason"] for s in skipped}))
        return results

    def test_each_binary_gets_its_own_version(self):
        source = """
            #if N == 1
            int main(void) { return 1; }
            #else
            int helper(int x) { return x + N; }
            int main(void) { return helper(N); }
            #endif"""
        with tempfile.TemporaryDirectory() as tmp:
            (one, _), (two, _) = self.build(tmp, source, ("-DN=1",), ("-DN=2",), extra=(["gcc", "-MM", "-DN=3", "a.c", "-o", "a.d"],))
        self.assertIn("return 1;", one["main"]["candidate"])
        self.assertIn("helper(2)", two["main"]["candidate"])
        self.assertIn("helper", two)

    def test_versions_with_thread_local_variables(self):
        source = "__thread int t; int main(void) { if (N > 1) t += N; return t + N; }"
        for compiler in filter(shutil.which, ("gcc", "clang")):
            with tempfile.TemporaryDirectory() as tmp:
                results = self.build(tmp, source, ("-DN=1",), ("-DN=2",), compiler=compiler)
            for n, (tasks, _) in enumerate(results, 1):
                self.assertIn(f"return t + {n};", tasks["main"]["candidate"])

    def test_versions_that_cannot_be_told_apart_are_skipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            for tasks, skipped in self.build(tmp, "int main(void) { return N; }", ("-DN=1",), ("-DN=2",)):
                self.assertNotIn("main", tasks)
                self.assertEqual(skipped["main"], "several compiled versions of the source file match the binary")

    def test_rewritten_object_keeps_the_last_command(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp).resolve()
            (work / "compile_commands.json").write_text(json.dumps(
                [{"directory": str(work), "command": f"gcc -DN={n} -c a.c"} for n in (1, 2)]))
            (command,) = compile_commands(work)[str(work / "a.c")]
        self.assertIn("-DN=2", command["arguments"])


@unittest.skipUnless(shutil.which("gcc"), "needs gcc")
class SharedLibraryTests(unittest.TestCase):
    def test_calls_to_own_functions_through_the_plt(self):
        source = """int leaf(int x) { return x * 3; }
            static __attribute__((noinline)) int hidden(int x) { return x ^ 5; }
            int caller(int x) { return leaf(x) + hidden(x) + 1; }
            int again(int x) { extern int self(int) __asm__("again"); return x ? self(x - 1) * x : 1; }"""
        tasks, skipped, binary = extract(source, "-O0", "-fPIC", "-fplt", "-shared", output="liba.so")
        stub = next(a for a, name in binary.imports.items() if name == "leaf")
        self.assertIn(f'leaf: "{0x400000 + stub:#x}"', tasks["caller"]["bindings"])
        self.assertIn(f'hidden: "{tasks["hidden"]["function_address"]}"', tasks["caller"]["bindings"])
        self.assertIn("int leaf(int x)", tasks["caller"]["interfaces"])
        self.assertEqual([(s["name"], s["reason"]) for s in skipped], [("again", "recursive call through the PLT")])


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
