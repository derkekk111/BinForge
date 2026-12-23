"""Checks for decompile-verify task extraction."""

import gzip
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from binforge.compile_log import LAUNCHER, compile_commands, install_shims, preprocess
from binforge.source_unit import RememberedUnit, SourceUnit, Unsupported
from binforge.verify_tasks import (
    FORTIFY_ALIASES,
    CALLS,
    MANIFEST,
    Skip,
    _format_types,
    _load_binary,
    _source_format_types,
    _widen_format_types,
    code_generation_flags,
    candidate_compiler,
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

    def test_type_named_only_in_an_alignment(self):
        source = """typedef unsigned long word; struct s { _Alignas(_Alignof(word) == 8 ? 16 : 0) int k[4]; };
            typedef int half; struct t { int k __attribute__((aligned(sizeof(half)))); };
            int f(struct s *s) { return s->k[0]; } int g(struct t *t) { return t->k; }"""
        self.assertIn("word;", self.standalone(source, "f")[0])
        self.assertIn("word;", self.standalone(source.replace("_Alignas(", '_Alignas\n# 1 "a.c"\n('), "f")[0])
        self.assertIn("half;", self.standalone(source, "g")[0])

    def test_array_size_outlives_the_initializer(self):
        head = self.standalone("enum { N = 3, M }; static int a[N] = { M }; int f(int i) { return a[i]; }", "f", bound={"a"})[0]
        self.assertIn("N = 3", head)

    def test_pointer_difference_needs_the_struct(self):
        source = "struct s { int a[3]; }; long f(struct s *p, struct s *q) { return p - q; } int g(struct s *p, struct s *q) { return p == q; }"
        self.assertIn("a[3]", self.standalone(source, "f")[0])
        self.assertNotIn("a[3]", self.standalone(source, "g")[0])

    def test_attribute_order_that_only_clang_accepts(self):
        source = """__attribute__((__nonnull__(1))) __attribute__((cold)) [[__nodiscard__]] int *f(int *);
            __attribute__((cold)) [[__nodiscard__]] static int h(int x) { return x; }
            __attribute__((cold)) [[__nodiscard__]] static int g(int *p) { return h(*f(p)); }"""
        head, body, *_ = self.standalone(source, "g")
        self.assertIn("[[__nodiscard__]] __attribute__((__nonnull__(1))) __attribute__((cold))  int *f(int *);", head)
        self.assertNotIn("static int g", body)

    def test_checked_by_the_compiler_that_built_the_binary(self):
        self.assertTrue(candidate_compiler({"compiler": "clang-19.1.7"}).endswith("/clang-19.1.7/bin/clang"))
        self.assertEqual([candidate_compiler(v) for v in ({"compiler": "gcc-13.3.0"}, {})], ["gcc", "gcc"])

    def test_check_generates_code(self):
        source = """#pragma GCC push_options
            #pragma GCC target("avx2")
            __attribute__((always_inline, gnu_inline)) extern inline int g(void) { return 1; }
            #pragma GCC pop_options
            int f(void) { return g(); }"""
        self.assertIn("target specific option mismatch", compile_error(source))

    def test_broken_compiler_is_not_a_candidate_error(self):
        with self.assertRaises(RuntimeError):
            compile_error("int x;", "false")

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
            self.assertEqual({p.name for p in shims.iterdir()}, {"gcc", LAUNCHER})
            subprocess.run("gcc -DN=3 -MD -MF a.d -c a.c -o a.o", shell=True, check=True, cwd=work / "sub",
                           env={**os.environ, "PATH": f"{shims}:{os.environ['PATH']}"})
            self.assertTrue((work / "sub" / "a.o").is_file())
            text = preprocess(*compile_commands(work)[str(work / "sub" / "a.c")])
        self.assertIn(b"int a = 3;", text)

    def test_config_header_cannot_turn_fortify_on(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "a.c").write_text("#ifndef _FORTIFY_SOURCE\n#define _FORTIFY_SOURCE 2\n#endif\nint level = _FORTIFY_SOURCE;\n")
            for flags in ([], ["-D_FORTIFY_SOURCE=3"]):
                self.assertIn(b"int level = 0;", preprocess({"directory": tmp, "arguments": ["gcc", "-O2", *flags, "-c", "a.c"]}))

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


class FortifyTests(unittest.TestCase):
    def test_macros_call_what_glibc_exports(self):
        source = ""
        for name, (_, declaration, macro) in FORTIFY_ALIASES.items():
            given = [p for p in declaration[declaration.index("(") + 1:-2].split(", ") if not re.search(r"\b(flag|size\d)$", p)]
            passed = ", ".join("1" if p == "..." else re.search(r"\w+$", p)[0] for p in given)
            source += f"{declaration}\n{macro}\nvoid f_{name}({', '.join(p for p in given if p != '...')}) {{ {name}({passed}); }}\n"
        with tempfile.TemporaryDirectory() as tmp:
            library = Path(tmp) / "a.so"
            subprocess.run(["gcc", "-O2", "-w", "-fno-builtin", "-shared", "-fPIC", "-Wl,-z,defs", "-x", "c", "-", "-o", library],
                           input=source, text=True, check=True)
            self.assertLessEqual({checked for checked, *_ in FORTIFY_ALIASES.values()}, set(_load_binary(library).imports.values()))

    def test_candidate_calls_the_checked_import(self):
        source = """#include <stdarg.h>
#include <stdio.h>
#include <string.h>
char buf[8];
__attribute__((noinline)) void say(const char *fmt, ...) { va_list a; va_start(a, fmt); vfprintf(stderr, fmt, a); va_end(a); }
int main(int argc, char **argv) { memcpy(buf, argv[0], argc); say("%s", buf); return 0; }"""
        tasks, *_ = extract(source, "-O2", "-U_FORTIFY_SOURCE", "-D_FORTIFY_SOURCE=2", output="a")
        for name, checked in (("say", "__vfprintf_chk"), ("main", "__memcpy_chk")):
            self.assertIn(f"  {checked}: ", tasks[name]["bindings"])
            self.assertRegex(tasks[name]["candidate"], rf"#define \w+\(.*\) {checked}\(")
            self.assertIn(checked, tasks[name]["interfaces"])


@unittest.skipUnless(shutil.which("gcc"), "needs gcc")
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

    def build(self, source: str, *variants: tuple[str, ...], compiler: str = "gcc", launcher: bool = False):
        with tempfile.TemporaryDirectory() as tmp:
            work = (Path(tmp) / "work").resolve()
            work.mkdir()
            (work / "a.c").write_text(source)
            shims, binaries = install_shims(work, [compiler], os.environ["PATH"]), []
            command = [str(shims / LAUNCHER), shutil.which(compiler)] if launcher else [str(shims / compiler)]
            for i, macros in enumerate(variants):
                subprocess.run([*command, "-g", "-O0", *macros, "-c", "a.c", "-o", f"{i}.o"], cwd=work, check=True)
                subprocess.run([*command, f"{i}.o", "-o", f"p{i}"], cwd=work, check=True)
                binaries.append(work / f"p{i}")
            subprocess.run([*command, "-MM", "-DN=99", "a.c", "-o", "a.d"], cwd=work, check=True)
            saved = save_variant_sources(binaries, work, Path(tmp) / "saved", variant := {"name": "v", "cflags": "-g -O0"})
            load = unit_loader(saved)
            return [{t["name"]: t["candidate"] for t in extract_tasks(
                binary, saved, variant=variant, binary_rel=binary.name, load_unit=load, original_root=str(work))}
                for binary in binaries]

    def test_each_binary_gets_its_own_version(self):
        # Same function names and sizes, so only the stamp tells the versions apart.
        source = "__thread int t; int main(void) { return t + N; }"
        for compiler in filter(shutil.which, ("gcc", "clang")):
            for launcher in (False, True):
                with self.subTest(compiler=compiler, launcher=launcher):
                    results = self.build(source, ("-DN=1",), ("-DN=2",), ("-DN=1", "-DUNUSED"), compiler=compiler, launcher=launcher)
                    self.assertEqual([next(n for n in (1, 2, 99) if f"t + {n};" in r["main"]) for r in results], [1, 2, 1])

    def test_version_is_not_guessed(self):
        with tempfile.TemporaryDirectory() as tmp:
            saved = Path(tmp)
            (saved / "a.gz").write_bytes(gzip.compress(b"int f(void) { return 1; }"))
            version = {"file": "a.gz", "arguments": [], "ids": ["1"]}
            (saved / MANIFEST).write_text(json.dumps({"units": {"one.c": [version], "two.c": [version, {**version, "ids": ["2"]}]}}))
            load = unit_loader(saved)
            self.assertIn("f", load("one.c").functions)
            self.assertIn("f", load("two.c", "2").functions)
            for arguments in (("one.c", "3"), ("two.c",), ("two.c", "3")):
                with self.assertRaises(Skip):
                    load(*arguments)


@unittest.skipUnless(shutil.which("gcc"), "needs gcc")
class LinkedSourceTests(unittest.TestCase):
    def test_source_linked_into_another_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = (Path(tmp) / "work").resolve()
            (work / "generic").mkdir(parents=True)
            (work / "generic" / "a.c").write_text("int main(void) { return 0; }")
            (work / "a.c").symlink_to("generic/a.c")
            command = ["gcc", "-g", "a.c", "-o", "p"]
            subprocess.run(command, cwd=work, check=True)
            (work / "compile_commands.json").write_text(json.dumps([{"directory": str(work), "file": "a.c", "arguments": command}]))
            saved = save_variant_sources([work / "p"], work, Path(tmp) / "saved", variant := {"name": "v", "cflags": "-g"})

            def names(skipped):
                return [t["name"] for t in extract_tasks(work / "p", saved, variant=variant, binary_rel="p", load_unit=unit_loader(saved),
                                                         original_root=str(work), skipped=skipped)]
            self.assertEqual(names([]), ["main"])
            (saved / "a.c").unlink()
            self.assertEqual(names(skipped := []), [])
            self.assertIn("project source file was not saved", [s["reason"] for s in skipped])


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
