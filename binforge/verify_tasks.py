"""Turn BinForge binaries (built with -g) into decompile-verify tasks.

Two entry points:

* ``save_variant_sources`` runs inside ``compile_manager`` before the work directory is
  deleted. It copies every source file the DWARF line tables reference, plus the final
  per-variant flags, so tasks can still be extracted after the build tree is gone.
* ``extract_tasks`` reads one binary's DWARF and machine code and emits tasks in the same
  format as the REALTYPE ``decompile_verify.json`` (``binary_path``, ``function_address``,
  ``candidate``, ``bindings``, ``interfaces``), with the original source function as the
  candidate so every task can be run as a positive control.
* ``write_variant_tasks`` writes those tasks next to the saved sources. The disassembler
  is x86-64, so other architectures are skipped. ``scripts/extract_verify_tasks.py``
  gathers every saved variant into one JSON file per project.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import tempfile
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

import yaml
from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_RIP
from elftools.elf.elffile import ELFFile

ANGR_BASE = 0x400000
MANIFEST = "verify_manifest.json"
TASKS = "tasks.json"
SKIPPED = "skipped.json"

BASE, POINTER, ARRAY, TYPEDEF = "DW_TAG_base_type", "DW_TAG_pointer_type", "DW_TAG_array_type", "DW_TAG_typedef"
STRUCT, UNION, ENUM, SUBROUTINE = "DW_TAG_structure_type", "DW_TAG_union_type", "DW_TAG_enumeration_type", "DW_TAG_subroutine_type"
QUALIFIERS = {"DW_TAG_const_type", "DW_TAG_volatile_type", "DW_TAG_restrict_type", "DW_TAG_atomic_type"}
KEYWORD = {STRUCT: "struct", UNION: "union", ENUM: "enum"}

FORMAT_ARG = {
    "printf": 0, "fprintf": 1, "sprintf": 1, "snprintf": 2, "dprintf": 1, "asprintf": 1, "syslog": 1,
    "err": 1, "errx": 1, "__printf_chk": 1, "__fprintf_chk": 2, "__sprintf_chk": 3,
    "scanf": 0, "__isoc99_scanf": 0, "sscanf": 1, "__isoc99_sscanf": 1, "fscanf": 1, "__isoc99_fscanf": 1,
}
SCANF_LIKE = {"scanf", "__isoc99_scanf", "sscanf", "__isoc99_sscanf", "fscanf", "__isoc99_fscanf"}
FIXED_VARIADIC = {"open": ["int"], "fcntl": ["long"], "ioctl": ["unsigned long"]}
ARG_REGS = ["rdi", "rsi", "rdx", "rcx", "r8", "r9"]
# Source call → (binary import after glibc inlining, candidate macro). When the binary only
# imported the right-hand symbol, keep the source spelling via a macro so the Space binds it.
IMPORT_ALIASES = {
    "atoi": ("strtol", "#undef atoi\n#define atoi(s) ((int)strtol((s), 0, 10))"),
    "atol": ("strtol", "#undef atol\n#define atol(s) (strtol((s), 0, 10))"),
    "atoll": ("strtoll", "#undef atoll\n#define atoll(s) (strtoll((s), 0, 10))"),
    "atof": ("strtod", "#undef atof\n#define atof(s) (strtod((s), 0))"),
}
# Source spelling → fortified import the binary may have when built with _FORTIFY_SOURCE.
FORTIFY_ALIASES = {
    "printf": ("__printf_chk", "#undef printf\n#define printf(...) __printf_chk(1, __VA_ARGS__)"),
    "fprintf": ("__fprintf_chk", "#undef fprintf\n#define fprintf(fp, ...) __fprintf_chk(1, (fp), __VA_ARGS__)"),
    "sprintf": ("__sprintf_chk", "#undef sprintf\n#define sprintf(buf, ...) __sprintf_chk(1, (buf), __builtin_object_size(buf, 2), __VA_ARGS__)"),
    "snprintf": ("__snprintf_chk", "#undef snprintf\n#define snprintf(buf, n, ...) __snprintf_chk((buf), (n), 1, __builtin_object_size(buf, 2), __VA_ARGS__)"),
}
# Code-generation flags a fixer must not add or drop; recorded with every task.
CODEGEN_FLAG = re.compile(r"^-(O\w*|g\w*|f(no-)?(pie|PIE|pic|PIC|inline\S*|stack-protector\S*|omit-frame-pointer|lto\S*)|m\S+|no-pie|pie)$")


class Skip(Exception):
    """Function cannot become a task; the message is the reason."""


# --------------------------------------------------------------------------- source capture


def _dwarf_source_files(binary: Path) -> set[str]:
    files: set[str] = set()
    with binary.open("rb") as handle:
        elf = ELFFile(handle)
        if not elf.has_dwarf_info():
            return files
        dwarf = elf.get_dwarf_info()
        for cu in dwarf.iter_CUs():
            program = dwarf.line_program_for_CU(cu)
            if program is None:
                continue
            for index in range(len(program.header.file_entry)):
                path = _file_entry_path(program.header, index, cu)
                if path:
                    files.add(path)
    return files


def code_generation_flags(cflags: str) -> list[str]:
    return [flag for flag in shlex.split(cflags) if CODEGEN_FLAG.match(flag)]


def save_variant_sources(binaries: list[Path], work_dir: Path, dest: Path, variant: dict) -> Path:
    """Copy the project sources the DWARF of ``binaries`` points at, and record the variant."""
    work_dir = work_dir.resolve()
    if "-g" not in shlex.split(variant.get("cflags", "")):
        raise ValueError(f"variant {variant.get('name')} was built without -g; no DWARF ground truth")
    copied: list[str] = []
    for binary in binaries:
        for path in _dwarf_source_files(binary):
            source = Path(path)
            try:
                relative = source.resolve().relative_to(work_dir)
            except (ValueError, OSError):
                continue  # toolchain / sysroot header
            if source.is_file() and str(relative) not in copied:
                (dest / relative).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(source, dest / relative)
                copied.append(str(relative))
    commands = work_dir / "compile_commands.json"
    if commands.is_file():
        shutil.copy2(commands, dest / "compile_commands.json")
    manifest = {
        "work_dir": str(work_dir),
        "variant": {**variant, "codegen_flags": code_generation_flags(variant.get("cflags", ""))},
        "binaries": [Path(b).name for b in binaries],
        "sources": sorted(copied),
    }
    dest.mkdir(parents=True, exist_ok=True)
    (dest / MANIFEST).write_text(json.dumps(manifest, indent=2))
    return dest


class EmptyPrototypes:
    """Import prototypes when no compile database is available."""

    def get(self, source: Path, names: list[str]) -> dict[str, str]:
        return {}


def compile_command_from_database(saved: Path, original_root: str):
    """argv for one saved source, from ``compile_commands.json``, without ``-c`` or ``-o``."""
    entries = json.loads((saved / "compile_commands.json").read_text())

    def command(source: Path) -> list[str]:
        for entry in entries:
            if Path(entry["file"]).name != source.name:
                continue
            arguments = entry.get("arguments")
            if arguments is None:
                arguments = shlex.split(entry["command"])
            argv, skip = [], False
            for arg in arguments:
                if skip or arg in ("-c", entry["file"]):
                    skip = False
                    continue
                if arg == "-o":
                    skip = True
                    continue
                argv.append(str(arg).replace(original_root, str(saved)))
            return argv
        raise FileNotFoundError(f"no compile command for {source}")

    return command


def prototypes_from_saved(saved: Path, original_root: str):
    if (saved / "compile_commands.json").is_file():
        return ImportPrototypes(compile_command_from_database(saved, original_root))
    return EmptyPrototypes()


def variant_binaries(base: Path, manifest: dict) -> list[Path]:
    """Copied ELF files for one saved variant."""
    variant = manifest["variant"]
    project = variant.get("project")
    name = variant.get("name", "")
    directory = base / "bins" / project if project else base / "bins" / name
    if not directory.is_dir() and (base / "bins" / name).is_dir():
        directory = base / "bins" / name
    if not directory.is_dir():
        return []
    prefix = variant.get("binary_prefix") or ""
    names = set(manifest.get("binaries") or [])
    found = []
    for path in sorted(directory.iterdir()):
        if not path.is_file():
            continue
        if prefix and path.name.startswith(prefix):
            found.append(path)
        elif not prefix and (not names or path.name in names):
            found.append(path)
    return found


def write_tasks(path: Path, tasks: Iterable[dict]) -> int:
    """Stream ``tasks`` into a JSON array with one task per line, and return the count.

    A task embeds its whole source file, so a variant's tasks can take gigabytes.
    """
    partial = path.with_name(path.name + ".partial")
    count = 0
    try:
        with partial.open("w") as handle:
            handle.write("[")
            for count, task in enumerate(tasks, 1):
                handle.write(("\n" if count == 1 else ",\n") + json.dumps(task))
            handle.write("\n]\n")
        partial.replace(path)  # an interrupted run must not look like a finished one
    finally:
        partial.unlink(missing_ok=True)
    return count


def read_tasks(path: Path) -> Iterator[dict]:
    """Stream tasks from ``write_tasks`` output; any other JSON array is loaded whole."""
    with path.open() as handle:
        if handle.readline() != "[\n":
            handle.seek(0)
            yield from json.load(handle)
            return
        for line in handle:
            if line != "]\n":
                yield json.loads(line.rstrip(",\n"))


def write_variant_tasks(binaries: list[Path], saved: Path, *, original_root: str) -> None:
    """Tasks for one x86-64 variant. Other architectures write an empty task list."""
    manifest = json.loads((saved / MANIFEST).read_text())
    variant = manifest["variant"]
    skipped: list[dict] = []

    def tasks() -> Iterator[dict]:
        if variant.get("arch") not in (None, "x86_64"):
            skipped.append({"binary": "", "name": "", "reason": f"unsupported arch {variant.get('arch')}"})
            return
        prototypes = prototypes_from_saved(saved, original_root)
        for binary in binaries:
            if not binary.is_file():
                skipped.append({"binary": str(binary), "name": "", "reason": "binary missing"})
                continue
            try:
                yield from extract_tasks(
                    binary, saved, variant=variant, binary_rel=str(binary.resolve()),
                    import_prototypes=prototypes, original_root=original_root, skipped=skipped,
                )
            except Skip as reason:
                skipped.append({"binary": str(binary), "name": "", "reason": str(reason)})

    write_tasks(saved / TASKS, tasks())
    (saved / SKIPPED).write_text(json.dumps(skipped))


def ensure_variant_tasks(base: Path, saved: Path) -> tuple[Path, list[dict]]:
    """Task file and skipped functions of one variant, extracted now unless the build did it."""
    tasks_path, skipped_path = saved / TASKS, saved / SKIPPED
    if not tasks_path.is_file():
        manifest = json.loads((saved / MANIFEST).read_text())
        write_variant_tasks(variant_binaries(base, manifest), saved, original_root=manifest["work_dir"])
    return tasks_path, json.loads(skipped_path.read_text()) if skipped_path.is_file() else []


def iter_saved_variants(sources: Path):
    """Yield ``(saved_dir, manifest)`` for every captured variant."""
    if not sources.is_dir():
        return
    for manifest_path in sorted(sources.rglob(MANIFEST)):
        yield manifest_path.parent, json.loads(manifest_path.read_text())


# --------------------------------------------------------------------------- DWARF helpers


def _name(die) -> str | None:
    attr = die.attributes.get("DW_AT_name")
    if attr is None:
        origin = die.attributes.get("DW_AT_abstract_origin") or die.attributes.get("DW_AT_specification")
        if origin is not None:
            key = "DW_AT_abstract_origin" if "DW_AT_abstract_origin" in die.attributes else "DW_AT_specification"
            return _name(die.get_DIE_from_attribute(key))
        return None
    value = attr.value
    return value.decode(errors="replace") if isinstance(value, bytes) else str(value)


def _type(die):
    return die.get_DIE_from_attribute("DW_AT_type") if "DW_AT_type" in die.attributes else None


def _strip(die):
    while die is not None and die.tag in QUALIFIERS:
        die = _type(die)
    return die


def _resolve(die):
    die = _strip(die)
    while die is not None and die.tag == TYPEDEF:
        die = _strip(_type(die))
    return die


def _file_entry_path(header, index: int, cu) -> str:
    try:
        entry = header.file_entry[index]
        dirs = header.include_directory
        if header.version >= 5:
            directory = dirs[entry.dir_index]
        elif entry.dir_index > 0:
            directory = dirs[entry.dir_index - 1]
        else:
            directory = cu.get_top_DIE().attributes["DW_AT_comp_dir"].value
        directory = directory.decode() if isinstance(directory, bytes) else str(directory)
        filename = entry.name.decode() if isinstance(entry.name, bytes) else str(entry.name)
        if not filename.startswith("/"):
            comp_dir = cu.get_top_DIE().attributes.get("DW_AT_comp_dir")
            if not directory.startswith("/") and comp_dir is not None:
                directory = os.path.join(comp_dir.value.decode(), directory)
            filename = os.path.join(directory, filename)
        return os.path.normpath(filename)
    except (IndexError, KeyError, AttributeError):
        return ""


def c_decl(t, name: str = "", portable: bool = False) -> str:
    """C declaration of ``name`` with DWARF type ``t``. ``portable`` = builtin types only."""
    t = _strip(t)
    if t is None:
        return f"void {name}".strip()
    if t.tag == BASE:
        return f"{_name(t)} {name}".strip()
    if t.tag == TYPEDEF:
        return c_decl(_type(t), name, True) if portable else f"{_name(t)} {name}".strip()
    if t.tag in KEYWORD:
        if portable:
            if t.tag == ENUM:
                return f"int {name}".strip()
            raise Skip("aggregate passed by value")
        return f"{KEYWORD[t.tag]} {_name(t) or 'anon'} {name}".strip()
    if t.tag == POINTER:
        target = _strip(_type(t))
        if portable:
            resolved = _resolve(target)
            if resolved is None or resolved.tag not in (BASE, POINTER):
                return f"void *{name}"
            return c_decl(resolved, f"*{name}", True)
        if target is not None and target.tag in (SUBROUTINE, ARRAY):
            return c_decl(target, f"(*{name})")
        return c_decl(target, f"*{name}")
    if t.tag == ARRAY:
        if portable:
            raise Skip("array in prototype")
        dims = ""
        for sub in t.iter_children():
            if "DW_AT_count" in sub.attributes:
                dims += f"[{sub.attributes['DW_AT_count'].value}]"
            elif isinstance(sub.attributes.get("DW_AT_upper_bound", None) and sub.attributes["DW_AT_upper_bound"].value, int):
                dims += f"[{sub.attributes['DW_AT_upper_bound'].value + 1}]"
        return c_decl(_type(t), f"{name}{dims or '[]'}")
    if t.tag == SUBROUTINE:
        return "void *" + name if portable else c_decl(_type(t), f"{name}({_params(t, False)})")
    raise Skip(f"unsupported DWARF type {t.tag}")


def _params(die, portable: bool, named: bool = False) -> str:
    params = []
    for child in die.iter_children():
        if child.tag == "DW_TAG_formal_parameter":
            pname = (_name(child) or f"a{len(params)}") if named else ""
            params.append(c_decl(_type(child), pname, portable))
        elif child.tag == "DW_TAG_unspecified_parameters":
            params.append("...")
    if not params:
        return "void" if die.attributes.get("DW_AT_prototyped") else ""
    return ", ".join(params)


def prototype(die, name: str) -> str:
    return c_decl(_type(die), f"{name}({_params(die, True, named=True)})", True) + ";"


def _type_size(t) -> int | None:
    t = _strip(t)
    while t is not None:
        if "DW_AT_byte_size" in t.attributes:
            return t.attributes["DW_AT_byte_size"].value
        if t.tag == ARRAY:
            count = 1
            for sub in t.iter_children():
                if "DW_AT_count" in sub.attributes:
                    count *= sub.attributes["DW_AT_count"].value
                elif isinstance(sub.attributes.get("DW_AT_upper_bound", None) and sub.attributes["DW_AT_upper_bound"].value, int):
                    count *= sub.attributes["DW_AT_upper_bound"].value + 1
            inner = _type_size(_type(t))
            return inner * count if inner else None
        t = _strip(_type(t))
    return None


@dataclass
class Function:
    name: str
    die: object
    cu: object
    low: int
    high: int
    decl_file: str
    decl_line: int
    external: bool


@dataclass
class Global:
    name: str
    address: int
    size: int
    type: str
    decl_file: str
    decl_line: int


@dataclass
class Binary:
    path: Path
    elf: ELFFile
    e_type: str
    functions: dict[str, Function] = field(default_factory=dict)
    globals: dict[str, Global] = field(default_factory=dict)
    symbols: dict[int, str] = field(default_factory=dict)  # file address -> name
    addresses: dict[str, int] = field(default_factory=dict)  # name -> file address
    imports: dict[int, str] = field(default_factory=dict)  # PLT stub -> import name
    cu_sources: dict[int, str] = field(default_factory=dict)  # cu offset -> main source path

    def rebase(self, address: int) -> int:
        return address + ANGR_BASE if self.e_type == "ET_DYN" and address < ANGR_BASE else address

    def section_of(self, address: int):
        for section in self.elf.iter_sections():
            start = section["sh_addr"]
            if start and start <= address < start + section["sh_size"]:
                return section
        return None

    def read(self, address: int, size: int) -> bytes:
        section = self.section_of(address)
        if section is None or section["sh_type"] == "SHT_NOBITS":
            return b""
        offset = address - section["sh_addr"]
        return section.data()[offset:offset + size]


def _load_binary(path: Path) -> Binary:
    handle = path.open("rb")
    elf = ELFFile(handle)
    if not elf.has_dwarf_info():
        raise Skip("no DWARF (binary built without -g or stripped)")
    binary = Binary(path=path, elf=elf, e_type=elf["e_type"])
    for name in (".symtab", ".dynsym"):
        section = elf.get_section_by_name(name)
        for sym in section.iter_symbols() if section is not None else ():
            if sym.name and sym["st_value"] and sym["st_info"]["type"] in ("STT_FUNC", "STT_OBJECT"):
                binary.symbols.setdefault(sym["st_value"], sym.name)
                binary.addresses.setdefault(sym.name, sym["st_value"])
    binary.imports = _plt_stubs(elf)
    dwarf = elf.get_dwarf_info()
    for cu in dwarf.iter_CUs():
        top = cu.get_top_DIE()
        program = dwarf.line_program_for_CU(cu)
        comp_dir = top.attributes.get("DW_AT_comp_dir")
        cu_name = _name(top) or ""
        if comp_dir is not None and not cu_name.startswith("/"):
            cu_name = os.path.join(comp_dir.value.decode(), cu_name)
        binary.cu_sources[cu.cu_offset] = os.path.normpath(cu_name)

        def decl(die):
            line = die.attributes.get("DW_AT_decl_line")
            file_attr = die.attributes.get("DW_AT_decl_file")
            if file_attr is None or program is None:
                return "", line.value if line else 0
            index = file_attr.value if program.header.version >= 5 else file_attr.value - 1
            return _file_entry_path(program.header, index, cu), line.value if line else 0

        for die in top.iter_children():
            name = _name(die)
            if not name:
                continue
            if die.tag == "DW_TAG_subprogram" and "DW_AT_low_pc" in die.attributes:
                low = die.attributes["DW_AT_low_pc"].value
                high_attr = die.attributes["DW_AT_high_pc"]
                high = high_attr.value if high_attr.form == "DW_FORM_addr" else low + high_attr.value
                spec = die
                for key in ("DW_AT_abstract_origin", "DW_AT_specification"):
                    if key in spec.attributes:
                        spec = spec.get_DIE_from_attribute(key)
                file, line = decl(spec)
                binary.functions[name] = Function(name, spec, cu, low, high, file, line, "DW_AT_external" in spec.attributes)
            elif die.tag == "DW_TAG_variable":
                location = die.attributes.get("DW_AT_location")
                if location is None or not isinstance(location.value, list) or len(location.value) != 9 or location.value[0] != 0x03:
                    continue  # only DW_OP_addr <addr>
                address = int.from_bytes(bytes(location.value[1:9]), "little")
                spec = die.get_DIE_from_attribute("DW_AT_specification") if "DW_AT_specification" in die.attributes else die
                file, line = decl(spec)
                try:
                    type_text = c_decl(_type(spec), name)
                except Skip:
                    type_text = ""
                binary.globals[name] = Global(name, address, _type_size(_type(spec)) or 1, type_text, file, line)
    return binary


def _plt_stubs(elf: ELFFile) -> dict[int, str]:
    """PLT stub address -> import name, by decoding each stub's GOT jump."""
    got_names: dict[int, str] = {}
    for rel_name in (".rela.plt", ".rela.dyn"):
        section = elf.get_section_by_name(rel_name)
        if section is None:
            continue
        symtab = elf.get_section(section["sh_link"])
        for reloc in section.iter_relocations():
            if reloc["r_info_sym"]:
                name = symtab.get_symbol(reloc["r_info_sym"]).name
                if name:
                    got_names[reloc["r_offset"]] = name
    stubs: dict[int, str] = {}
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    for plt_name in (".plt", ".plt.sec", ".plt.got"):
        section = elf.get_section_by_name(plt_name)
        if section is None:
            continue
        data, base = section.data(), section["sh_addr"]
        step = 8 if plt_name == ".plt.got" else 16
        for offset in range(0, len(data), step):
            for insn in md.disasm(data[offset:offset + step], base + offset):
                if insn.mnemonic == "jmp" and insn.operands and insn.operands[0].type == X86_OP_MEM \
                        and insn.operands[0].mem.base == X86_REG_RIP:
                    slot = insn.address + insn.size + insn.operands[0].mem.disp
                    if slot in got_names:
                        stubs[base + offset] = got_names[slot]
                    break
    return stubs


# --------------------------------------------------------------------------- machine code


_REG64 = {}
for _full, _aliases in {
    "rax": "eax ax al", "rbx": "ebx bx bl", "rcx": "ecx cx cl", "rdx": "edx dx dl",
    "rsi": "esi si sil", "rdi": "edi di dil", "rbp": "ebp bp bpl", "rsp": "esp sp spl",
    **{f"r{i}": f"r{i}d r{i}w r{i}b" for i in range(8, 16)},
}.items():
    _REG64[_full] = _full
    for _alias in _aliases.split():
        _REG64[_alias] = _full


@dataclass
class CodeFacts:
    calls: list[tuple[str, dict[int, int]]] = field(default_factory=list)  # (callee, {arg: rodata addr})
    referenced: set[int] = field(default_factory=set)  # data / function addresses used
    indirect_calls: int = 0
    floating_point: bool = False
    has_loop: bool = False
    stack_protector: bool = False
    instructions: int = 0
    shape_hash: str = ""


def analyze_code(binary: Binary, fn: Function) -> CodeFacts:
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    code = binary.read(fn.low, fn.high - fn.low)
    facts = CodeFacts()
    rodata = binary.elf.get_section_by_name(".rodata")
    in_rodata = (lambda a: rodata["sh_addr"] <= a < rodata["sh_addr"] + rodata["sh_size"]) if rodata else (lambda a: False)
    tracked: dict[str, int] = {}  # 64-bit register -> .rodata address it holds
    shape = hashlib.sha256()
    for insn in md.disasm(code, fn.low):
        facts.instructions += 1
        tokens = [insn.mnemonic]
        address_operand = None
        for op in insn.operands:
            if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                address_operand = insn.address + insn.size + op.mem.disp
                tokens.append(f"[{binary.symbols.get(address_operand, 'rip')}]")
            elif op.type == X86_OP_IMM and (insn.group(1) or insn.group(7) or binary.section_of(op.imm)):
                address_operand = op.imm  # jump/call target or absolute data address (non-PIE)
                tokens.append(binary.symbols.get(op.imm) or binary.imports.get(op.imm) or "addr")
            elif op.type == X86_OP_REG:
                tokens.append(insn.reg_name(op.reg))
            elif op.type == X86_OP_MEM:
                tokens.append(f"[{op.mem.base}+{op.mem.index}*{op.mem.scale}+{op.mem.disp}]")
            else:
                tokens.append(str(op.imm))
        shape.update(" ".join(tokens).encode() + b"\n")
        if "fs:0x28" in insn.op_str or "fs:[0x28]" in insn.op_str:
            facts.stack_protector = True
        if any(op.type == X86_OP_REG and insn.reg_name(op.reg).startswith("xmm") for op in insn.operands) \
                and (insn.mnemonic.startswith("cvt") or insn.mnemonic.endswith(("sd", "ss"))):
            facts.floating_point = True
        if insn.group(7) and address_operand is not None and address_operand <= insn.address and address_operand >= fn.low:
            facts.has_loop = True  # backward jump inside the function

        leaves = insn.mnemonic == "jmp" and address_operand is not None and not fn.low <= address_operand < fn.high
        if insn.mnemonic == "call" or leaves:  # a jmp out of the function is a tail call
            target = address_operand if insn.operands[0].type == X86_OP_IMM else None
            name = (binary.imports.get(target) or binary.symbols.get(target)) if target is not None else None
            if name is None:
                facts.indirect_calls += 1
            else:
                facts.calls.append((name, {i: tracked[r] for i, r in enumerate(ARG_REGS) if r in tracked}))
                if name == "__stack_chk_fail":
                    facts.stack_protector = True
            tracked.clear()
            continue
        if address_operand is not None and not insn.group(7):
            facts.referenced.add(address_operand)
        _, written = insn.regs_access()
        dest = _REG64.get(insn.reg_name(written[0])) if written else None
        source = insn.operands[1] if len(insn.operands) == 2 else None
        for reg in written:
            tracked.pop(_REG64.get(insn.reg_name(reg), ""), None)
        if dest and insn.mnemonic in ("lea", "mov", "movabs") and source is not None:
            if address_operand is not None and insn.mnemonic != "mov" or (address_operand is not None and source.type == X86_OP_IMM):
                if in_rodata(address_operand):
                    tracked[dest] = address_operand
            elif source.type == X86_OP_REG and _REG64.get(insn.reg_name(source.reg)) in tracked:
                tracked[dest] = tracked[_REG64[insn.reg_name(source.reg)]]
    facts.shape_hash = shape.hexdigest()
    return facts


def _c_string(binary: Binary, address: int) -> bytes | None:
    data = binary.read(address, 4096)
    end = data.find(b"\0")
    return data[:end] if end >= 0 else None


def _format_types(fmt: str, scanf: bool) -> list[str]:
    types = []
    for spec in re.finditer(r"%([-+ #0]*)(\*?)(\d*|\*)(?:\.(\d+|\*))?(hh|h|ll|l|j|z|t|L)?([diouxXeEfgGaAcspn%])", fmt):
        _flags, star, width, precision, length, conv = spec.groups()
        if conv == "%":
            continue
        if scanf:
            if not star:
                types.append("void *")
            continue
        types += ["int"] * ((width == "*" or star == "*") + (precision == "*"))
        if conv in "di":
            types.append({"l": "long", "ll": "long long", "z": "long", "j": "long"}.get(length, "int"))
        elif conv in "ouxXc":
            types.append({"l": "unsigned long", "ll": "unsigned long long", "z": "unsigned long"}.get(length, "unsigned int"))
        elif conv in "eEfgGaA":
            types.append("double")
        elif conv == "s":
            types.append("char *")
        else:
            types.append("void *")
    return types


def _call_arguments(text: str, start: int) -> list[str]:
    """Top-level arguments of the call whose '(' ends just before ``start``."""
    parts, depth, begin, i = [], 0, start, start
    while i < len(text):
        c = text[i]
        if c in "\"'":
            j = i + 1
            while j < len(text) and text[j] != c:
                j += 2 if text[j] == "\\" else 1
            i = j + 1
            continue
        if c in "([{":
            depth += 1
        elif c in ")]}":
            if depth == 0:
                parts.append(text[begin:i])
                break
            depth -= 1
        elif c == "," and depth == 0:
            parts.append(text[begin:i])
            begin = i + 1
        i += 1
    return parts


def _source_format_types(source: str, name: str) -> list[str] | None:
    """Variadic types from the literal format strings at every call of ``name`` in the source."""
    seen = set()
    for match in re.finditer(rf"\b{re.escape(name)}\s*\(", source):
        parts = _call_arguments(source, match.end())
        literal = re.fullmatch(r'\s*"((?:[^"\\]|\\.)*)"\s*', parts[FORMAT_ARG[name]]) if FORMAT_ARG[name] < len(parts) else None
        if literal is None:
            return None
        types = tuple(_format_types(literal.group(1), name in SCANF_LIKE))
        if len(types) != len(parts) - FORMAT_ARG[name] - 1:
            return None
        seen.add(types)
    return list(seen.pop()) if len(seen) == 1 else None


# --------------------------------------------------------------------------- import prototypes


class ImportPrototypes:
    """Prototypes of imported functions, taken from the toolchain's own headers.

    Compiles the CU's source plus ``__typeof__(name) *probe = name;`` for each import and
    reads the resulting function-pointer types back from DWARF, so the prototype is exactly
    what the sysroot headers declared to the compiler that built the binary.
    """

    def __init__(self, compile_command):
        self.compile_command = compile_command  # (source path) -> argv list without -o / -c
        self.cache: dict[tuple[str, str], str | None] = {}

    def get(self, source: Path, names: list[str]) -> dict[str, str]:
        wanted = [n for n in names if (str(source), n) not in self.cache]
        if wanted:
            found = self._probe(source, wanted)
            if found is None:  # one bad name breaks the whole probe; retry one by one
                found = {}
                for name in wanted:
                    found.update(self._probe(source, [name]) or {})
            for name in wanted:
                self.cache[(str(source), name)] = found.get(name)
        return {n: p for n in names if (p := self.cache[(str(source), n)])}

    def _probe(self, source: Path, names: list[str]) -> dict[str, str] | None:
        with tempfile.TemporaryDirectory() as tmp:
            probe = Path(tmp) / source.name
            text = source.read_text(errors="replace")
            text += "\n" + "\n".join(f"__typeof__({n}) *__bf_probe_{n} = {n};" for n in names) + "\n"
            probe.write_text(text)
            obj = Path(tmp) / "probe.o"
            argv = self.compile_command(source) + ["-I", str(source.parent), "-O0", "-g", "-w", "-c", str(probe), "-o", str(obj)]
            if subprocess.run(argv, capture_output=True).returncode != 0:
                return None
            out = {}
            with obj.open("rb") as handle:
                for cu in ELFFile(handle).get_dwarf_info().iter_CUs():
                    for die in cu.get_top_DIE().iter_children():
                        name = _name(die) or ""
                        if die.tag == "DW_TAG_variable" and name.startswith("__bf_probe_"):
                            import_name = name[len("__bf_probe_"):]
                            fn_type = _strip(_type(_strip(_type(die))))
                            try:
                                out[import_name] = prototype(fn_type, import_name) if fn_type is not None else None
                            except Skip:
                                pass
            return out


# --------------------------------------------------------------------------- source -> candidate


@dataclass
class Item:
    start: int
    end: int  # exclusive
    kind: str  # func | stmt | pp
    name: str = ""


@lru_cache(maxsize=8)  # every function in a file needs the same split
def top_level_items(text: str) -> list[Item]:
    """Split C source into top-level function definitions, statements and preprocessor lines."""
    items: list[Item] = []
    i, n, depth, start = 0, len(text), 0, None
    brace_seen = False
    while i < n:
        c = text[i]
        if text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
            continue
        if text.startswith("/*", i):
            j = text.find("*/", i + 2)
            i = n if j < 0 else j + 2
            continue
        if c in "\"'":
            j = i + 1
            while j < n and text[j] != c:
                j += 2 if text[j] == "\\" else 1
            i = j + 1
            continue
        if c == "#" and depth == 0 and start is None:
            j = i
            while True:
                k = text.find("\n", j)
                if k < 0:
                    k = n
                    break
                if text[k - 1] != "\\":
                    break
                j = k + 1
            items.append(Item(i, k, "pp"))
            i = k + 1
            continue
        if start is None and not c.isspace():
            start, brace_seen = i, False
        if c in "([{":
            if c == "{" and depth == 0:
                brace_seen = True
            depth += 1
        elif c in ")]}":
            depth -= 1
            if c == "}" and depth == 0 and start is not None:
                header = text[start:text.index("{", start)]
                if "(" in header and "=" not in header and not re.match(r"\s*(typedef|struct|union|enum)\b", header):
                    names = re.findall(r"([A-Za-z_]\w*)\s*\(", header)
                    items.append(Item(start, i + 1, "func", names[0] if names else ""))
                    start = None
        elif c == ";" and depth == 0 and start is not None:
            items.append(Item(start, i + 1, "stmt"))
            start = None
        i += 1
    return items


def function_source(source: Path, name: str) -> str:
    text = source.read_text(errors="replace")
    for item in top_level_items(text):
        if item.kind == "func" and item.name == name:
            return text[item.start:item.end]
    raise Skip("function definition not found in source")


_STORAGE = re.compile(r"\b(static|inline|__inline__|__inline)\b\s*")


def _strip_storage(header: str) -> str:
    return _STORAGE.sub("", header)


def _top_level_cut(text: str, ch: str) -> int:
    depth = 0
    for index, c in enumerate(text):
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        elif c == ch and depth == 0:
            return index
    return -1


def build_candidate(source: Path, target: str, out_of_line: set[str], bound_globals: dict[str, int],
                    include_dirs: list[Path]) -> tuple[str, str]:
    """Return (candidate C, original function text) for the positive control.

    The target keeps its original body. Other functions that exist out-of-line in the binary
    become prototypes (the verifier binds them by address); functions that were only inlined
    keep their bodies. Globals the target uses become ``extern`` so they bind to the binary.
    """
    text = source.read_text(errors="replace")
    pieces, cursor, original = [], 0, ""
    for item in top_level_items(text):
        chunk = text[item.start:item.end]
        replacement = chunk
        if item.kind == "func":
            body = chunk.index("{")
            if item.name == target:
                original = chunk
                replacement = _strip_storage(chunk[:body]) + chunk[body:]
            elif item.name in out_of_line:
                replacement = _strip_storage(chunk[:body]).rstrip() + ";"
        elif item.kind == "stmt":
            is_prototype = "(" in chunk and "=" not in chunk and not re.match(r"\s*(typedef|struct|union|enum)\b", chunk)
            declared = [g for g in bound_globals if re.search(rf"\b{re.escape(g)}\b", chunk)]
            if is_prototype and not declared:
                replacement = _strip_storage(chunk)
            elif declared and not chunk.lstrip().startswith(("extern", "typedef")):
                cut = _top_level_cut(chunk, "=")
                head = (chunk[:cut] if cut >= 0 else chunk[:-1]).rstrip()
                replacement = "extern " + _strip_storage(head) + ";"
        pieces.append(text[cursor:item.start] + replacement)
        cursor = item.end
    pieces.append(text[cursor:])
    if not original:
        raise Skip("function definition not found in source")
    body = _inline_local_includes("".join(pieces), source.parent, include_dirs, set())
    # The Space compiles candidates at -O2 with its own glibc; without these, printf becomes
    # __printf_chk and atoi an inlined strtol, neither of which the binary imports.
    return "#undef _FORTIFY_SOURCE\n#define __NO_INLINE__ 1\n" + body, original


def _import_addrs(binary) -> dict[str, int]:
    return {name: addr for addr, name in binary.imports.items()}


def _insert_candidate_macros(candidate: str, macros: list[str]) -> str:
    """Place alias macros just after the fortify / no-inline preamble."""
    if not macros:
        return candidate
    block = "\n".join(macros) + "\n"
    marker = "#define __NO_INLINE__ 1\n"
    if marker in candidate:
        return candidate.replace(marker, marker + block, 1)
    return block + candidate


def reconcile_candidate_imports(candidate: str, callees: dict[str, int | None], binary) -> str:
    """Align candidate call names with what the binary actually imported.

    At -O2 glibc often turns ``atoi`` into ``strtol`` (and fortified builds turn
    ``printf`` into ``__printf_chk``). The DWARF-backed candidate still spells the
    source name, which the Space then rejects as an unbound import. Rewrite via
    macros and make sure the real import is in ``callees``.
    """
    available = _import_addrs(binary)
    # Also accept symbols already chosen as callees (non-import project fns aside).
    available_names = set(available) | {n for n, a in callees.items() if a is not None}
    macros: list[str] = []

    for source_name, (binary_name, macro) in IMPORT_ALIASES.items():
        if not re.search(rf"\b{re.escape(source_name)}\s*\(", candidate):
            continue
        if source_name in available_names and source_name in callees and callees[source_name] is not None:
            continue  # binary really imported the source spelling
        if binary_name not in available and binary_name not in callees:
            continue
        addr = available.get(binary_name, callees.get(binary_name))
        if addr is None:
            continue
        callees[binary_name] = addr
        callees.pop(source_name, None)  # do not bind a PLT that is not there
        if macro and macro not in macros and f"#define {source_name}" not in candidate:
            macros.append(macro)

    for source_name, (binary_name, macro) in FORTIFY_ALIASES.items():
        if not re.search(rf"\b{re.escape(source_name)}\s*\(", candidate):
            continue
        # Source says printf; binary only has __printf_chk
        if source_name in available_names and source_name in callees and callees.get(source_name) is not None:
            continue
        if binary_name not in available:
            continue
        callees[binary_name] = available[binary_name]
        callees.pop(source_name, None)
        if macro and macro not in macros and f"#define {source_name}" not in candidate:
            macros.append(macro)

    return _insert_candidate_macros(candidate, macros)


def _format_type_options(source: str, name: str) -> list[tuple[str, ...]]:
    """Every successful literal-format type tuple for calls of ``name`` in ``source``."""
    options: list[tuple[str, ...]] = []
    for match in re.finditer(rf"\b{re.escape(name)}\s*\(", source):
        parts = _call_arguments(source, match.end())
        if FORMAT_ARG[name] >= len(parts):
            return []
        literal = re.fullmatch(r'\s*"((?:[^"\\]|\\.)*)"\s*', parts[FORMAT_ARG[name]])
        if literal is None:
            return []
        types = tuple(_format_types(literal.group(1), name in SCANF_LIKE))
        if len(types) != len(parts) - FORMAT_ARG[name] - 1:
            return []
        options.append(types)
    return options


def _widen_format_types(options: list[tuple[str, ...]]) -> list[str] | None:
    """Merge disagreeing same-arity format sites into one variadic_types list.

    Needed for functions like ``main`` that call ``printf`` with both ``%d`` and ``%f``.
    The Space only accepts one ``variadic_types`` vector per callee name.
    """
    if not options:
        return None
    unique = list(dict.fromkeys(options))
    if len(unique) == 1:
        return list(unique[0])
    arity = len(unique[0])
    if any(len(o) != arity for o in unique):
        return None
    rank = {
        "char *": 1, "void *": 2,
        "int": 3, "unsigned int": 4, "long": 5, "unsigned long": 6,
        "long long": 7, "unsigned long long": 8, "double": 9,
    }
    # Prefer a slot type that can hold either value in the emulator's eyes: pointers
    # stay pointers; integer/float conflicts widen to ``long`` (8-byte SysV slot).
    merged: list[str] = []
    for slot in zip(*unique):
        kinds = set(slot)
        if len(kinds) == 1:
            merged.append(slot[0])
        elif kinds <= {"char *", "void *"}:
            merged.append("void *")
        elif "double" in kinds and kinds <= {"double", "int", "long", "unsigned int", "unsigned long"}:
            merged.append("double")
        elif kinds <= {"int", "unsigned int", "long", "unsigned long", "long long", "unsigned long long"}:
            merged.append(max(kinds, key=lambda t: rank.get(t, 0)))
        else:
            merged.append("long")
    return merged


_FORTIFY_FMT_INDEX = {
    "__printf_chk": 1,
    "__fprintf_chk": 2,
    "__sprintf_chk": 3,
    "__snprintf_chk": 4,
}


def resolve_variadic_types(name: str, proto: str, facts, binary, original: str, candidate: str) -> list[str] | None:
    """Pick ``variadic_types`` for an imported callee, including multi-format printf."""
    if "..." not in proto:
        return None
    if name in FIXED_VARIADIC:
        return list(FIXED_VARIADIC[name])

    format_name = name
    fmt_index = FORMAT_ARG.get(name)
    if name in _FORTIFY_FMT_INDEX:
        format_name = name[2:-4]  # __printf_chk → printf
        fmt_index = _FORTIFY_FMT_INDEX[name]
    if format_name not in FORMAT_ARG and name not in FORMAT_ARG:
        return None
    if format_name not in FORMAT_ARG:
        format_name = name

    sites = [args for callee, args in facts.calls if callee == name]
    if fmt_index is not None:
        seen: set[tuple[str, ...] | None] = set()
        for args in sites:
            raw = _c_string(binary, args[fmt_index]) if fmt_index in args else None
            seen.add(None if raw is None else tuple(_format_types(raw.decode("latin-1"), format_name in SCANF_LIKE)))
        if len(seen) == 1 and None not in seen:
            return list(seen.pop())  # type: ignore[arg-type]

    for text in (original, candidate):
        options = _format_type_options(text, format_name)
        widened = _widen_format_types(options)
        if widened is not None:
            return widened
        single = _source_format_types(text, format_name)
        if single is not None:
            return single
    return None


def _inline_local_includes(text: str, directory: Path, include_dirs: list[Path], seen: set) -> str:
    def replace(match):
        for base in [directory, *include_dirs]:
            path = (base / match.group(1)).resolve()
            if path.is_file():
                if path in seen:
                    return ""
                seen.add(path)
                return _inline_local_includes(path.read_text(errors="replace"), path.parent, include_dirs, seen)
        return match.group(0)

    return re.sub(r'^\s*#\s*include\s+"([^"]+)"', replace, text, flags=re.M)


# --------------------------------------------------------------------------- tasks


def _yaml_map(title: str, items: dict[str, int]) -> str:
    if not items:
        return f"{title}: {{}}"
    return "\n".join([f"{title}:"] + [f'  {k}: "{v:#x}"' for k, v in sorted(items.items())])


def extract_tasks(binary_path: Path, source_root: Path, *, variant: dict, binary_rel: str,
                  import_prototypes: ImportPrototypes, original_root: str | None = None,
                  include_dirs: list[Path] = (), skipped: list | None = None) -> Iterator[dict]:
    """Tasks for every out-of-line project function in ``binary_path``.

    ``original_root`` is the build directory recorded in DWARF; paths under it are mapped to
    ``source_root`` (the saved copy).
    """
    binary = _load_binary(binary_path)
    original_root = os.path.normpath(original_root or str(source_root))

    def local(path: str) -> Path | None:
        if path and (path == original_root or path.startswith(original_root + os.sep)):
            mapped = source_root / os.path.relpath(path, original_root)
            return mapped if mapped.is_file() else None
        return None

    for fn in sorted(binary.functions.values(), key=lambda f: f.low):
        try:
            yield _task(binary, fn, local, variant, binary_rel, import_prototypes, list(include_dirs))
        except Skip as reason:
            if skipped is not None:
                skipped.append({"binary": binary_rel, "name": fn.name, "reason": str(reason)})


def _task(binary, fn, local, variant, binary_rel, import_prototypes, include_dirs) -> dict:
    cu_source = local(binary.cu_sources.get(fn.cu.cu_offset, ""))
    decl_source = local(fn.decl_file)
    if cu_source is None or decl_source is None:
        raise Skip("not project code (runtime / toolchain)")
    facts = analyze_code(binary, fn)
    global_by_addr = sorted(binary.globals.values(), key=lambda g: g.address)

    callees: dict[str, int] = {}
    globals_: dict[str, int] = {}
    global_types: dict[str, dict] = {}
    for name, _args in facts.calls:
        callees[name] = next((a for a, n in binary.imports.items() if n == name), binary.addresses.get(name))
    for address in facts.referenced:
        if address in binary.symbols and binary.symbols[address] in binary.functions:
            callees[binary.symbols[address]] = address  # function pointer taken
            continue
        for g in global_by_addr:
            if g.address <= address < g.address + g.size:
                globals_[g.name] = g.address
                break
        else:
            name = binary.symbols.get(address)
            if name and name not in binary.functions:
                globals_[name] = address  # e.g. stdout via copy relocation

    original = function_source(decl_source, fn.name)
    # A function the source calls but the machine code does not was inlined: keep its body in
    # the candidate rather than binding it, or the verifier sees a call the original never makes.
    # Everything else the source names that the binary has out-of-line is bound by address.
    kept: set[str] = set()
    pending = [original]
    while pending:
        for ident in set(re.findall(r"\b[A-Za-z_]\w*\b", pending.pop())) - {fn.name} - kept:
            if ident in binary.functions and ident not in callees:
                try:
                    body = function_source(decl_source, ident)
                except Skip:
                    callees[ident] = binary.functions[ident].low
                    continue
                kept.add(ident)
                pending.append(body)
            elif ident in binary.globals:
                globals_.setdefault(ident, binary.globals[ident].address)
    callees.pop(fn.name, None)
    candidate, original = build_candidate(decl_source, fn.name, set(binary.functions) - kept, globals_, include_dirs)
    # Match candidate spellings to PLT imports (atoi→strtol, printf→__printf_chk, …).
    candidate = reconcile_candidate_imports(candidate, callees, binary)
    for name in globals_:
        if name in binary.globals:
            g = binary.globals[name]
            global_types[name] = {"type": g.type, "size": g.size}

    interfaces: dict = {"original_prototype": prototype(fn.die, fn.name)}
    imports = [n for n in callees if n not in binary.functions]
    # Also probe source spellings so we can copy prototypes onto aliased binary names.
    alias_sources = [
        src for src, (dst, _) in (*IMPORT_ALIASES.items(), *FORTIFY_ALIASES.items())
        if dst in imports
    ]
    callee_protos = import_prototypes.get(cu_source, sorted(set(imports) | set(alias_sources)))
    for src, (dst, _) in (*IMPORT_ALIASES.items(), *FORTIFY_ALIASES.items()):
        if dst in imports and dst not in callee_protos and src in callee_protos:
            callee_protos[dst] = callee_protos[src].replace(f"{src}(", f"{dst}(", 1)
        if dst in imports and dst not in callee_protos and src == "printf":
            callee_protos.setdefault(dst, "int __printf_chk(int flag, char *fmt, ...);")
    callee_interfaces: dict[str, dict] = {}
    memory: dict[str, dict[int, int]] = {}
    for name in sorted(callees):
        if name in binary.functions:
            try:
                callee_interfaces[name] = {"prototype": prototype(binary.functions[name].die, name)}
            except Skip:
                pass
            continue
        proto = callee_protos.get(name)
        if proto is None:
            continue
        entry = {"prototype": proto}
        sites = [args for callee, args in facts.calls if callee == name]
        fixed = 0 if "(void)" in proto else proto[proto.index("(") + 1:proto.rindex(")")].count(",") + 1 - ("..." in proto)
        if "..." in proto:
            types = resolve_variadic_types(name, proto, facts, binary, original, candidate)
            if types is None:
                continue  # verifier cannot model the call without the variadic types
            entry["variadic_types"] = types
        ranges: dict[int, int] = {}
        for args in sites:
            for index, address in args.items():
                raw = _c_string(binary, address)
                if index < fixed and raw is not None:
                    ranges[index] = max(ranges.get(index, 0), len(raw) + 1)
        if ranges:
            memory[name] = ranges
        callee_interfaces[name] = entry
    if callee_interfaces:
        interfaces["callee_interfaces"] = callee_interfaces
    if memory:
        interfaces["memory_ranges"] = memory

    unprototyped = sorted(set(imports) - set(callee_protos))
    is_variadic = any(c.tag == "DW_TAG_unspecified_parameters" for c in fn.die.iter_children())
    task_id = f"{variant.get('name', '')}-{Path(binary_rel).name}-{fn.name}".lstrip("-")
    return {
        "task_id": task_id,
        "split": variant.get("name", ""),
        "repo": variant.get("project", ""),
        "binary_hash": hashlib.sha256(binary.path.read_bytes()).hexdigest(),
        "binary_path": binary_rel,
        "e_type": binary.e_type,
        "name": fn.name,
        "function_address": f"{binary.rebase(fn.low):#x}",
        "candidate": candidate,
        "bindings": _yaml_map("callees", {k: binary.rebase(v) for k, v in callees.items() if v is not None})
        + "\n" + _yaml_map("globals", {k: binary.rebase(v) for k, v in globals_.items()}) + "\n",
        "interfaces": yaml.safe_dump(interfaces, sort_keys=False, width=1000),
        "canonical_original_code": original,
        "global_types": global_types,
        "source_file": str(decl_source),
        "decl_line": fn.decl_line,
        "variant": variant,
        "dedup_key": f"{fn.name}:{binary.e_type}:{facts.shape_hash[:16]}",
        "features": {
            "size_bytes": fn.high - fn.low,
            "instructions": facts.instructions,
            "has_calls": bool(facts.calls or facts.indirect_calls),
            "indirect_calls": facts.indirect_calls,
            "imports": sorted(imports),
            "unprototyped_imports": unprototyped,
            "floating_point": facts.floating_point,
            "variadic": is_variadic,
            "calls_variadic": any("..." in (callee_protos.get(n) or "") for n in imports),
            "recursion": any(name == fn.name for name, _ in facts.calls),
            "has_loop": facts.has_loop,
            "stack_protector": facts.stack_protector,
            "static": not fn.external,
        },
    }


def dedupe(read: Callable[[], Iterable[dict]]) -> Iterator[dict]:
    """Keep one task per identical function body; record which variants share it.

    ``read`` is called twice, so the tasks never have to be in memory together.
    """
    shared: dict[str, list[str]] = {}
    for task in read():
        shared.setdefault(task["dedup_key"], []).append(task["task_id"])
    for task in read():
        if ids := shared.pop(task["dedup_key"], None):
            yield {**task, "same_code_in": ids[1:]}
