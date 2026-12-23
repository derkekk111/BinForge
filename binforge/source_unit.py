"""Cut a preprocessed C file down to the declarations one function needs."""

from __future__ import annotations

import re
from bisect import bisect_right
from collections.abc import Callable, Iterator, Set
from functools import cached_property

from clang.cindex import CursorKind as K
from clang.cindex import Index, StorageClass, TranslationUnitLoadError
from clang.cindex import TypeKind as T

TAGS = {K.STRUCT_DECL, K.UNION_DECL, K.ENUM_DECL}
ARRAYS = {T.CONSTANTARRAY, T.INCOMPLETEARRAY, T.VARIABLEARRAY}
POINTER_ARITHMETIC = {K.BINARY_OPERATOR, K.UNARY_OPERATOR, K.COMPOUND_ASSIGNMENT_OPERATOR}
# Smaller enums are kept whole; larger ones keep only the constants in use.
ENUM_LIMIT = 16
STORAGE = re.compile(r"\b(static|inline|__inline__|__inline)\b\s*|\bextern\s+(?=(?:__)?inline)")
FORCED_INLINE = re.compile(r"__attribute__\s*\(\((?:__)?(?:gnu_inline|always_inline)(?:__)?\)\)")
# gcc's malloc(free_function, 1) names a function the candidate may not declare.
DEALLOCATOR = re.compile(r"\b(_*malloc_*)\s*\(\s*[A-Za-z_]\w*\s*(?:,\s*\d+\s*)?\)(?=\s*[,)])")
LINE_MARKER = re.compile(rb'^#\s*(?:line\s+)?(\d+)\s+"((?:[^"\\]|\\.)*)".*$', re.M)
DIRECTIVE = re.compile(r"^#.*\n?", re.M)
PACK = re.compile(rb"^#\s*pragma\s+pack.*$", re.M)


class Unsupported(Exception):
    """The function cannot be expressed as standalone C; the message is the reason."""


def _record(t) -> int | None:
    """Location of the struct or union that ``t`` is, or is an array of."""
    t = t.get_canonical()
    while t.kind in ARRAYS:
        t = t.element_type.get_canonical()
    return t.get_declaration().location.offset if t.kind == T.RECORD else None


def _layout(cursor) -> int | None:
    """Location of the struct or union whose layout ``cursor`` depends on."""
    if cursor.kind == K.TYPE_REF:  # naming a type is not using its layout
        return None
    t = cursor.type.get_canonical()
    if cursor.kind == K.FUNCTION_DECL:
        t = t.get_result().get_canonical()
    if cursor.kind in POINTER_ARITHMETIC and t.kind == T.POINTER:
        t = t.get_pointee().get_canonical()
    return _record(t)


def _portable(t, name: str = "") -> str:
    """Declare ``name`` with type ``t`` using builtin types only."""
    t = t.get_canonical()
    if t.kind == T.POINTER:
        target = t.get_pointee().get_canonical()
        scalar = target.kind == T.POINTER or T.BOOL.value <= target.kind.value <= T.LONGDOUBLE.value
        return _portable(target, f"*{name}") if scalar else f"void *{name}"
    if t.kind == T.ENUM:
        return f"int {name}".strip()
    if t.kind == T.RECORD or t.kind in ARRAYS:
        raise Unsupported("aggregate passed by value")
    return f"{re.sub(r'\b(const|volatile|restrict)\b ?', '', t.spelling)} {name}".strip()


class _Chunk:
    """Top-level declarations that share text, e.g. ``typedef struct s {...} s, *p;``."""

    def __init__(self, data: bytes, cursor):
        self.data, self.cursors = data, [cursor]
        self.start, self.end = cursor.extent.start.offset, cursor.extent.end.offset
        self._references: dict[tuple[bool, bool], set[tuple[int, bool]]] = {}

    def add(self, cursor) -> None:
        self.cursors.append(cursor)
        self.start = min(self.start, cursor.extent.start.offset)
        self.end = max(self.end, cursor.extent.end.offset)

    @cached_property
    def body(self):
        c = self.cursors[-1]  # after any type defined in the return type
        return next((k for k in c.get_children() if k.kind == K.COMPOUND_STMT), None) if c.kind == K.FUNCTION_DECL else None

    @cached_property
    def names(self) -> set[int]:
        return {c.location.offset for c in self.cursors}

    @cached_property
    def tag(self):
        """The one struct, union or enum defined here."""
        tags = [c for c in self.cursors if c.kind in TAGS and c.is_definition()]
        return tags[0] if len(tags) == 1 else None

    @property
    def _tag_named(self) -> bool:
        # libclang gives ``typedef struct {...} t;`` the spelling ``t``, so look at the source.
        name = self.tag.spelling.encode()
        return bool(name) and self.data.startswith(name, self.tag.location.offset)

    @cached_property
    def opaque(self) -> bool:
        """Can be declared without its body."""
        return (self.tag is not None and self.tag.kind != K.ENUM_DECL and self._tag_named
                and all(c.kind in TAGS or c.kind == K.TYPEDEF_DECL for c in self.cursors))

    @cached_property
    def constants(self) -> list:
        """Constants of an enum large enough to trim."""
        if self.tag is None or self.tag.kind != K.ENUM_DECL:
            return []
        found = [k for k in self.tag.get_children() if k.kind == K.ENUM_CONSTANT_DECL]
        return found if len(found) > ENUM_LIMIT else []

    def references(self, body: bool, initializer: bool) -> set[tuple[int, bool]]:
        """Offsets of referenced declarations, and whether their contents matter."""
        key = body, initializer
        if key not in self._references:
            self._references[key] = found = set()
            stack = []
            for c in self.cursors:
                if c.kind in (K.FUNCTION_DECL, K.VAR_DECL) and (offset := _layout(c)) is not None:
                    found.add((offset, True))
                stack += [k for k in c.get_children()
                          if (body or k.kind != K.COMPOUND_STMT)
                          and (initializer or c.kind != K.VAR_DECL or not k.kind.is_expression())]
            while stack:
                c = stack.pop()
                children = list(c.get_children())
                if (r := c.referenced) is not None and r.location.file:
                    found.add((r.location.offset, False))
                if (offset := _layout(c)) is not None:
                    found.add((offset, True))
                if c.kind.is_expression() and c.kind != K.CSTYLE_CAST_EXPR:  # sizeof, offsetof
                    found |= {(offset, True) for k in children if k.kind == K.TYPE_REF and (offset := _record(k.type)) is not None}
                stack += children
        return self._references[key]

    def text(self, start: int, end: int) -> str:
        return DIRECTIVE.sub("", self.data[start:end].decode(errors="replace"))

    @property
    def statement(self) -> str:
        return self.text(self.start, self.data.index(b";", self.end) + 1)

    def _with_tag_body(self, body: str) -> str:
        brace = self.data.index(b"{", self.tag.location.offset if self._tag_named else self.tag.extent.start.offset)
        return self.text(self.start, brace) + body + self.text(self.tag.extent.end.offset, self.data.index(b";", self.end) + 1)

    @property
    def forward(self) -> str:
        return self._with_tag_body("")

    def trimmed_enum(self, used: set[int]) -> str:
        # The extreme values decide the enum's underlying integer type.
        ordered = sorted(self.constants, key=lambda k: k.enum_value)
        keep = used | {ordered[0].location.offset, ordered[-1].location.offset}
        return self._with_tag_body("{ " + ", ".join(
            f"{k.spelling} = {k.enum_value}" for k in self.constants if k.location.offset in keep) + " }")

    def prototype(self, external: bool = True) -> str:
        head = self.text(self.start, self.body.extent.start.offset)
        if ";" in head:  # K&R parameter list
            c = self.cursors[-1]
            return f"{'' if external or c.storage_class.name != 'STATIC' else 'static '}{c.result_type.spelling} {c.spelling}();"
        return (FORCED_INLINE.sub("", STORAGE.sub("", head)) if external else head).rstrip() + ";"

    def declaration(self, exported: set[str]) -> str:
        """A bodyless declaration; ``exported`` functions are not static in the candidate."""
        return STORAGE.sub("", self.statement) if self.cursors[-1].spelling in exported else self.statement

    @cached_property
    def variables(self) -> list:
        return [c for c in self.cursors if c.kind == K.VAR_DECL]

    def extern(self) -> str:
        pieces, position = [], self.start
        for c in self.variables:  # one statement can define several, each with an initializer
            for value in (k for k in c.get_children() if k.kind.is_expression()):
                equals = self.data.rfind(b"=", max(position, c.location.offset), value.extent.start.offset)
                if equals >= 0:
                    pieces.append(self.text(position, equals).rstrip())
                    position = value.extent.end.offset
        pieces.append(self.text(position, self.data.index(b";", self.end) + 1).lstrip() if pieces else self.statement)
        text = STORAGE.sub("", "".join(pieces))
        for c in self.variables:
            if c.type.kind == T.CONSTANTARRAY:  # sizeof still has to work without the initializer
                text = re.sub(rf"(\b{re.escape(c.spelling)}\s*)\[\s*\]", rf"\g<1>[{c.type.element_count}]", text, count=1)
        return text if text.lstrip().startswith("extern") else "extern " + text

    def exported(self) -> str:
        """The function definition with external linkage."""
        body = self.body.extent.start.offset
        return FORCED_INLINE.sub("", STORAGE.sub("", self.text(self.start, body))) + self.text(body, self.end)


class SourceUnit:
    def __init__(self, data: bytes):
        self.data = data
        try:
            # Unsupported vendor types in system headers must not stop the parse.
            tu = Index.create().parse("unit.i", unsaved_files=[("unit.i", data.decode("latin-1"))], args=[
                "-x", "cpp-output", "-std=gnu17", "--target=x86_64-linux-gnu", "-w", "-ferror-limit=0"])
        except TranslationUnitLoadError as error:
            raise Unsupported("source does not parse") from error
        self._tu = tu
        self._chunks: list[_Chunk] = []
        self._tags: dict[str, set[int]] = {}
        self.functions: dict[str, int] = {}
        self._declared: dict[str, object] = {}
        self._globals: dict[int, str] = {}
        self.variables: set[str] = set()  # defined here, not merely declared extern
        for c in tu.cursor.get_children():
            if not c.location.file:
                continue
            if self._chunks and c.extent.start.offset < self._chunks[-1].end:
                self._chunks[-1].add(c)
            else:
                self._chunks.append(_Chunk(data, c))
            index = len(self._chunks) - 1
            if c.kind in TAGS:
                self._tags.setdefault(c.get_usr(), set()).add(index)
            elif c.kind == K.VAR_DECL:
                self._globals[c.location.offset] = c.spelling
                if c.storage_class != StorageClass.EXTERN:
                    self.variables.add(c.spelling)
            elif c.kind == K.FUNCTION_DECL:
                self._declared[c.spelling] = c
                if c.is_definition():
                    self.functions[c.spelling] = index
        self._starts = [c.start for c in self._chunks]
        self._function_at = {c.location.offset: c.spelling for chunk in self._chunks for c in chunk.cursors
                             if c.kind == K.FUNCTION_DECL}

    @cached_property
    def _markers(self) -> list[re.Match]:
        return list(LINE_MARKER.finditer(self.data))

    def _find(self, offset: int) -> int:
        return bisect_right(self._starts, offset) - 1

    def _definition(self, name: str) -> _Chunk:
        if name not in self.functions:
            raise Unsupported("function definition not found in source")
        return self._chunks[self.functions[name]]

    def uses(self, name: str) -> tuple[set[str], set[str]]:
        """Functions and globals the definition of ``name`` refers to."""
        offsets = {offset for offset, _ in self._definition(name).references(True, True)}
        return ({self._function_at[o] for o in offsets if o in self._function_at} - {name},
                {self._globals[o] for o in offsets if o in self._globals})

    def lines(self, name: str) -> tuple[str, int, int]:
        """File and first and last line of the definition of ``name``, before preprocessing."""
        chunk = self._definition(name)

        def origin(offset: int) -> tuple[str, int]:
            index = bisect_right(self._markers, offset, key=lambda m: m.start()) - 1
            if index < 0:
                raise Unsupported("no line information")
            marker = self._markers[index]
            return marker[2].decode(errors="replace"), int(marker[1]) + self.data.count(b"\n", marker.end() + 1, offset)

        (file, first), (_, last) = origin(chunk.start), origin(chunk.end)
        return file, first, last

    def prototype(self, name: str) -> str | None:
        """Prototype of a declared function using builtin types only."""
        c = self._declared.get(name)
        if c is None:
            return None
        t = c.type.get_canonical()
        try:
            if t.kind == T.FUNCTIONNOPROTO:
                parameters = []
            else:
                names = [a.spelling for a in c.get_arguments()]
                parameters = [_portable(p, names[i] or f"a{i}") for i, p in enumerate(t.argument_types())] or ["void"]
                parameters += ["..."] if t.is_function_variadic() else []
            return _portable(t.get_result(), f"{name}({', '.join(parameters)})") + ";"
        except Unsupported:
            return None

    def standalone(self, target: str, out_of_line: Set[str], bound: Set[str]) -> tuple[str, str, set[str], set[str]]:
        """C that compiles alone and defines ``target``.

        ``out_of_line`` functions become prototypes and ``bound`` globals become extern.
        Only names this file defines matter in either set. Returns declarations, function
        definitions, the names of the functions only declared, and the names of all globals.
        """
        root = self._definition(target)
        needed: dict[int, bool] = {}  # chunk -> contents needed
        used: set[int] = set()
        stack = [(self.functions[target], True)]

        def external(chunk: _Chunk) -> bool:
            return chunk is not root and chunk.body is not None and chunk.cursors[-1].spelling in out_of_line

        def extern(chunk: _Chunk) -> bool:
            return any(c.spelling in bound for c in chunk.variables)

        while stack:
            index, contents = stack.pop()
            chunk = self._chunks[index]
            contents = contents or not chunk.opaque
            if index in needed and (needed[index] or not contents):
                continue
            needed[index] = contents
            for c in chunk.cursors:
                if c.kind in TAGS:
                    stack += [(other, contents) for other in self._tags[c.get_usr()] if other != index]
            if not contents or chunk.constants:
                continue
            for offset, inside in chunk.references(not external(chunk), not extern(chunk)):
                used.add(offset)
                other = self._find(offset)
                if other >= 0 and other != index:
                    stack.append((other, inside or offset not in self._chunks[other].names))

        def declarations() -> Iterator[tuple[int, str]]:
            yield from ((m.start(), m.group().decode()) for m in PACK.finditer(self.data))
            for index, contents in needed.items():
                chunk = self._chunks[index]
                if chunk.body and chunk.tag and not external(chunk):
                    continue  # its definition defines the type, which a prototype would repeat
                yield chunk.start, (
                    chunk.prototype(chunk is root or external(chunk)) if chunk.body
                    else chunk.declaration(out_of_line | {target}) if chunk.cursors[-1].kind == K.FUNCTION_DECL
                    else chunk.extern() if extern(chunk)
                    else chunk.forward if not contents
                    else chunk.trimmed_enum(used) if chunk.constants
                    else chunk.statement)

        def join(parts) -> str:
            return re.sub(r"\n\s*\n+", "\n", "\n".join(parts) + "\n")

        defined = [self._chunks[i] for i in sorted(needed) if self._chunks[i].body and not external(self._chunks[i])]
        head = DEALLOCATOR.sub(r"\1", join(text for _, text in sorted(declarations())))
        body = join(c.exported() if c is root else c.text(c.start, c.end) for c in defined)
        declared, variables = ({c.spelling for i in needed for c in self._chunks[i].cursors if c.kind == kind}
                               for kind in (K.FUNCTION_DECL, K.VAR_DECL))
        return head, body, declared - {c.cursors[-1].spelling for c in defined}, variables


class RememberedUnit:
    """A ``SourceUnit`` that is parsed only for questions not asked before.

    Programs of one project share most of their files, but a parsed unit is too large to keep.
    """

    def __init__(self, parse: Callable[[], SourceUnit]):
        self._parse = parse
        self._answers: dict[tuple, object] = {}

    def _ask(self, method: str, *args):
        key = method, *args
        if key not in self._answers:
            try:
                self._answers[key] = getattr(self._parse(), method)(*args)
            except Unsupported as error:
                self._answers[key] = Unsupported(*error.args)  # without the traceback, which holds the unit
        if isinstance(answer := self._answers[key], Unsupported):
            raise Unsupported(*answer.args)
        return answer

    @cached_property
    def functions(self) -> frozenset[str]:
        return frozenset(self._parse().functions)

    @cached_property
    def variables(self) -> frozenset[str]:
        return frozenset(self._parse().variables)

    def uses(self, name: str) -> tuple[set[str], set[str]]:
        return self._ask("uses", name)

    def lines(self, name: str) -> tuple[str, int, int]:
        return self._ask("lines", name)

    def prototype(self, name: str) -> str | None:
        return self._ask("prototype", name)

    def standalone(self, target: str, out_of_line: Set[str], bound: Set[str]) -> tuple[str, str, set[str], set[str]]:
        return self._ask("standalone", target, frozenset(self.functions & out_of_line), frozenset(self.variables & bound))
