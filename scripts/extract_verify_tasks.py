#!/usr/bin/env python3
"""Collect decompile-verify tasks for every captured x86-64 variant.

The build must have been run with BINFORGE_VERIFY_SOURCES_DIR set. Each successful
variant then has its DWARF sources under that directory. This script writes one
JSON list per project, in the format accepted by the decompile-verify Space
(binary_path, function_address, candidate, bindings, interfaces, name).

    export BINFORGE_VERIFY_SOURCES_DIR="$PWD/out/verify-sources"
    python scripts/compile.py --config config/binkit.yaml \\
      --base-path "$PWD/out/binkit" --build --source-mode paper --source-dataset binkit
    python scripts/extract_verify_tasks.py \\
      --base-path "$PWD/out/binkit" --sources "$BINFORGE_VERIFY_SOURCES_DIR" \\
      --out "$PWD/out/decompile_verify"

Submit one project file with gradio_access.py --tasks <project>.json. The Space
recompiles the candidate, so its compiler and flags stay gcc and -O2 -fno-builtin.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from itertools import chain
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from binforge.verify_tasks import dedupe, ensure_variant_tasks, iter_saved_variants, read_tasks, write_tasks  # noqa: E402


def collect(base: Path, sources: Path, out: Path, *, dedupe_tasks: bool) -> dict:
    grouped: dict[str, list[Path]] = {}
    skipped: list[dict] = []
    variants = 0
    for saved, manifest in iter_saved_variants(sources):
        variants += 1
        variant = manifest.get("variant") or {}
        project = variant.get("project") or saved.parent.name
        tasks_path, variant_skipped = ensure_variant_tasks(base, saved)
        grouped.setdefault(project, []).append(tasks_path)
        for item in variant_skipped:
            skipped.append({**item, "project": project, "variant": variant.get("name", saved.name)})
    out.mkdir(parents=True, exist_ok=True)
    counts = {}
    for project, paths in sorted(grouped.items()):
        def read():
            return chain.from_iterable(map(read_tasks, paths))
        counts[project] = write_tasks(out / f"{project}.json", dedupe(read) if dedupe_tasks else read())
    (out / "skipped.json").write_text(json.dumps(skipped))
    index = {"variants": variants, "projects": counts, "tasks": sum(counts.values()),
             "skipped": len(skipped)}
    (out / "index.json").write_text(json.dumps(index, indent=2))
    return index


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--base-path", type=Path, required=True, help="Build output that contains bins/")
    parser.add_argument("--sources", type=Path, required=True, help="BINFORGE_VERIFY_SOURCES_DIR")
    parser.add_argument("--out", type=Path, required=True, help="Directory for per-project task files")
    parser.add_argument("--no-dedupe", action="store_true")
    args = parser.parse_args()
    sources = args.sources.expanduser().resolve()
    out = args.out.expanduser().resolve()
    if not sources.is_dir():
        parser.error(
            f"no captured sources at {sources}. Rebuild with "
            "BINFORGE_VERIFY_SOURCES_DIR set; the published archives do not include them."
        )
    index = collect(args.base_path.expanduser().resolve(), sources, out, dedupe_tasks=not args.no_dedupe)
    reasons = Counter(item.get("reason", "") for item in json.loads((out / "skipped.json").read_text()))
    print(f"{index['tasks']} tasks from {index['variants']} variants across {len(index['projects'])} projects")
    if reasons:
        print(f"skipped: {dict(reasons)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
