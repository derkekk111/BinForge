#!/usr/bin/env bash
# Build x86_64 BinForge binaries with verify-source capture, then extract tasks.
# Run inside the Ubuntu container with bfenv activated.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p out
exec > >(tee -a out/verify_pipeline.log) 2>&1

echo "[pipeline] $(date -Is) start"
source bfenv/bin/activate

# crosstool-ng refuses case-insensitive filesystems (macOS bind mounts). Keep tools on Linux.
if [[ ! -L tools ]]; then
  mkdir -p "$HOME/binforge-tools"
  if [[ -d tools ]]; then
    rsync -a tools/ "$HOME/binforge-tools/" || true
    rm -rf tools
  fi
  ln -sfn "$HOME/binforge-tools" tools
fi
touch tools/.casetest_foo
if [[ -f tools/.casetest_FOO ]]; then
  echo "[pipeline] tools/ is still case-insensitive; aborting" >&2
  exit 1
fi
rm -f tools/.casetest_foo

if ! python scripts/setup_ctng.py --status; then
  python scripts/setup_ctng.py
fi

python scripts/setup_gcc.py --config config/examples/gcc_toolchain_x86_64.yaml --build-bootstrap
python scripts/setup_gcc.py --config config/examples/gcc_toolchain_x86_64.yaml --build-toolchains --parallel-toolchains 1
python scripts/setup_clang.py
python scripts/link_toolchains.py
python scripts/setup_wrapper.py --wrap
python scripts/setup_b2r2.py

python scripts/compile.py --config config/examples/binkit-verify-x86_64.yaml \
  --build-deps --source-mode paper --source-dataset binkit
python scripts/compile.py --config config/examples/popcon-verify-x86_64.yaml \
  --build-deps --source-mode paper --source-dataset popcon

export BINFORGE_VERIFY_SOURCES_DIR="$PWD/out/verify-sources/binkit"
python scripts/compile.py --config config/examples/binkit-verify-x86_64.yaml \
  --base-path "$PWD/out/binkit" --build --source-mode paper --source-dataset binkit

export BINFORGE_VERIFY_SOURCES_DIR="$PWD/out/verify-sources/popcon"
python scripts/compile.py --config config/examples/popcon-verify-x86_64.yaml \
  --base-path "$PWD/out/popcon" --build --source-mode paper --source-dataset popcon

python scripts/extract_verify_tasks.py \
  --base-path "$PWD/out/binkit" \
  --sources "$PWD/out/verify-sources/binkit" \
  --out "$PWD/out/decompile_verify/binkit"

python scripts/extract_verify_tasks.py \
  --base-path "$PWD/out/popcon" \
  --sources "$PWD/out/verify-sources/popcon" \
  --out "$PWD/out/decompile_verify/popcon"

echo "[pipeline] $(date -Is) done"
