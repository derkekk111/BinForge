# Producing the decompile-verify dataset

Rebuild the BinForge **BinKit** and **Popcon** binaries for **x86_64** with DWARF debug info, keep the source files those binaries reference, and extract one decompile-verify task JSON file per project.

Run this on a **Linux amd64** machine (or a native x86_64 VM). A full matrix is about 51 BinKit projects and 100 Popcon projects, each built with `gcc-13.3.0` and `clang-19.1.7` at `-O0` and `-O2` (204 and 400 variants). Extend `build.compiler` and `build.opti` in the configs to widen it. Plan on days of compute and hundreds of gigabytes of disk once toolchains and outputs are on disk. An Apple Silicon host under QEMU is only suitable for the smoke test below.

All commands run from the repository root. In the example container that path is `/workspace/BinForge`.

## Where the code lives

These steps are not in upstream [SoftSec-KAIST/BinForge](https://github.com/SoftSec-KAIST/BinForge). Clone this fork and check out commit `e132f1a` (`Add decompile-verify task extraction for BinKit and Popcon`):

```text
https://github.com/derkekk111/BinForge
```

`scripts/extract_verify_tasks.py` is in that tree, along with the other changes below. Published upstream binary archives do not include the captured DWARF sources, so the rebuild in this guide is required.

Changes on top of upstream:

| File | Change |
|--|--|
| `scripts/extract_verify_tasks.py` | Collects saved x86_64 variants into one task JSON file per project, plus `index.json` and `skipped.json`. |
| `binforge/verify_tasks.py` | Reads DWARF and machine code and writes tasks (`binary_path`, `function_address`, `candidate`, `bindings`, `interfaces`). Also copies the source files a binary's line table references. |
| `binforge/compile_log.py` | Records the compile commands of every C file during `make` and replays them to save each distinct preprocessed version. A file compiled several times with different macros has several versions; each command stamps an id into the debug info of its output, which tells the extractor the version a binary contains. |
| `binforge/source_unit.py` | Parses preprocessed source with libclang and cuts it down to the declarations one function needs. |
| `binforge/compile_manager.py` | When `BINFORGE_VERIFY_SOURCES_DIR` is set, records compile commands and saves the original and preprocessed sources before the build tree is deleted. For x86_64 it also writes the per-variant tasks. |
| `binforge/config.py` | `BINFORGE_NUM_JOBS` and `BINFORGE_MAX_JOBS` override the default job count. |
| `requirements.txt` | Adds `pyelftools` and `capstone` for DWARF parsing and x86-64 disassembly, and `libclang` for trimming sources. |
| `config/examples/binkit-verify-x86_64.yaml` | All BinKit projects, x86_64, `gcc-13.3.0` and `clang-19.1.7`, `-O0` and `-O2`. |
| `config/examples/popcon-verify-x86_64.yaml` | All Popcon projects, x86_64, same compilers and levels. |
| `config/examples/binkit-verify-smoke.yaml` | Small smoke matrix (`spell`, `macchanger`). |
| `config/examples/binkit-verify-smoke-gcc.yaml` | Same smoke matrix, GCC only. |
| `config/examples/gcc_toolchain_x86_64.yaml` | GCC 8.5.0–13.3.0 built for x86_64 only. |
| `scripts/run_verify_pipeline.sh` | One-shot: toolchains, both dataset builds, both extractions. Log: `out/verify_pipeline.log`. |
| `scripts/verify_tasks_demo.py` | Builds one small project and writes a single `decompile_verify.json`. |
| `tests/test_verify_tasks.py` | Checks task extraction. Fixtures are under `tests/fixtures/verify_tasks/`. |
| `docs/producing_decompile_verify_dataset.md` | This guide. |
| `docs/decompile-verify-dataset.md` | Longer notes on the same pipeline, including Docker and build monitoring. |

## What you get

| Path | Contents |
|--|--|
| `out/binkit/bins/` and `out/popcon/bins/` | Built ELF binaries |
| `out/verify-sources/binkit/` and `out/verify-sources/popcon/` | Source files the DWARF line tables point at, plus per-variant flags |
| `out/decompile_verify/binkit/<project>.json` | Tasks for one BinKit project |
| `out/decompile_verify/popcon/<project>.json` | Tasks for one Popcon project |
| `out/decompile_verify/*/index.json` | Task and variant counts |
| `out/decompile_verify/*/skipped.json` | Functions that were not turned into tasks |

Each task has `binary_path`, `function_address`, `candidate` (the original function with only the declarations it needs, so it compiles without any header), `bindings`, `interfaces`, and `name`. Published BinForge binary archives do not include the captured sources, so extraction requires this rebuild with `BINFORGE_VERIFY_SOURCES_DIR` set.

Configs used:

| Config | Role |
|--|--|
| `config/examples/binkit-verify-x86_64.yaml` | All BinKit projects, `gcc-13.3.0` and `clang-19.1.7`, `-O0` and `-O2` |
| `config/examples/popcon-verify-x86_64.yaml` | All Popcon projects, same compilers and levels |
| `config/examples/binkit-verify-smoke.yaml` | Two projects, `gcc-13.3.0` and `clang-19.1.7`, `-O0` and `-O2` |
| `config/examples/binkit-verify-smoke-gcc.yaml` | Same smoke set, GCC only |
| `config/examples/gcc_toolchain_x86_64.yaml` | GCC 8.5.0–13.3.0 for x86_64 only |

## 1. Environment

Use Ubuntu 24.04. The example image is built from `docs/Dockerfile`:

```bash
docker build -f docs/Dockerfile -t binforge:ubuntu24 \
  --build-arg USER_ID="$(id -u)" --build-arg GROUP_ID="$(id -g)" docs
```

Keep the checkout at a stable path. Installed compilers record absolute paths.

```bash
mkdir -p "$HOME/archive_binforge"
docker run -it --name binforge-dev \
  -v "$PWD:/workspace/BinForge" \
  -v "$HOME/archive_binforge:/home/binforge/archive_binforge" \
  binforge:ubuntu24
```

Re-enter later with `docker start -ai binforge-dev`.

If the repo is bind-mounted from macOS, `tools/` must live on a case-sensitive filesystem before any toolchain build:

```bash
mkdir -p "$HOME/binforge-tools"
if [[ ! -L tools ]]; then
  rsync -a tools/ "$HOME/binforge-tools/" 2>/dev/null || true
  rm -rf tools
  ln -sfn "$HOME/binforge-tools" tools
fi
```

### Python

```bash
sudo apt-get update
sudo apt-get install -y python3-venv
python3 -m venv bfenv
source bfenv/bin/activate
python -m pip install -r requirements.txt
python -m pip check
```

Activate `bfenv` in every new shell before the Python commands below. `requirements.txt` includes `pyelftools`, `capstone` and `libclang`, which the extractor uses. It checks that every candidate compiles, using the clang that built the binary for clang variants and the system `gcc` for the rest; a function whose candidate does not compile is listed in `skipped.json` instead. The verifier must compile clang tasks with clang too, because their candidates can contain definitions from clang's own headers.

On a small VM, cap parallelism before the first compile (the default config asks for 32 jobs):

```bash
export BINFORGE_NUM_JOBS=2
export BINFORGE_MAX_JOBS=2
```

### System packages, toolchains, wrappers, B2R2

```bash
python scripts/install_default_packages.py
python scripts/setup_ctng.py
python scripts/setup_gcc.py --build-bootstrap
python scripts/setup_gcc.py --build-toolchains
python scripts/setup_clang.py
python scripts/setup_gcc.py --status
python scripts/setup_clang.py --status
python scripts/link_toolchains.py
python scripts/setup_wrapper.py --wrap
sudo apt-get install -y dotnet-sdk-10.0
python scripts/setup_b2r2.py
```

`link_toolchains.py` registers GCC 13.3.0 for every architecture, so the full `--build-toolchains` step is the reliable setup. To watch toolchain builds from another shell: `python scripts/monitor_compilers.py`.

## 2. Paper sources

Download `paper-sources.tar` from the Zenodo record in [source reproducibility](https://github.com/SoftSec-KAIST/BinForge/blob/main/docs/source-reproducibility.md) and place it at:

```text
~/archive_binforge/snapshots/paper-sources.tar
```

Inside the container that path is `/home/binforge/archive_binforge/snapshots/paper-sources.tar`. Check it against the tracked checksum:

```bash
repo_root="$PWD"
(cd "$HOME/archive_binforge/snapshots" && \
  sha256sum -c "$repo_root/config/source-snapshots/paper-sources.tar.sha256")
```

BinForge checks the archive against `config/source-snapshots/paper-sources.json` and then builds without downloading project sources.

## 3. Smoke test

```bash
source bfenv/bin/activate
export BINFORGE_VERIFY_SOURCES_DIR="$PWD/out/verify-sources/smoke"
python scripts/compile.py \
  --config config/examples/binkit-verify-smoke.yaml \
  --base-path "$PWD/out/binkit-verify-smoke" --build
python scripts/extract_verify_tasks.py \
  --base-path "$PWD/out/binkit-verify-smoke" \
  --sources "$PWD/out/verify-sources/smoke" \
  --out "$PWD/out/decompile_verify/smoke"
```

Expect `out/decompile_verify/smoke/spell.json`, `macchanger.json`, and `index.json`. Use `config/examples/binkit-verify-smoke-gcc.yaml` to skip Clang.

## 4. Build BinKit and Popcon

`BINFORGE_VERIFY_SOURCES_DIR` must be set for the `--build` commands. That is what copies DWARF sources before the work tree is deleted and writes per-variant tasks for x86_64.

```bash
source bfenv/bin/activate

python scripts/compile.py --config config/examples/binkit-verify-x86_64.yaml \
  --build-deps --source-mode paper --source-dataset binkit
python scripts/compile.py --config config/examples/popcon-verify-x86_64.yaml \
  --build-deps --source-mode paper --source-dataset popcon

export BINFORGE_VERIFY_SOURCES_DIR="$PWD/out/verify-sources/binkit"
python scripts/compile.py --config config/examples/binkit-verify-x86_64.yaml \
  --base-path "$PWD/out/binkit" --build \
  --source-mode paper --source-dataset binkit

export BINFORGE_VERIFY_SOURCES_DIR="$PWD/out/verify-sources/popcon"
python scripts/compile.py --config config/examples/popcon-verify-x86_64.yaml \
  --base-path "$PWD/out/popcon" --build \
  --source-mode paper --source-dataset popcon
```

Projects start in the config's order, and their variants share `--num-jobs` build workers. Add `--shuffle` to randomize the project order, so that an interrupted build is not biased towards the first projects. The log gives the seed; `--shuffle SEED` repeats that order.

To follow a build from another shell:

```bash
python scripts/monitor_build.py --base-path "$PWD/out/binkit"
python scripts/monitor_build.py --base-path "$PWD/out/popcon"
```

## 5. Extract tasks

```bash
python scripts/extract_verify_tasks.py \
  --base-path "$PWD/out/binkit" \
  --sources "$PWD/out/verify-sources/binkit" \
  --out "$PWD/out/decompile_verify/binkit"

python scripts/extract_verify_tasks.py \
  --base-path "$PWD/out/popcon" \
  --sources "$PWD/out/verify-sources/popcon" \
  --out "$PWD/out/decompile_verify/popcon"
```

The script prints task, variant, and skip counts. Pass `--no-dedupe` to keep duplicate tasks. Optional binary checks:

```bash
python scripts/validate_binaries.py "$PWD/out/binkit/bins"
python scripts/validate_binaries.py "$PWD/out/popcon/bins"
```

## One-shot

After the environment and `paper-sources.tar` are in place:

```bash
bash scripts/run_verify_pipeline.sh
```

The script logs to `out/verify_pipeline.log`. It builds the x86_64 GCC set from `config/examples/gcc_toolchain_x86_64.yaml`, then runs the dependency install, both dataset builds, and both extractions.
