# Full decompile-verify dataset

Rebuild BinKit + Popcon **x86_64** binaries with DWARF source capture, then extract decompile-verify task JSON.

Use a **Linux amd64** host (or a native x86_64 VM/cloud). Do **not** run the full matrix on Mac/ARM QEMU — that path is only suitable for a small smoke test.

Configs (in this tree):

| Config | Role |
|--|--|
| `config/examples/binkit-verify-x86_64.yaml` | 51 projects × 2 compilers (`gcc-13.3.0`, `clang-19.1.7`) × 2 opts (`O0`, `O2`) = **204** variants |
| `config/examples/popcon-verify-x86_64.yaml` | 100 projects × same matrix = **400** variants |

Expect **days** of compute and **hundreds of GB** of disk once toolchains and outputs are in place.

---

## Docker example

The [example Dockerfile](https://github.com/SoftSec-KAIST/BinForge/blob/main/docs/Dockerfile) provides an Ubuntu 24.04 container with Python 3.12, sudo, and the .NET 10 SDK. Build it from the BinForge repository root, using `docs/` as the build context:

```bash
docker build -f docs/Dockerfile -t binforge:ubuntu24 \
  --build-arg USER_ID="$(id -u)" --build-arg GROUP_ID="$(id -g)" docs
```

On Apple Silicon, force amd64 (slow under QEMU; prefer a real x86_64 machine for the full dataset):

```bash
docker build --platform linux/amd64 -f docs/Dockerfile -t binforge:ubuntu24-amd64 \
  --build-arg USER_ID="$(id -u)" --build-arg GROUP_ID="$(id -g)" docs
```

Mount the checkout at a stable path so installed toolchains continue to find it. The source archive directory is mounted at the location used by paper mode:

```bash
mkdir -p "$HOME/archive_binforge"
docker run -it --name binforge-dev \
  -v "$PWD:/workspace/BinForge" \
  -v "$HOME/archive_binforge:/home/binforge/archive_binforge" \
  binforge:ubuntu24
```

If the repo is bind-mounted from macOS, keep `tools/` on a Linux filesystem (crosstool-ng needs case sensitivity):

```bash
# inside the container, once, before toolchain builds
mkdir -p "$HOME/binforge-tools"
if [[ ! -L tools ]]; then
  rsync -a tools/ "$HOME/binforge-tools/" 2>/dev/null || true
  rm -rf tools
  ln -sfn "$HOME/binforge-tools" tools
fi
```

From inside the container, follow the setup commands below. The Dockerfile supplies the base environment; those commands install BinForge's configured APT packages, Python requirements, compilers, and B2R2. To re-enter the container later, run `docker start -ai binforge-dev`.

---

## How to use

### 1. Prepare the environment

Use Ubuntu 24.04 and run these commands from the repository root (`/workspace/BinForge` in the container). Keep the checkout in the same location after building the toolchains because installed compilers can contain absolute paths.

#### Python environment

Create a Python 3.12 virtual environment and install the Python requirements:

```bash
sudo apt-get update
sudo apt-get install -y python3-venv
python3 -m venv bfenv
source bfenv/bin/activate
python -m pip install -r requirements.txt
python -m pip check
```

Activate the environment with `source bfenv/bin/activate` in each new terminal before running the Python commands below.

#### System packages

Install the configured system packages:

```bash
python scripts/install_default_packages.py --status
python scripts/install_default_packages.py
```

On native amd64, `gcc-multilib` installs. On arm64 hosts it may be unavailable — skip only that package; do not skip the rest.

#### Toolchains

Build the pinned crosstool-ng, GCC, and Clang toolchains. Building all versions takes substantial time and disk space.

Full installs are required so `link_toolchains.py` can register GCC 13.3 for every arch (Clang also uses that base):

```bash
python scripts/setup_ctng.py
python scripts/setup_gcc.py --build-bootstrap
python scripts/setup_gcc.py --build-toolchains
python scripts/setup_clang.py
```

To monitor a toolchain build from another terminal, run `python scripts/monitor_compilers.py` after activating the environment there.

If you only care about the verify configs (x86_64 binaries), you can build GCCs with `config/examples/gcc_toolchain_x86_64.yaml` first, but you still need **GCC 13.3.0 for all arches** before a stock `link_toolchains.py` succeeds. The easiest reliable path is full `--build-toolchains` as above.

#### Compiler links and wrappers

Check the installations, create the compiler links, and install the wrappers:

```bash
python scripts/setup_gcc.py --status
python scripts/setup_clang.py --status
python scripts/link_toolchains.py
python scripts/link_toolchains.py --status
python scripts/setup_wrapper.py --wrap
python scripts/setup_wrapper.py --status
```

`link_toolchains.py` registers system alternatives and may require administrator privileges.

#### B2R2 validator

Install the [.NET 10 SDK](https://learn.microsoft.com/en-us/dotnet/core/install/linux-ubuntu-install?pivots=os-linux-ubuntu-2404&tabs=dotnet10) (already present in the example image), then install and check the pinned B2R2 tools:

```bash
sudo apt-get install -y dotnet-sdk-10.0
python scripts/setup_b2r2.py
python scripts/setup_b2r2.py --status
```

To validate a collected dataset later, run `python scripts/validate_binaries.py /path/to/dataset/bins`.

---

### 2. Paper sources

For paper reproduction, download `paper-sources.tar` from the Zenodo record listed in [paper sources](https://github.com/SoftSec-KAIST/BinForge/blob/main/docs/source-reproducibility.md) and place it at:

```text
~/archive_binforge/snapshots/paper-sources.tar
```

In the container (with the archive mount above) that path is `/home/binforge/archive_binforge/snapshots/paper-sources.tar`.

BinForge verifies it against the tracked [manifest](https://github.com/SoftSec-KAIST/BinForge/blob/main/config/source-snapshots/paper-sources.json) and [checksum](https://github.com/SoftSec-KAIST/BinForge/blob/main/config/source-snapshots/paper-sources.tar.sha256), then builds without downloading project sources.

Verify the checksum:

```bash
repo_root="$PWD"
(cd "$HOME/archive_binforge/snapshots" && \
  sha256sum -c "$repo_root/config/source-snapshots/paper-sources.tar.sha256")
```

---

### 3. (Optional) Try a small verify smoke build

Confirms the verify path before the multi-day run:

```bash
export BINFORGE_VERIFY_SOURCES_DIR="$PWD/out/verify-sources/smoke"
python scripts/compile.py \
  --config config/examples/binkit-verify-smoke.yaml \
  --base-path "$PWD/out/binkit-verify-smoke" --build

python scripts/extract_verify_tasks.py \
  --base-path "$PWD/out/binkit-verify-smoke" \
  --sources "$PWD/out/verify-sources/smoke" \
  --out "$PWD/out/decompile_verify/smoke"
```

GCC-only variant (no Clang): `config/examples/binkit-verify-smoke-gcc.yaml`.

---

### 4. Build the decompile-verify datasets

Install the required project dependencies first, then build **with** `BINFORGE_VERIFY_SOURCES_DIR` set. Published binary archives do **not** include these sources — a rebuild with that environment variable is mandatory for extract.

```bash
source bfenv/bin/activate

# Dependencies
python scripts/compile.py --config config/examples/binkit-verify-x86_64.yaml \
  --build-deps --source-mode paper --source-dataset binkit
python scripts/compile.py --config config/examples/popcon-verify-x86_64.yaml \
  --build-deps --source-mode paper --source-dataset popcon

# BinKit build + DWARF source capture
export BINFORGE_VERIFY_SOURCES_DIR="$PWD/out/verify-sources/binkit"
python scripts/compile.py --config config/examples/binkit-verify-x86_64.yaml \
  --base-path "$PWD/out/binkit" --build \
  --source-mode paper --source-dataset binkit

# Popcon build + DWARF source capture
export BINFORGE_VERIFY_SOURCES_DIR="$PWD/out/verify-sources/popcon"
python scripts/compile.py --config config/examples/popcon-verify-x86_64.yaml \
  --base-path "$PWD/out/popcon" --build \
  --source-mode paper --source-dataset popcon
```

For ordinary use with the sources specified by a YAML config, omit `--source-mode paper` and `--source-dataset`. Edit a copy of either config to select fewer projects or build variants.

---

### 5. Monitor a build

Run the read-only monitor in another terminal. It finds a single active build automatically and retains the latest completed result:

```bash
python scripts/monitor_build.py
```

If several builds are active, select one with `--base-path`:

```bash
python scripts/monitor_build.py --base-path "$PWD/out/binkit"
python scripts/monitor_build.py --base-path "$PWD/out/popcon"
```

Use `python scripts/monitor_compilers.py` to monitor toolchain builds.

---

### 6. Resolve build issues

To generate a build configuration with LLM assistance, supply a config and a local API key file:

```bash
python scripts/compile.py --config path/to/config.yaml \
  --auto-resolve --llm-api-key-path path/to/api-key
```

Auto-resolve uses its own dependency state by default. `--auto-resolve-use-extra-deps` explicitly allows it to use dependencies already installed under `tools/extra_deps/`.

---

### 7. Extract decompile-verify tasks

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

Outputs:

- `out/decompile_verify/binkit/*.json` (plus `index.json`)
- `out/decompile_verify/popcon/*.json` (plus `index.json`)
- Matching ELFs under `out/binkit/bins/` and `out/popcon/bins/`

Each task includes `candidate`, `bindings`, `interfaces`, `binary_path`, `function_address`, and related fields.

Optional validation:

```bash
python scripts/validate_binaries.py "$PWD/out/binkit/bins"
python scripts/validate_binaries.py "$PWD/out/popcon/bins"
```

---

### One-shot (same steps)

After the environment and `paper-sources.tar` are ready:

```bash
bash scripts/run_verify_pipeline.sh
```

That script logs to `out/verify_pipeline.log`.

---

## Checklist

1. Host: **Linux x86_64**, with substantial disk and CPU
2. Image: `binforge:ubuntu24` from `docs/Dockerfile`
3. `paper-sources.tar` under `~/archive_binforge/snapshots/`
4. Full toolchains + links + wrappers + B2R2
5. Builds with **`BINFORGE_VERIFY_SOURCES_DIR`** set
6. `extract_verify_tasks.py` for binkit and popcon
