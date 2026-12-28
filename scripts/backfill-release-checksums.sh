#!/usr/bin/env bash
set -euo pipefail

# Backfills real SHA-256 digests (and optional Windows MSI ProductCodes) from a consolidated
# SHA256SUMS file into Clustivo's package-manager manifests (Scoop, Homebrew Cask, Winget, Flatpak).
#
# Usage:
#   scripts/backfill-release-checksums.sh <tag> <sha256sums-file> [output-dir] [source-tarball] [msi-meta-dir]
#
# If [output-dir] is omitted, manifests are updated in place under packaging/.

if [ "$#" -lt 2 ]; then
  echo "usage: $0 <tag> <sha256sums-file> [output-dir] [source-tarball] [msi-meta-dir]" >&2
  exit 2
fi

TAG="$1"
CHECKSUMS_FILE="$2"
OUT_DIR="${3:-}"
SOURCE_TARBALL="${4:-}"
MSI_META_DIR="${5:-}"

if [ ! -f "$CHECKSUMS_FILE" ]; then
  echo "error: checksums file not found: $CHECKSUMS_FILE" >&2
  exit 1
fi

python3 - "$TAG" "$CHECKSUMS_FILE" "$OUT_DIR" "$SOURCE_TARBALL" "$MSI_META_DIR" <<'PY'
import hashlib
import pathlib
import re
import shutil
import sys

tag, checksums_path, out_dir_arg, source_tarball, msi_meta_dir = sys.argv[1:6]

hashes: dict[str, str] = {}
for raw_line in pathlib.Path(checksums_path).read_text(encoding="utf-8").splitlines():
    line = raw_line.strip()
    if not line:
        continue
    parts = line.split(None, 1)
    if len(parts) != 2:
        continue
    digest, name = parts[0].strip().lower(), parts[1].lstrip("*").strip()
    if re.fullmatch(r"[0-9a-f]{64}", digest):
        hashes[name] = digest

def require_hash(artifact: str) -> str:
    if artifact not in hashes:
        sys.exit(f"error: missing SHA-256 for '{artifact}' in {checksums_path}")
    return hashes[artifact]

def file_sha256(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()

x64_zip = require_hash("clustivo-gui-x86_64-pc-windows-msvc.zip")
arm_zip = require_hash("clustivo-gui-aarch64-pc-windows-msvc.zip")
x64_msi = require_hash("clustivo-gui-x86_64-pc-windows-msvc.msi")
arm_msi = require_hash("clustivo-gui-aarch64-pc-windows-msvc.msi")
arm_dmg = require_hash(f"clustivo-gui-{tag}-aarch64-apple-darwin.dmg")
x64_dmg = require_hash(f"clustivo-gui-{tag}-x86_64-apple-darwin.dmg")
vendor_xz = require_hash(f"clustivo-{tag}-vendor.tar.xz")

source_tar_sha = None
if source_tarball:
    tar_path = pathlib.Path(source_tarball)
    if not tar_path.is_file():
        sys.exit(f"error: source tarball not found: {source_tarball}")
    source_tar_sha = file_sha256(tar_path)

repo_root = pathlib.Path(".")
out_root = pathlib.Path(out_dir_arg) if out_dir_arg else repo_root

def target_path(rel: str) -> pathlib.Path:
    src = repo_root / rel
    dst = out_root / rel
    if out_root != repo_root:
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
    return dst

# 1. Scoop manifest
scoop_path = target_path("packaging/windows/scoop/clustivo.json")
scoop = scoop_path.read_text(encoding="utf-8")
scoop, n1 = re.subn(
    r'(clustivo-gui-x86_64-pc-windows-msvc\.zip",\s*"hash":\s*")[^"]+(")',
    rf"\g<1>{x64_zip}\g<2>",
    scoop,
    count=1,
)
scoop, n2 = re.subn(
    r'(clustivo-gui-aarch64-pc-windows-msvc\.zip",\s*"hash":\s*")[^"]+(")',
    rf"\g<1>{arm_zip}\g<2>",
    scoop,
    count=1,
)
if n1 != 1 or n2 != 1:
    sys.exit("error: failed to update Scoop manifest hashes")
scoop_path.write_text(scoop, encoding="utf-8")

# 2. Homebrew Cask
cask_path = target_path("packaging/macos/Casks/clustivo.rb")
cask = cask_path.read_text(encoding="utf-8")
cask, n1 = re.subn(
    r'(sha256\s+arm:\s*")[^"]+("\s*,\s*intel:\s*")[^"]+(")',
    rf"\g<1>{arm_dmg}\g<2>{x64_dmg}\g<3>",
    cask,
    count=1,
)
if n1 != 1:
    sys.exit("error: failed to update Homebrew Cask hashes")
cask_path.write_text(cask, encoding="utf-8")

# 3. Winget installer manifest
winget_path = target_path("packaging/windows/winget/Clustivo.Clustivo.installer.yaml")
winget = winget_path.read_text(encoding="utf-8")
winget, n1 = re.subn(
    r'(clustivo-gui-x86_64-pc-windows-msvc\.msi\s+InstallerSha256:\s*)[^\s]+',
    rf"\g<1>{x64_msi.upper()}",
    winget,
    count=1,
)
winget, n2 = re.subn(
    r'(clustivo-gui-aarch64-pc-windows-msvc\.msi\s+InstallerSha256:\s*)[^\s]+',
    rf"\g<1>{arm_msi.upper()}",
    winget,
    count=1,
)
if n1 != 1 or n2 != 1:
    sys.exit("error: failed to update Winget installer manifest hashes")

meta_root = pathlib.Path(msi_meta_dir) if msi_meta_dir else pathlib.Path(checksums_path).parent
for arch_label, target_triple in [
    ("x64", "x86_64-pc-windows-msvc"),
    ("arm64", "aarch64-pc-windows-msvc"),
]:
    pc_file = meta_root / f"msi-product-code-{target_triple}.txt"
    if pc_file.is_file():
        product_code = pc_file.read_text(encoding="utf-8").strip()
        if not re.fullmatch(r"\{[0-9A-Fa-f]{8}-([0-9A-Fa-f]{4}-){3}[0-9A-Fa-f]{12}\}", product_code):
            sys.exit(f"error: invalid MSI ProductCode '{product_code}' in {pc_file}")
        winget = re.sub(
            rf'(Architecture:\s*{arch_label}\b.*?\n)\s+ProductCode:\s*"?[^\n"]+"?\n',
            r'\1',
            winget,
            count=1,
            flags=re.S,
        )
        winget, n_pc = re.subn(
            rf'(Architecture:\s*{arch_label}\b.*?\n(\s+)InstallerSha256:\s*[0-9A-Fa-f]{{64}})',
            rf'\1\n\2ProductCode: "{product_code}"',
            winget,
            count=1,
            flags=re.S,
        )
        if n_pc != 1:
            sys.exit(f"error: failed to inject ProductCode for {arch_label} in Winget manifest")

winget_path.write_text(winget, encoding="utf-8")

# 4. Flatpak manifest
flatpak_path = target_path("packaging/linux/flatpak/dev.clustivo.app.yml")
flatpak = flatpak_path.read_text(encoding="utf-8")
flatpak, n1 = re.subn(
    rf'(clustivo-{re.escape(tag)}-vendor\.tar\.xz\s+sha256:\s*)[^\s]+',
    rf"\g<1>{vendor_xz}",
    flatpak,
    count=1,
)
if n1 != 1:
    sys.exit("error: failed to update Flatpak vendor tarball hash")
if source_tar_sha:
    flatpak, n2 = re.subn(
        rf'(archive/refs/tags/{re.escape(tag)}\.tar\.gz\s+sha256:\s*)[^\s]+',
        rf"\g<1>{source_tar_sha}",
        flatpak,
        count=1,
    )
    if n2 != 1:
        sys.exit("error: failed to update Flatpak source archive hash")
flatpak_path.write_text(flatpak, encoding="utf-8")

print(f"Updated packaging checksums for {tag} under {out_root}")
PY
