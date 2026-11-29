#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PINS="${PINS_PATH:-$ROOT/manifest/pins.json}"
OUT_DIR="${OUT_DIR:-$ROOT/artifacts/kit}"
WORK="${RUNNER_TEMP:-$ROOT/.work}/gg-kit-build"

rm -rf "$WORK"
mkdir -p "$WORK" "$OUT_DIR"

py_get() {
  python3 - "$PINS" "$1" <<'PY'
import json, sys
d = json.loads(open(sys.argv[1], encoding='utf-8').read())
for part in sys.argv[2].split('.'):
    d = d[part]
print(d)
PY
}

fetch_checked() {
  local url="$1" sha="$2" dest="$3"
  echo "==> Fetching $url"
  curl -fsSL --retry 3 -o "$dest.part" "$url"
  mv "$dest.part" "$dest"
  local actual
  actual="$(shasum -a 256 "$dest" | awk '{print $1}')"
  if [[ "$actual" != "$sha" ]]; then
    echo "SHA256 mismatch for $dest: expected $sha, got $actual" >&2
    exit 1
  fi
}

REIMS_REPO="$(py_get sources.reims.repository)"
REIMS_COMMIT="$(py_get sources.reims.commit)"
PATCHER_REPO="$(py_get sources.hao_patcher.repository)"
PATCHER_COMMIT="$(py_get sources.hao_patcher.commit)"
RUNTIME_REPO="$(py_get sources.hao_runtime.repository)"
RUNTIME_COMMIT="$(py_get sources.hao_runtime.commit)"

checkout_pinned() {
  local url="$1" commit="$2" dest="$3"
  git init -q "$dest"
  git -C "$dest" remote add origin "$url"
  git -C "$dest" fetch --depth=1 -q origin "$commit" || git -C "$dest" fetch -q origin "$commit"
  git -C "$dest" checkout -q --detach FETCH_HEAD
  if [[ "$(git -C "$dest" rev-parse HEAD)" != "$commit" ]]; then
    echo "Commit mismatch for $dest" >&2
    exit 1
  fi
}

checkout_pinned "$REIMS_REPO" "$REIMS_COMMIT" "$WORK/reims"
checkout_pinned "$PATCHER_REPO" "$PATCHER_COMMIT" "$WORK/hao-patcher"
checkout_pinned "$RUNTIME_REPO" "$RUNTIME_COMMIT" "$WORK/hao-runtime"

echo "==> Building unstamped HaoExec.kext from open-source hao-runtime"
bash "$WORK/hao-runtime/kext/build.sh" "$WORK/built-kexts" 13.0
[[ -d "$WORK/built-kexts/HaoExec.kext/Contents/MacOS" ]]

mkdir -p "$WORK/downloads"
LILU_URL="$(py_get kexts.Lilu.url)"
LILU_SHA="$(py_get kexts.Lilu.sha256)"
LILU_FILE="$(py_get kexts.Lilu.file)"
fetch_checked "$LILU_URL" "$LILU_SHA" "$WORK/downloads/$LILU_FILE"

RE_URL="$(py_get kexts.RestrictEvents.url)"
RE_SHA="$(py_get kexts.RestrictEvents.sha256)"
RE_FILE="$(py_get kexts.RestrictEvents.file)"
fetch_checked "$RE_URL" "$RE_SHA" "$WORK/downloads/$RE_FILE"

CF_URL="$(py_get kexts.CryptexFixup.url)"
CF_SHA="$(py_get kexts.CryptexFixup.sha256)"
CF_FILE="$(py_get kexts.CryptexFixup.file)"
fetch_checked "$CF_URL" "$CF_SHA" "$WORK/downloads/$CF_FILE"

unpack_kext() {
  local zip="$1" name="$2" dest="$3"
  local tmp="$WORK/unpack-$name"
  rm -rf "$tmp"
  mkdir -p "$tmp"
  ditto -x -k "$zip" "$tmp"
  local found
  found="$(find "$tmp" -maxdepth 3 -name "$name.kext" -type d | head -n1)"
  [[ -n "$found" ]] || { echo "Kext $name.kext missing in $zip" >&2; exit 1; }
  ditto --norsrc --noextattr --noacl "$found" "$dest/$name.kext"
}

echo "==> Staging GoldenGateOpenCorePack (open-source kexts + kc-binder + ReimsGraphics overlay)"
OC_PACK="$WORK/oc-pack"
mkdir -p "$OC_PACK/kexts" "$OC_PACK/kc-binder" "$OC_PACK/tools"

ditto --norsrc --noextattr --noacl "$WORK/built-kexts/HaoExec.kext" "$OC_PACK/kexts/HaoExec.kext"
cp "$WORK/hao-runtime/kext/stamp_identity.py" "$OC_PACK/tools/stamp_identity.py"
unpack_kext "$WORK/downloads/$LILU_FILE" "Lilu" "$OC_PACK/kexts"
unpack_kext "$WORK/downloads/$RE_FILE" "RestrictEvents" "$OC_PACK/kexts"
unpack_kext "$WORK/downloads/$CF_FILE" "CryptexFixup" "$OC_PACK/kexts"

for gk in Graft.kext ReimsGraphics.kext RgfxGate.kext; do
  ditto --norsrc --noextattr --noacl "$WORK/reims/guest/prebuilt/$gk" "$OC_PACK/kexts/$gk"
done

ditto "$WORK/hao-patcher/tools/kc-binder/src" "$OC_PACK/kc-binder/src"
ditto "$WORK/hao-patcher/tools/kc-binder/recipes" "$OC_PACK/kc-binder/recipes"
ditto "$WORK/hao-patcher/tools/kc-binder/blobs" "$OC_PACK/kc-binder/blobs"
mkdir -p "$OC_PACK/kc-binder/profiles/26B131"
cp "$WORK/hao-patcher/tools/kernel-fixes/profiles/26B131/kc-recipe.json" "$OC_PACK/kc-binder/profiles/26B131/kc-recipe.json"
cp "$WORK/hao-patcher/patches/hao-opencore/src/repairs.py" "$OC_PACK/kc-binder/repairs.py"
cp "$WORK/hao-patcher/patches/hao-opencore/src/amfi_dyld.py" "$OC_PACK/kc-binder/amfi_dyld.py"

python3 - "$OC_PACK" "$PINS" <<'PY'
import hashlib, json, sys
from pathlib import Path
root = Path(sys.argv[1])
pins = json.loads(Path(sys.argv[2]).read_text())
files = {
    p.relative_to(root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
    for p in sorted(root.rglob('*')) if p.is_file()
}
manifest = {
    'schema': 1,
    'id': pins['id'],
    'build': pins['golden_gate']['build'],
    'darwin_version': pins['golden_gate']['darwin_version'],
    'sources': {
        'hao_runtime': pins['sources']['hao_runtime'],
        'hao_patcher': pins['sources']['hao_patcher'],
        'reims': pins['sources']['reims'],
    },
    'files': files,
}
(root / 'manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')
PY

OC_ZIP_NAME="$(py_get oc_pack_asset)"
(cd "$OC_PACK" && ditto -c -k --norsrc --noextattr "$OC_PACK" "$OUT_DIR/$OC_ZIP_NAME")
(cd "$OUT_DIR" && shasum -a 256 "$OC_ZIP_NAME" > "$OC_ZIP_NAME.sha256")

echo "==> Staging GoldenGateKit-macos.tar.gz (zero proprietary Apple files)"
KIT="$WORK/kit"
mkdir -p "$KIT/hao-patcher" "$KIT/hao-runtime" "$KIT/reims-graphics/kexts" "$KIT/downloads"
rsync -a --exclude='.git' --exclude='store' "$WORK/hao-patcher/" "$KIT/hao-patcher/"
rsync -a --exclude='.git' --exclude='build' "$WORK/hao-runtime/" "$KIT/hao-runtime/"
ditto --norsrc --noextattr --noacl "$WORK/built-kexts/HaoExec.kext" "$KIT/hao-runtime/prebuilt/HaoExec.kext"
cp "$WORK/reims/firmware/prebuilt/ReimsGraphics.rom" "$KIT/reims-graphics/ReimsGraphics.rom"
cp "$WORK/reims/guest/prebuilt/set.toml" "$KIT/reims-graphics/set.toml"
for gk in Graft.kext ReimsGraphics.kext RgfxGate.kext; do
  ditto --norsrc --noextattr --noacl "$WORK/reims/guest/prebuilt/$gk" "$KIT/reims-graphics/kexts/$gk"
done
cp "$WORK/downloads/"*.zip "$KIT/downloads/"
cp "$PINS" "$KIT/pins.json"

# Guard against accidental Apple payloads
if find "$KIT" "$OC_PACK" -iname 'apfs.efi' -o -iname '*.ipsw' -o -iname 'BootKernelExtensions*' | grep -q .; then
  echo "Refusing to package proprietary Apple files in public release!" >&2
  exit 1
fi

KIT_NAME="$(py_get kit_asset)"
tar -C "$KIT" -czf "$OUT_DIR/$KIT_NAME" .
(cd "$OUT_DIR" && shasum -a 256 "$KIT_NAME" > "$KIT_NAME.sha256")

ls -lh "$OUT_DIR"
