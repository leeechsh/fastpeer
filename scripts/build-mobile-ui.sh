#!/bin/bash
# Build embedded NSGo views, independent of the VPN worker / packet extension.
set -euo pipefail
cd "$(dirname "$0")/.."
out="$PWD/build/mobile-ui"
mkdir -p "$out"
stage=$(mktemp -d "$out/work.XXXXXXXX")
cd ui/mobile
go mod download github.com/nsgo-dev/nsgo
module=$(go list -m -f '{{.Dir}}' github.com/nsgo-dev/nsgo)
(cd "$module" && go build -o "$stage/nsgo" ./cmd/nsgo)
embed() {
    "$stage/nsgo" build -embed -target "$1" -output "$stage/$1" .
}
case ${1:-all} in
android|ios|all) ;;
*) echo "usage: $0 [android|ios|all]" >&2; exit 2 ;;
esac
if [[ ${1:-all} != ios ]]; then
    embed android_arm64
    embed android_x64
    python3 - "$stage" <<'PY'
from pathlib import Path
from zipfile import ZipFile
import sys
base = Path(sys.argv[1])
name = "FastPeerUI.aar"
def arch(target):
    path, = (base / target).glob("*/" + name)
    return ZipFile(path)
with arch("android_arm64") as arm, arch("android_x64") as x64, ZipFile(base / name, "w") as out:
    for entry in arm.infolist():
        out.writestr(entry, arm.read(entry))
    entry = x64.getinfo("jni/x86_64/libnsgo.so")
    out.writestr(entry, x64.read(entry))
(base / name).replace(base.parent / name)
PY
fi
if [[ ${1:-all} != android ]]; then
    embed ios
    for name in FastPeerUI.xcframework FastPeerUIResources; do
        if [[ -e "$out/$name" ]]; then mv "$out/$name" "$stage/old-$name"; fi
        mv "$stage"/ios/FastPeerUI-*/"$name" "$out/$name"
    done
fi
# Only the generated, private staging directory is disposable.
python3 -c 'import shutil, sys; shutil.rmtree(sys.argv[1])' "$stage"
