#!/bin/bash
# ARM64 device + Apple Silicon simulator. Requires Xcode, Ninja and prepared
# build-deps.py prefixes (see docs/mobile-sdk.md). No provisioning required.
set -euo pipefail
cd "$(dirname "$0")/.."
d=$(cd "$1" && pwd)
mkdir -p "$d/headers"
cp fastwire/include/fastp2p.h fastwire/common/bootstrap.h "$d/headers/"
echo 'module FastPeerCore { header "fastp2p.h" header "bootstrap.h" export * }' > "$d/headers/module.modulemap"
args=()
for sdk in iphoneos iphonesimulator; do
    t=ios-arm64
    target=arm64-apple-ios16.0
    if [[ $sdk == iphonesimulator ]]; then
        t=ios-simulator-arm64
        target+=-simulator
    fi
    dep="$d/$t/prefix/$t"
    b="$d/$sdk"
    cmake -S . -B "$b" -G Ninja -DCMAKE_BUILD_TYPE=MinSizeRel -DCMAKE_SYSTEM_NAME=iOS \
        -DCMAKE_OSX_SYSROOT="$sdk" -DCMAKE_OSX_ARCHITECTURES=arm64 -DCMAKE_OSX_DEPLOYMENT_TARGET=16.0 \
        -DCMAKE_C_FLAGS=-fapplication-extension -DFASTP2P_BUILD_CLI=OFF -DBUILD_TESTING=OFF \
        -DFASTP2P_BUILD_SHARED=OFF -DFASTP2P_DEPS_ROOT="$dep"
    cmake --build "$b" --target fastp2p
    xcrun libtool -static -o "$b/libFastPeerCore.a" "$b"/libfastp2p*.a \
        "$dep"/lib/lib{curl,json-c,ngtcp2,ngtcp2_crypto_ossl,ssl,crypto}.a
    sdkroot=$(xcrun --sdk "$sdk" --show-sdk-path)
    # A static archive alone does not catch missing or extension-unavailable APIs.
    xcrun --sdk "$sdk" clang -target "$target" -isysroot "$sdkroot" -fapplication-extension \
        -Ifastwire/include fastwire/tests/test_ip_sdk.c "$b/libFastPeerCore.a" -framework Security \
        -framework CoreFoundation -framework SystemConfiguration -o "$b/link-check"
    xcrun --sdk "$sdk" swiftc -module-cache-path "$d/modules" -sdk "$sdkroot" -target "$target" -application-extension \
        -emit-library -module-name FastPeerAdapter -I "$d/headers" ios/*.swift \
        "$b/libFastPeerCore.a" -framework Security -framework CoreFoundation \
        -framework SystemConfiguration -o "$b/libAdapterCheck.dylib"
    args+=(-library "$b/libFastPeerCore.a" -headers "$d/headers")
done
stage=$(mktemp -d "$d/xc.XXXXXX")
name=FastPeerCore.xcframework
xcodebuild -create-xcframework "${args[@]}" -output "$stage/$name"
if [[ -d "$d/$name" ]]; then mv "$d/$name" "$stage/previous.xcframework"; fi
mv "$stage/$name" "$d/$name"
echo "Built $d/$name"
