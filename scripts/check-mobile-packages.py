#!/usr/bin/env python3
"""Check architecture, app/extension isolation and mobile-only native code."""
import argparse
from pathlib import Path
import plistlib
from zipfile import ZipFile


def check(ok, detail):
    if not ok:
        raise SystemExit(detail)


def check_core(data):
    for helper in [b"socketfilterfw", b"/system/bin/su", b"/system/xbin/su", b"/sbin/pfctl"]:
        check(helper not in data, "unexpected privileged helper in mobile core")
    check(b"volatileRoutes" in data, "missing session-scoped route support")


def android(package):
    prefix = "base/" if package.suffix == ".aab" else ""
    with ZipFile(package) as archive:
        check(archive.testzip() is None, "corrupt Android package")
        for abi in ["arm64-v8a", "x86_64"]:
            folder = prefix + "lib/" + abi + "/"
            names = {p[len(folder):] for p in archive.namelist() if p.startswith(folder)}
            check(names == {"libnsgo.so", "libfastp2p.so", "libfastp2p_jni.so"}, abi + ": unexpected native libraries")
            check_core(archive.read(folder + "libfastp2p.so"))
    print("PASS", package.name)


def ios(app):
    ext = app / "PlugIns" / "PacketTunnel.appex"
    main, tunnel = [plistlib.loads((p / "Info.plist").read_bytes()) for p in (app, ext)]
    check(tunnel["CFBundleIdentifier"] == main["CFBundleIdentifier"] + ".PacketTunnel", "provider ID mismatch")
    check(main["FastPeerKeychainGroup"] == tunnel["FastPeerKeychainGroup"], "keychain group mismatch")
    check(main["CFBundleVersion"] == tunnel["CFBundleVersion"], "bundle version mismatch")
    entry = tunnel["NSExtension"]
    check(entry["NSExtensionPointIdentifier"] == "com.apple.networkextension.packet-tunnel"
          and entry["NSExtensionPrincipalClass"] == "PacketTunnel.PacketTunnelProvider", "wrong extension entry point")
    host = (app / main["CFBundleExecutable"]).read_bytes()
    worker = (ext / tunnel["CFBundleExecutable"]).read_bytes()
    check(b"runtime.main" in host and b"runtime.main" not in worker, "Go runtime belongs in the UI process")
    check(b"volatileRoutes" not in host, "network core linked into the UI process")
    check_core(worker)
    print("PASS", app.parent.name, app.name, "with embedded PacketTunnel")


parser = argparse.ArgumentParser()
parser.add_argument("packages", nargs="+", type=Path)
for package in parser.parse_args().packages:
    if package.suffix == ".app":
        ios(package)
    elif package.suffix in (".apk", ".aab"):
        android(package)
    else:
        parser.error("expected .app, .apk or .aab")
