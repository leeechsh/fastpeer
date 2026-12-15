#!/usr/bin/env python3
"""Package a built interface and core into one release archive. No network access.

  macos-*    fastpeer-VERSION-macos-ARCH.zip      FastPeer.app (tray + core), ad-hoc signed
  linux-*    fastpeer-VERSION-linux-ARCH.tar.gz   fastp2p (static core) + fastpeer
  windows-*  fastpeer-VERSION-windows-ARCH.zip    fastpeer.exe (tray) + fastp2p.exe
"""
import argparse
import os
from pathlib import Path
import plistlib
import shutil
import subprocess
import tarfile
import tempfile
import zipfile

UI = Path(__file__).resolve().parents[1]
VERSION = (UI / 'VERSION').read_text().strip()
PREFIX = f'fastpeer-{VERSION}-'
TARGETS = {
    'macos-arm64': ('darwin', 'arm64'), 'macos-x86_64': ('darwin', 'amd64'),
    'linux-x86_64': ('linux', 'amd64'), 'linux-aarch64': ('linux', 'arm64'),
    'windows-x86_64': ('windows', 'amd64'),
}


def archive_name(target):
    return PREFIX + target + ('.tar.gz' if target.startswith('linux') else '.zip')


def licenses(dest, goos, goarch, tags):
    dest.mkdir()
    shutil.copy2(UI.parent / 'LICENSE', dest / 'fastp2p-LICENSE')
    env = dict(os.environ, GOOS=goos, GOARCH=goarch, CGO_ENABLED='0')
    modules = subprocess.check_output(['go', 'list', '-mod=readonly', '-tags=' + tags, '-deps', '-f',
                                       '{{with .Module}}{{.Path}} {{.Dir}}{{end}}', '.'], cwd=UI, env=env, text=True)
    goroot = subprocess.check_output(['go', 'env', 'GOROOT'], cwd=UI, env=env, text=True).strip()
    shutil.copy2(Path(goroot) / 'LICENSE', dest / 'Go-LICENSE')
    for line in sorted(set(modules.splitlines())):
        if not line:
            continue
        mod, source = line.split(' ', 1)
        if Path(source) == UI:
            continue
        for f in Path(source).iterdir():
            if f.is_file() and f.name.upper().startswith(('LICENSE', 'NOTICE', 'COPYING')):
                shutil.copy2(f, dest / (mod.replace('/', '-') + '-' + f.name))


def zip_tree(root, out):
    with zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED) as z:
        for path in sorted(root.rglob('*')):
            if path.is_file():
                info = zipfile.ZipInfo(str(path.relative_to(root.parent)), (2026, 1, 1, 0, 0, 0))
                info.external_attr = (0o755 if os.access(path, os.X_OK) else 0o644) << 16
                info.compress_type = zipfile.ZIP_DEFLATED
                z.writestr(info, path.read_bytes())


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('--target', choices=sorted(TARGETS), required=True)
    p.add_argument('--ui', type=Path, required=True, help='built interface program')
    p.add_argument('--core', type=Path, required=True, help='built core program')
    p.add_argument('--out', type=Path, required=True)
    args = p.parse_args()
    for artifact in (args.ui, args.core):
        if artifact.stat().st_size < 4096:
            raise ValueError(f'empty or incomplete binary: {artifact}')
    goos, goarch = TARGETS[args.target]
    name = PREFIX + args.target
    args.out.mkdir(parents=True, exist_ok=True)
    out = args.out / archive_name(args.target)
    with tempfile.TemporaryDirectory() as d:
        root = Path(d) / name
        root.mkdir()
        if goos == 'darwin':
            app = root / 'FastPeer.app'
            bins = app / 'Contents' / 'MacOS'
            bins.mkdir(parents=True)
            shutil.copy2(args.ui, bins / 'fastpeer')
            # The interface installs the system service from the core it ships with.
            shutil.copy2(args.core, bins / 'fastp2p')
            for b in bins.iterdir():
                b.chmod(0o755)
            resources = app / 'Contents' / 'Resources'
            resources.mkdir()
            shutil.copy2(UI / 'assets' / 'AppIcon.icns', resources / 'AppIcon.icns')
            (app / 'Contents' / 'Info.plist').write_bytes(plistlib.dumps(dict(
                CFBundleIdentifier='top.fastpeer.control', CFBundleDisplayName='FastPeer', CFBundleName='FastPeer',
                CFBundleExecutable='fastpeer', CFBundleIconFile='AppIcon', CFBundlePackageType='APPL',
                CFBundleShortVersionString=VERSION, CFBundleVersion=VERSION,
                LSMinimumSystemVersion='13.0', LSUIElement=True, NSHighResolutionCapable=True)))
            if subprocess.run(['codesign', '--verify', bins / 'fastp2p'], stderr=subprocess.DEVNULL).returncode:
                subprocess.run(['codesign', '--force', '--sign', '-', bins / 'fastp2p'], check=True)
            subprocess.run(['codesign', '--force', '--sign', '-', app], check=True)
            subprocess.run(['codesign', '--verify', '--strict', '--deep', app], check=True)
            tags = 'nsgo_release'
        elif goos == 'linux':
            shutil.copy2(args.ui, root / 'fastpeer')
            shutil.copy2(args.core, root / 'fastp2p')
            (root / 'fastpeer').chmod(0o755)
            (root / 'fastp2p').chmod(0o755)
            tags = 'nsgo_release,nsgotui'
        else:
            shutil.copy2(args.ui, root / 'fastpeer.exe')
            shutil.copy2(args.core, root / 'fastp2p.exe')
            tags = 'nsgo_release'
        shutil.copy2(UI / 'README.md', root / 'README.md')
        licenses(root / 'licenses', goos, goarch, tags)
        # A privileged install must leave the signed app traversable by the
        # desktop user, even when the build runner has a private umask.
        if goos in ('darwin', 'linux'):
            for path in [root, *root.rglob('*')]:
                if path.is_symlink():
                    continue
                path.chmod(0o755 if path.is_dir() or path.stat().st_mode & 0o100 else 0o644)
        out.unlink(missing_ok=True)
        if goos == 'darwin':
            # ditto keeps the code signature intact; zipfile would drop symlinks and xattrs.
            subprocess.run(['ditto', '--norsrc', '--noextattr', '-c', '-k', '--keepParent', root, out], check=True)
        elif goos == 'linux':
            with tarfile.open(out, 'w:gz') as tar:
                tar.add(root, arcname=name)
        else:
            zip_tree(root, out)
    print(out)


if __name__ == '__main__':
    main()
