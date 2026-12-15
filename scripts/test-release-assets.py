"""Check the exact GitHub assets consumed by installers and the client without publishing."""
import base64
import hashlib
import json
import io
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile

PUBLISH = Path(__file__).with_name('publish-release.py')
UI_VERSION = (Path(__file__).resolve().parents[1] / 'ui' / 'VERSION').read_text().strip()
PACKAGE = runpy.run_path(str(PUBLISH))
TAG = 'fastp2p-client-v2.0.204-cslee.10'


def make_package(path, members):
    if path.name.endswith('.tar.gz'):
        with tarfile.open(path, 'w:gz') as archive:
            for name, data in members.items():
                info = tarfile.TarInfo(name)
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))
    else:
        with zipfile.ZipFile(path, 'w') as archive:
            for name, data in members.items():
                archive.writestr(name, data)


class ReleaseAssets(unittest.TestCase):
    def test_notes_match_release_only(self):
        get_notes = PACKAGE['release_notes']
        self.assertEqual(get_notes('fastpeer-dev-1'), '')
        self.assertEqual(get_notes('fastpeer-v' + UI_VERSION + '-rc1'), '')
        path = PUBLISH.parent.parent / 'ui' / 'releases' / (UI_VERSION + '.md')
        self.assertEqual(get_notes('fastpeer-v' + UI_VERSION),
                         path.read_text(encoding='utf-8').strip() if path.is_file() else '')

    def test_packages_and_update_binaries(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src, dst = root/'ci', root/'release'
            src.mkdir()
            expected = {}
            names = PACKAGE['KINDS']['client'][2]
            self.assertEqual(sorted(names), sorted([
                f'fastpeer-{UI_VERSION}-macos-arm64.zip', f'fastpeer-{UI_VERSION}-macos-x86_64.zip',
                f'fastpeer-{UI_VERSION}-linux-x86_64.tar.gz', f'fastpeer-{UI_VERSION}-linux-aarch64.tar.gz',
                f'fastpeer-{UI_VERSION}-windows-x86_64.zip']))
            for target in PACKAGE['GUI_TARGETS']:
                member, asset = PACKAGE['core_asset'](target)
                data = asset.encode() + TAG.encode() + b'\0'
                expected[asset] = data
                make_package(src/PACKAGE['gui_archive'](target), {member: data, member + '-ui': b'interface'})
            args = [sys.executable, str(PUBLISH), '--kind', 'client', '--input', str(src),
                    '--output', str(dst), '--prepare-only', '--tag', TAG]
            subprocess.run(args, check=True, env={k: v for k, v in os.environ.items() if k != 'GITHUB_TOKEN'})
            manifest = (dst/'SHA256SUMS.txt').read_text()
            # The names the client self-updater and the gateway look for.
            self.assertEqual(sorted(expected), sorted([
                'fastp2p-macos-arm64', 'fastp2p-macos-x86_64', 'fastp2p-linux-static-x86_64',
                'fastp2p-linux-static-aarch64', 'fastp2p-windows-x86_64.exe']))
            for name, data in expected.items():
                self.assertEqual((dst/name).read_bytes(), data)
                self.assertIn(hashlib.sha256(data).hexdigest() + '  ' + name + '\n', manifest)
            for ext in ('sh', 'ps1'):
                self.assertEqual((dst/f'install.{ext}').read_bytes(), (dst/f'install-mirror.{ext}').read_bytes())
            for name in names + ['install.sh', 'install.ps1', 'install-mirror.sh', 'install-mirror.ps1']:
                self.assertIn('  ' + name + '\n', manifest)
            self.assertIn(TAG, (dst/'install.sh').read_text())
            (dst/'install.ps1').read_text(encoding='ascii')
            make_package(src/f'fastpeer-{UI_VERSION}-windows-x86_64.zip',
                         {f'fastpeer-{UI_VERSION}-windows-x86_64/fastp2p.exe': b'wrong build'})
            bad = subprocess.run(args, capture_output=True)
            self.assertNotEqual(bad.returncode, 0)
            self.assertIn(b'Release tag missing', bad.stderr)

    def test_signed_release_index(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            openssl = os.environ.get('OPENSSL_EXE', 'openssl')
            key = subprocess.check_output([openssl, 'genpkey', '-algorithm', 'ED25519'])
            pub = root / 'test.pub'
            pub.write_bytes(subprocess.check_output([openssl, 'pkey', '-pubout'], input=key))
            tag = 'fastpeer-v' + UI_VERSION
            files = []
            for target in PACKAGE['GUI_TARGETS']:
                for name in (PACKAGE['gui_archive'](target), PACKAGE['core_asset'](target)[1]):
                    path = root / name
                    path.write_bytes(name.encode())
                    files.append(path)
            sign = PACKAGE['signed_index']
            with self.assertRaisesRegex(RuntimeError, 'Missing'):
                sign(tag, files, None, pub, openssl)
            with self.assertRaisesRegex(RuntimeError, 'match'):
                sign(tag, files, key.decode(), PACKAGE['PUBLIC_KEY'], openssl)
            env = json.loads(sign(tag, files, key.decode(), pub, openssl))
            payload = root / 'payload'
            sig = root / 'signature'
            payload.write_bytes(base64.b64decode(env['payload']))
            sig.write_bytes(base64.b64decode(env['signature']))
            subprocess.run([openssl, 'pkeyutl', '-verify', '-pubin', '-inkey', pub, '-rawin',
                            '-in', payload, '-sigfile', sig], check=True, stdout=subprocess.DEVNULL)
            index = json.loads(payload.read_bytes())
            self.assertEqual(index['tag'], tag)
            self.assertEqual(index['assets'], [dict(name=p.name, size=p.stat().st_size,
                             digest='sha256:' + hashlib.sha256(p.read_bytes()).hexdigest()) for p in files])

    def test_reject_links_and_missing_cores(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            archive = out/f'fastpeer-{UI_VERSION}-linux-x86_64.tar.gz'
            with tarfile.open(archive, 'w:gz') as package:
                member = tarfile.TarInfo(f'fastpeer-{UI_VERSION}-linux-x86_64/fastp2p')
                member.type = tarfile.SYMTYPE
                member.linkname = '../invalid'
                package.addfile(member)
            with self.assertRaises(RuntimeError):
                PACKAGE['update_binary'](archive, out)
            archive = out/f'fastpeer-{UI_VERSION}-macos-arm64.zip'
            with zipfile.ZipFile(archive, 'w') as package:
                info = zipfile.ZipInfo(f'fastpeer-{UI_VERSION}-macos-arm64/FastPeer.app/Contents/MacOS/fastp2p')
                info.external_attr = 0o120777 << 16
                package.writestr(info, '../../etc/passwd')
            with self.assertRaises(RuntimeError):
                PACKAGE['update_binary'](archive, out)
            make_package(out/f'fastpeer-{UI_VERSION}-windows-x86_64.zip', {'other.exe': b'x'})
            with self.assertRaises(RuntimeError):
                PACKAGE['update_binary'](out/f'fastpeer-{UI_VERSION}-windows-x86_64.zip', out)


if __name__ == '__main__':
    unittest.main()
