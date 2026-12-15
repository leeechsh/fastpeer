#!/usr/bin/env python3
"""Package allowlisted CI artifacts and publish a complete GitHub Release.

Use a draft until every asset uploads. No third-party publishing action or PAT is
needed in Actions: the release job receives contents:write for GITHUB_TOKEN.
"""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import zipfile

def digest(path):
    with path.open('rb') as stream:
        sha = hashlib.sha256()
        for chunk in iter(lambda: stream.read(1 << 20), b''):
            sha.update(chunk)
        return sha.hexdigest()

CLIENT_MUSL_ARCHES = ('x86_64', 'aarch64')
CLIENT_SOURCE_PATHS = (
    'common', 'core', 'src', 'include', 'cmake', 'platform', 'deps.lock.json', 'CMakeLists.txt', 'ui',
    'scripts/install.sh.in', 'scripts/install.ps1.in', 'scripts/render_installer.py', 'scripts/publish-release.py',
)
UI_VERSION = (Path(__file__).resolve().parents[1] / 'ui' / 'VERSION').read_text().strip()
GUI_PREFIX = f'fastpeer-{UI_VERSION}-'
GUI_TARGETS = ('macos-arm64', 'macos-x86_64', *(f'linux-{arch}' for arch in CLIENT_MUSL_ARCHES), 'windows-x86_64')


def gui_archive(target):
    return GUI_PREFIX + target + ('.tar.gz' if target.startswith('linux-') else '.zip')


# The core inside each interface package is also published on its own under the
# name the client's self-updater and the gateway already use.
def core_asset(target):
    top = GUI_PREFIX + target + '/'
    if target.startswith('macos-'):
        return top + 'FastPeer.app/Contents/MacOS/fastp2p', 'fastp2p-' + target
    if target.startswith('linux-'):
        return top + 'fastp2p', 'fastp2p-linux-static-' + target.removeprefix('linux-')
    return top + 'fastp2p.exe', 'fastp2p-' + target + '.exe'


KINDS = {
    'client': ('fastp2p-client', 'CMakeLists.txt', [gui_archive(t) for t in GUI_TARGETS])
}

LIMIT = 128 << 20


def update_binary(archive, output):
    # Never unpack archive paths on the runner or on a privileged client.
    target = archive.name.removeprefix(GUI_PREFIX).removesuffix('.tar.gz').removesuffix('.zip')
    member, name = core_asset(target)
    binary = output / name
    if archive.name.endswith('.tar.gz'):
        with tarfile.open(archive, 'r:gz') as package:
            matches = [m for m in package if m.name == member]
            if len(matches) != 1 or not matches[0].isfile() or not 0 < matches[0].size <= LIMIT:
                raise RuntimeError('Missing or invalid update binary in ' + archive.name)
            with package.extractfile(matches[0]) as src, binary.open('wb') as dst:
                shutil.copyfileobj(src, dst)
    else:
        with zipfile.ZipFile(archive) as package:
            matches = [i for i in package.infolist() if i.filename == member]
            # Symbolic links in a zip carry the S_IFLNK bit in the external attributes.
            if (len(matches) != 1 or matches[0].is_dir() or (matches[0].external_attr >> 16) & 0o170000 == 0o120000
                    or not 0 < matches[0].file_size <= LIMIT):
                raise RuntimeError('Missing or invalid update binary in ' + archive.name)
            with package.open(matches[0]) as src, binary.open('wb') as dst:
                shutil.copyfileobj(src, dst)
    return binary


def prepare(kind, incoming, output):
    output.mkdir(parents=True, exist_ok=True)
    result = []
    for name in KINDS[kind][2]:
        matches = [p for p in incoming.rglob(name) if p.is_file()]
        if len(matches) != 1 or matches[0].is_symlink() or matches[0].stat().st_size == 0:
            raise RuntimeError('Expected exactly one nonempty CI artifact: ' + name)
        target = output/name
        shutil.copyfile(matches[0], target)
        result.append(target)
        result.append(update_binary(target, output))
    checksum = output/'SHA256SUMS.txt'
    with checksum.open('w', encoding='utf-8', newline='\n') as stream:
        for path in sorted(result):
            stream.write(digest(path) + '  ' + path.name + '\n')
    return result + [checksum]

# The public key is compiled into both consumers. Refuse to publish a release
# that they cannot verify, including when the Actions secret is misconfigured.
PUBLIC_KEY = Path(__file__).resolve().parents[1] / 'ui/internal/manifest/release.pub'


def signed_index(tag, files, key_pem, public_key=PUBLIC_KEY, openssl='openssl'):
    if not key_pem:
        raise RuntimeError('Missing FASTPEER_RELEASE_SIGNING_KEY')
    if not re.fullmatch(r'fastpeer-v(?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){2}', tag):
        raise RuntimeError('Invalid stable FastPeer version')
    expected = {name for target in GUI_TARGETS for name in (gui_archive(target), core_asset(target)[1])}
    if len(files) != len(expected) or {p.name for p in files} != expected:
        raise RuntimeError('Incomplete release for signing')
    if any(not 0 < p.stat().st_size <= LIMIT for p in files):
        raise RuntimeError('Invalid release asset size')
    assets = [dict(name=p.name, size=p.stat().st_size, digest='sha256:' + digest(p)) for p in files]
    payload = json.dumps(dict(schema=1, repository='leeechsh/fastpeer', tag=tag,
                              assets=assets),
                         sort_keys=True, separators=(',', ':')).encode()
    with tempfile.TemporaryDirectory() as tmp:
        key = Path(tmp) / 'signing.pem'
        with key.open('xb') as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(key_pem.encode())
        derived = subprocess.check_output([openssl, 'pkey', '-in', key, '-pubout'])
        if derived.strip() != public_key.read_bytes().strip():
            raise RuntimeError('Signing key does not match the embedded FastPeer public key')
        message = Path(tmp) / 'payload'
        message.write_bytes(payload)
        signature = subprocess.check_output([openssl, 'pkeyutl', '-sign', '-rawin',
                                             '-inkey', key, '-in', message])
    return json.dumps(dict(payload=base64.b64encode(payload).decode(),
                           signature=base64.b64encode(signature).decode())) + '\n'


class GitHub:
    def __init__(self, repository, token):
        self.repository, self.token = repository, token
    def request(self, path, data=None, method='GET', content_type='application/json'):
        url = path if path.startswith('https://uploads.github.com/') else 'https://api.github.com/repos/' + self.repository + path
        if not (url.startswith('https://api.github.com/repos/' + self.repository + '/') or
                url.startswith('https://uploads.github.com/repos/' + self.repository + '/')):
            raise RuntimeError('Unexpected GitHub API endpoint')
        if data is not None and not isinstance(data, bytes): data = json.dumps(data).encode()
        request = urllib.request.Request(url, data=data, method=method, headers={
            'Authorization': 'Bearer ' + self.token, 'Accept': 'application/vnd.github+json',
            'Content-Type': content_type, 'User-Agent': 'FastP2P-release-builder'})
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *args, **kwargs): return None
        try:
            with urllib.request.build_opener(NoRedirect).open(request, timeout=180) as response:
                content = response.read()
                return json.loads(content) if content else None
        except urllib.error.HTTPError as error:
            # GitHub explains permission and rate-limit refusals in the body; without
            # it a 403 in CI is indistinguishable from a dozen other causes.
            try:
                detail = error.read().decode('utf-8', 'replace')[:500]
            except Exception:
                detail = '(no body)'
            raise urllib.error.HTTPError(
                error.url, error.code,
                '%s %s -> %s: %s' % (method, path, error.reason, detail),
                error.headers, None) from None

def release_notes(tag):
    if tag != 'fastpeer-v' + UI_VERSION:
        return ''
    path = Path(__file__).resolve().parents[1] / 'ui' / 'releases' / (UI_VERSION + '.md')
    return path.read_text(encoding='utf-8').strip() if path.is_file() else ''


def publish(kind, files, repository, sha, ref, ref_type, run_id, token, explicit_tag=None):
    if not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+', repository) or not re.fullmatch(r'[0-9a-f]{40}',sha) or not run_id.isdigit():
        raise RuntimeError('Invalid release provenance')
    prefix, cmake, _ = KINDS[kind]
    source = subprocess.check_output(['git', 'show', sha + ':' + cmake], text=True)
    version = re.search(r'project\([^\n]+\bVERSION\s+(\d+\.\d+\.\d+)', source).group(1)
    stable = ref_type == 'tag' or explicit_tag is not None
    tag = explicit_tag or (ref if stable else prefix + '-dev-' + run_id + '-' + sha[:7])
    # A FastPeer tag names ui/VERSION at the tagged commit, so every release
    # bumps it. The old cslee tags name the core's project version.
    ui_version = subprocess.check_output(['git', 'show', sha + ':ui/VERSION'], text=True).strip()
    if stable and tag != 'fastpeer-v' + ui_version and not re.fullmatch(re.escape(prefix + '-v' + version) + r'-cslee\.[1-9][0-9]*', tag):
        raise RuntimeError('Release tag must be fastpeer-v<ui/VERSION> or match the compiled project version')
    if not re.fullmatch(r'[a-z0-9][a-zA-Z0-9._-]{0,100}', tag):
        raise RuntimeError('Invalid release tag')
    if not stable and ref != 'main':
        raise RuntimeError('Development releases are restricted to main')
    api = GitHub(repository, token)
    if stable:
        tag_sha = subprocess.check_output(['git', 'rev-parse', tag + '^{commit}'], text=True).strip()
        if subprocess.run(['git','diff','--quiet',sha,tag_sha,'--',*CLIENT_SOURCE_PATHS]).returncode:
            raise RuntimeError('Tag runtime source differs from the tested build')
    arches = '、'.join(CLIENT_MUSL_ARCHES)
    notes = (f'界面版安装包：macOS arm64、x86_64 的 FastPeer.app（托盘），Windows x86_64 托盘，'
             f'Linux {arches} 终端界面。每个包都附带配套 FastP2P 后台程序。'
             '`fastp2p-macos-*`、`fastp2p-linux-static-*` 和 `fastp2p-windows-x86_64.exe` 是包里的后台程序，'
             '供网关推送自动更新，手动安装请用安装脚本。')

    if stable and (changes := release_notes(tag)):
        notes = changes + '\n\n' + notes
    body = notes + '\n\n构建提交：`' + sha + '`\n\n[GitHub 构建与测试](https://github.com/' + repository + '/actions/runs/' + run_id + ')\n\n下载后使用 `SHA256SUMS.txt` 校验。专用客户端包含网关地址和公开 CA；账号、接入 Token 和私钥不在发行包中。'
    if stable:
        download = 'https://github.com/' + repository + '/releases/download/' + tag
        body += ('\n\n**升级提示**  从 0.1.2 或更早版本迁移时，请先用下方完整安装脚本覆盖安装一次。'
                 '已使用自建网关的设备可为 Windows 命令加 `-NoPrompt`，macOS 和 Linux 改用 `bash -s -- --no-prompt`，保留现有配置与身份。'
                 '旧客户端通过网关升级只会替换核心。完整安装后可从托盘或终端检查更新，核心和界面同步替换，启动检查失败时自动尝试恢复上一版。')
        body += ('\n\nmacOS / Linux 安装（在终端询问 Token，可留空稍后设置）\n\n```bash\ncurl -fsSL ' + download +
                 '/install.sh | bash\n```\n\nWindows 安装（以管理员身份打开 PowerShell）\n\n```powershell\n'
                 "& ([scriptblock]::Create((irm '" + download + "/install.ps1')))\n```")
    metadata = {'tag_name': tag, 'target_commitish': sha,
                'name': 'FastPeer ' + UI_VERSION + ('' if stable else ' · development ' + run_id),
                'body': body, 'draft': True, 'prerelease': not stable}
    try:
        release = api.request('/releases/tags/' + urllib.parse.quote(tag, safe=''))
    except urllib.error.HTTPError as error:
        if error.code != 404: raise
        try:
            release = api.request('/releases', metadata, method='POST')
        except urllib.error.HTTPError as error:
            # The workflow token is refused here for some tag refs even though it
            # carries contents:write, while the same token through gh is accepted.
            # Fall back to the CLI so a release does not depend on which one wins.
            if error.code != 403: raise
            print('Create via API refused, retrying through gh:', error)
            created = subprocess.run(
                ['gh', 'release', 'create', tag, '--draft', '--title', metadata['name'],
                 '--target', metadata['target_commitish'], '--notes-file', '-'],
                input=metadata['body'], text=True, env=dict(os.environ, GH_TOKEN=token))
            if created.returncode: raise
            release = api.request('/releases/tags/' + urllib.parse.quote(tag, safe=''))
    existing = {a['name']: a for a in release['assets']}
    if not release['draft']:
        # Published assets are immutable to this script. A rerun may only verify.
        if set(existing) != {p.name for p in files}: raise RuntimeError('Published release asset set differs; refusing replacement')
        if any(a.get('state') != 'uploaded' or not a.get('size') for a in existing.values()):
            raise RuntimeError('Published release has incomplete assets')
        print('Release already complete:', release['html_url']); return
    upload = release['upload_url'].split('{', 1)[0]
    for file in files:
        if file.name in existing:
            asset = existing[file.name]
            file_digest = 'sha256:' + digest(file)
            if asset.get('digest') == file_digest: continue
            api.request('/releases/assets/' + str(asset['id']), method='DELETE')
        try:
            uploaded = api.request(upload + '?name=' + urllib.parse.quote(file.name, safe=''), file.read_bytes(),
                        method='POST', content_type='application/octet-stream')
        except urllib.error.HTTPError as error:
            if error.code != 403: raise
            print('Upload via API refused, retrying through gh:', file.name)
            sent = subprocess.run(['gh', 'release', 'upload', tag, str(file), '--clobber'],
                                  env=dict(os.environ, GH_TOKEN=token))
            if sent.returncode: raise
            uploaded = next((a for a in api.request('/releases/' + str(release['id']))['assets']
                             if a['name'] == file.name), None)
            if not uploaded: raise RuntimeError('gh did not upload ' + file.name)
        if uploaded.get('size') != file.stat().st_size or uploaded.get('digest') != 'sha256:' + digest(file):
            raise RuntimeError('GitHub asset checksum verification failed: ' + file.name)
        print('Uploaded:', file.name)
    # GitHub has one "Latest" badge per repository and it belongs to the newest
    # client. The gateway is a server component: publishing it must never take the
    # badge away from the client release that users download.
    newest = kind == 'client' and tag.startswith('fastpeer-v')
    release = api.request('/releases/' + str(release['id']),
                          {'draft': False, 'prerelease': not stable,
                           'make_latest': 'true' if stable and newest else 'false'},
                          method='PATCH')
    print('Published:', release['html_url'])
    if not stable:
        prune_development_releases(api, prefix + '-dev-', keep=2)

def prune_development_releases(api, prefix, keep):
    """Drop older development builds so CI output does not accumulate."""
    try:
        releases = api.request('/releases?per_page=100')
    except urllib.error.HTTPError as error:
        print('Skipped development cleanup:', error.code)
        return
    matching = [r for r in releases if r['tag_name'].startswith(prefix)]
    for release in sorted(matching, key=lambda r: r['created_at'], reverse=True)[keep:]:
        try:
            api.request('/releases/' + str(release['id']), method='DELETE')
            print('Removed old development release:', release['tag_name'])
        except urllib.error.HTTPError as error:
            print('Could not remove', release['tag_name'], error.code)

def main():
    p = argparse.ArgumentParser()
    p.add_argument('--kind', choices=KINDS, required=True)
    p.add_argument('--input', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    p.add_argument('--prepare-only', action='store_true')
    p.add_argument('--tag')
    args = p.parse_args()
    signing_key = os.environ.pop("FASTPEER_RELEASE_SIGNING_KEY", None)
    files = prepare(args.kind, args.input, args.output)
    tag = args.tag or (os.environ.get('GITHUB_REF_NAME') if os.environ.get('GITHUB_REF_TYPE') == 'tag' else None)
    if tag:
        from render_installer import render
        for asset in files:
            if asset.suffix in ('', '.exe') and (tag.encode('ascii') + bytes([0])) not in asset.read_bytes():
                raise RuntimeError('Release tag missing in ' + asset.name)
        manifest = files[-1]
        shell, powershell = render(tag, manifest.read_text())
        installers = [args.output / 'install.sh', args.output / 'install.ps1']
        installers[0].write_text(shell, encoding='utf-8')
        installers[1].write_text(powershell, encoding='ascii')  # see install.ps1.in
        subprocess.run(['bash', '-n', str(installers[0])], check=True)
        # Stable attachment names for the public installer mirror.
        for script in list(installers):
            mirror = script.with_stem('install-mirror')
            mirror.write_bytes(script.read_bytes())
            installers.append(mirror)
        if tag.startswith('fastpeer-v'):
            if tag != 'fastpeer-v' + UI_VERSION:
                raise RuntimeError('Tag does not match ui/VERSION')
            index = args.output / 'update.json'
            index.write_text(signed_index(tag, files[:-1], signing_key), encoding='ascii')
            installers.append(index)
        with manifest.open('a', encoding='utf-8') as stream:
            for installer in installers:
                stream.write(digest(installer) + '  ' + installer.name + '\n')
        files[-1:-1] = installers
    if not args.prepare_only:
        publish(args.kind, files, os.environ['GITHUB_REPOSITORY'], os.environ['GITHUB_SHA'],
                os.environ['GITHUB_REF_NAME'], os.environ['GITHUB_REF_TYPE'], os.environ['GITHUB_RUN_ID'],
                os.environ['GITHUB_TOKEN'], args.tag)
if __name__ == '__main__': main()
