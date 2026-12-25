#!/usr/bin/env python3
"""Run the released installers with stand-in programs: no network, root or real service."""
import errno
import hashlib
import io
import os
from pathlib import Path
import pty
import secrets
import select
import subprocess
import sys
import tarfile
import tempfile
import termios
import time
import unittest
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from render_installer import render  # noqa: E402

TAG = 'fastp2p-client-v2.0.204-cslee.9'
UI_VERSION = (Path(__file__).resolve().parents[1] / 'ui' / 'VERSION').read_text().strip()
BASE = 'https://github.com/leeechsh/fastpeer/releases/download/' + TAG
TARGETS = ['macos-arm64', 'macos-x86_64', 'linux-x86_64', 'linux-aarch64', 'windows-x86_64']
CORE = '''#!/bin/sh
echo "core $*" >>"$FIXTURE/log"
case "$1" in
  --version) echo 'fastp2p 2.0.204 ABI 1' ;;
  --release-tag) echo "${CORE_TAG:-development}" ;;
  --control-abi) echo "${CONTROL_ABI:-1}" ;;
  --check-sdwan) exit "${TUN_ERROR:-0}" ;;
  control) exec python3 -c 'import socket, signal, sys
s = socket.socket(socket.AF_UNIX)
s.bind(sys.argv[1])
s.listen()
signal.pause()' "$5" ;;
  run) test -s "$3" ;;
  setup-service) touch "$FIXTURE/service"; mkdir -p "$FASTP2P_TEST_ROOT/usr/local/fastpeer"
                 cp "$0" "$FASTP2P_TEST_ROOT/usr/local/fastpeer/fastp2p" ;;
  uninstall) rm -f "$FIXTURE/service" "$FASTP2P_TEST_ROOT/usr/local/fastpeer/fastp2p" ;;
  *) exit 3 ;;
esac
'''
UI = '''#!/bin/sh
echo "ui $*" >>"$FIXTURE/log"
case "$1" in
  --user-abi) echo 1 ;;
  --user-setup|start|stop) exit 0 ;;
  status)
    if [ -n "${FASTP2P_UI_SOCKET:-}" ]; then test -S "$FASTP2P_UI_SOCKET"; exit $?; fi
    [ -e "$FIXTURE/service" ] || exit 1
    if [ -f "$FIXTURE/no-tun" ]; then echo '接入模式 · 无 TUN'; else echo '接入模式 · TUN（系统网卡）'; fi
    if [ -e "$FIXTURE/current" ]; then echo "网关：$(cat "$FIXTURE/current")"
    else echo '配置：尚未登录，运行 sudo fastpeer login'; fi ;;
  disconnect) ;;
  mode)
    [ "${MODE_ERROR:-0}" = 0 ] || exit 1
    if [ "$2" = no-tun ]; then touch "$FIXTURE/no-tun"; else rm -f "$FIXTURE/no-tun"; fi ;;
  configure)
    IFS= read -r token || token=''
    if [ -n "${FASTP2P_UI_SOCKET:-}" ]; then
      [ -n "$token" ] || exit 1
      echo configured >pending
      exit 0
    fi
    if [ -n "$token" ]; then echo "$token" >"$FIXTURE/token"
    else [ -e "$FIXTURE/saved-$3" ] || exit 1; fi
    case "$3" in *:*) echo "$3" ;; *) echo "$3:27183" ;; esac >"$FIXTURE/current" ;;
  connect) echo 'online' ;;
  login)
    printf 'code> '
    IFS= read -r code || code=''
    [ "$code" = good ] || exit 1
    p=$HOME/.local/share/fastpeer/standalone
    if [ -d "$p" ] && [ ! -e "$FIXTURE/service" ]; then echo configured >"$p/user.json"
    else echo account.example:27183 >"$FIXTURE/current"; fi ;;
  *) exit 3 ;;
esac
'''


def entry(name, data, mode=0o755):
    info = tarfile.TarInfo(name)
    info.size, info.mode = len(data), mode
    return info, io.BytesIO(data)


def build_packages(out):
    sums = ''
    for target in TARGETS:
        top = f'fastpeer-{UI_VERSION}-' + target
        if target.startswith('linux'):
            path = out / (top + '.tar.gz')
            with tarfile.open(path, 'w:gz') as tar:
                tar.addfile(*entry(top + '/fastp2p', CORE.encode()))
                tar.addfile(*entry(top + '/fastpeer', UI.encode()))
        else:
            path = out / (top + '.zip')
            with zipfile.ZipFile(path, 'w') as z:
                if target.startswith('macos'):
                    names = {top + '/FastPeer.app/Contents/MacOS/fastp2p': CORE,
                             top + '/FastPeer.app/Contents/MacOS/fastpeer': UI,
                             top + '/FastPeer.app/Contents/Info.plist': '<plist/>'}
                else:
                    names = {top + '/fastp2p.exe': 'MZ', top + '/fastpeer.exe': 'MZ'}
                for name, text in names.items():
                    info = zipfile.ZipInfo(name)
                    info.external_attr = 0o755 << 16
                    z.writestr(info, text)
        sums += hashlib.sha256(path.read_bytes()).hexdigest() + '  ' + path.name + '\n'
    return sums


class Installer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.pkgs = Path(cls.tmp.name)
        cls.sums = build_packages(cls.pkgs)
        cls.script, cls.ps1 = render(TAG, cls.sums)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.root = self.dir / 'root'
        self.root.mkdir()
        (self.root / 'run/systemd/system').mkdir(parents=True)
        self.bin = self.dir / 'bin'
        self.bin.mkdir()
        self.token = str(10**15 + secrets.randbelow(9 * 10**15))
        self.stub('uname', 'if [ "$1" = -s ]; then echo "${OS:-Linux}"; else echo "${CPU:-x86_64}"; fi')
        self.stub('sysctl', 'echo "${APPLE_ARM:-0}"')
        self.stub('systemctl', 'exit 0')
        self.stub('sudo', 'echo "sudo $*" >>"$FIXTURE/sudo"; [ "$1" = -v ] && exit 0\n'
                          '[ "$1" = -u ] && shift 2\nexec "$@"')
        self.stub('curl', f'while [ "$1" != -o ]; do shift; done\n'
                          f'case "$3" in {BASE}/*) ;; *) exit 22 ;; esac\n'
                          f'cp "{self.pkgs}/${{3##*/}}" "$2"')
        self.stub('getent', '[ -e "$FIXTURE/group" ]')
        self.stub('groupadd', 'touch "$FIXTURE/group"')
        self.stub('usermod', 'echo "$*" >>"$FIXTURE/usermod"')
        self.stub('id', 'case "$1" in -un) echo alice ;; -nG) echo alice staff ;; *) exit 1 ;; esac')
        self.stub('open', 'echo "open $*" >>"$FIXTURE/log"')
        self.stub('pkill', 'echo "pkill $*" >>"$FIXTURE/log"; exit 1')
        self.stub('chown', 'exit 0')

    def stub(self, name, body):
        path = self.bin / name
        path.write_text('#!/bin/sh\nset -eu\n' + body + '\n')
        path.chmod(0o755)

    def environment(self, **env):
        e = dict(os.environ, HOME=str(self.dir), FIXTURE=str(self.dir), FASTP2P_TEST_ROOT=str(self.root),
                 PATH=f'{self.bin}{os.pathsep}{os.environ["PATH"]}', **env)
        e.pop('FASTP2P_UI_SOCKET', None)
        return e

    def run_script(self, *args, **env):
        e = self.environment(**env)
        # start_new_session: no controlling terminal, as under curl | bash in CI.
        p = subprocess.run(['/bin/bash', '-s', '--', *args], input=self.script, env=e, text=True,
                           capture_output=True, timeout=60, start_new_session=True)
        self.assertNotIn(self.token, p.stdout + p.stderr)
        return p

    def interactive(self, replies, *args, prompt='接入码（Token）> ', hidden=True, **env):
        # As in curl | bash, stdin carries the installer while /dev/tty carries replies.
        script = self.dir / 'install.sh'
        script.write_text(self.script)
        e = self.environment(**env)
        pid, terminal = pty.fork()
        if not pid:
            try:
                os.execve('/bin/bash', ['bash', '-c', 'cat "$FIXTURE/install.sh" | /bin/bash -s -- "$@"',
                                        'installer', *args], e)
            finally:
                os._exit(127)
        output = bytearray()
        prompt = prompt.encode()
        deadline = time.monotonic() + 20
        answered = 0
        try:
            while time.monotonic() < deadline:
                if select.select([terminal], [], [], 0.1)[0]:
                    try:
                        data = os.read(terminal, 4096)
                    except OSError as exc:
                        if exc.errno != errno.EIO:
                            raise
                        data = b''
                    if not data:
                        break
                    output.extend(data)
                if output.count(prompt) > answered and not (hidden and termios.tcgetattr(terminal)[3] & termios.ECHO):
                    self.assertLess(answered, len(replies))
                    os.write(terminal, (replies[answered] + '\n').encode())
                    answered += 1
            else:
                self.fail('interactive installer timed out')
        finally:
            os.close(terminal)
            _, status = os.waitpid(pid, 0)
        self.assertEqual(status, 0, output.decode(errors='replace').replace(self.token, '<hidden>'))
        self.assertEqual(answered, len(replies))
        self.assertFalse(self.token.encode() in output)
        return output.decode()

    def read(self, name):
        path = self.dir / name
        return path.read_text() if path.exists() else ''

    def tui(self):
        return (self.root / 'usr/local/fastpeer/fastpeer').exists()

    def test_archive_mirror_and_corrupt_fallback(self):
        self.stub('curl', f'while [ "$1" != -o ]; do shift; done\n'
                  'echo "$3" >>"$FIXTURE/downloads"\n'
                  'case "$3" in https://gh.cslee.cc/*) if [ -f "$FIXTURE/corrupt" ]; then echo broken >"$2"; exit 0; fi ;; esac\n'
                  f'cp "{self.pkgs}/${{3##*/}}" "$2"')
        for corrupt in (False, True):
            if corrupt:
                (self.dir/'corrupt').touch()
            p = self.run_script('--dry-run')
            self.assertEqual(p.returncode, 0, p.stderr)
            urls = self.read('downloads').splitlines()
            self.assertEqual(len(urls), 2 if corrupt else 1)
            self.assertTrue(urls[0].startswith('https://gh.cslee.cc/'))
            if corrupt:
                self.assertEqual(urls[1], urls[0].replace('gh.cslee.cc','github.com'))
            (self.dir/'downloads').unlink()

    def test_container_prompt(self):
        out = self.interactive(['example.invalid', '123', '0' * 16, ' ' + self.token + ' '],
                               '--user', '--no-tun', '--server', 'vpn.example.test')
        for label in ('vpn.example.test', '不显示字符', '只能输入数字', '已输入 3 位',
                      '首位不能为 0', 'fastpeer status', 'fastpeer logs -f'):
            self.assertIn(label, out)
        self.assertNotIn('管理服务器 [', out)
        self.assertNotIn('configure --server', out)
        self.assertIn('ui configure --server vpn.example.test --token-stdin', self.read('log'))
        self.assertNotIn('ui login', self.read('log'))
        self.assertNotIn(self.token, self.read('log'))

    def test_sign_in_after_install(self):
        # No Token is asked for; the login reads the terminal, not this script.
        out = self.interactive(['good'], prompt='code> ', hidden=False)
        self.assertNotIn('接入码', out)
        self.assertIn('ui login', self.read('log'))
        self.assertNotIn('ui configure', self.read('log'))
        self.assertIn('FastPeer 已安装', out)
        self.assertNotIn('sudo fastpeer login', out)
        (self.dir / 'log').write_text('')
        p = self.run_script()  # signed in already
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn('沿用已保存', p.stdout)
        self.assertNotIn('ui login', self.read('log'))

    def test_unfinished_sign_in_keeps_the_installation(self):
        out = self.interactive(['bad'], prompt='code> ', hidden=False)
        self.assertIn('没有完成登录', out)
        self.assertIn('sudo fastpeer login', out)
        self.assertTrue(self.tui())
        out = self.interactive([chr(3)], prompt='code> ', hidden=False)  # Ctrl+C
        self.assertIn('没有完成登录', out)
        self.assertIn('FastPeer 已安装', out)

    def test_container_sign_in(self):
        out = self.interactive(['bad'], '--user', '--no-tun', prompt='code> ', hidden=False)
        self.assertIn('fastpeer login', out)
        out = self.interactive(['good'], '--user', '--no-tun', prompt='code> ', hidden=False)
        self.assertLess(self.read('log').index('ui start'), self.read('log').index('ui login'))
        self.assertNotIn('准备连接时', out)
        self.interactive([], '--user', '--no-tun')  # signed in already

    def test_no_connect_does_not_sign_in(self):
        for args in ((), ('--user', '--no-tun')):
            out = self.interactive([], '--no-connect', *args)
            self.assertNotIn('ui login', self.read('log'))
            self.assertIn('fastpeer login', out)

    def test_container_skip_and_custom_gateway(self):
        out = self.interactive([''], '--user', '--no-tun', '--server', 'other.example.test', '--no-connect')
        self.assertNotIn('ui configure', self.read('log'))
        self.assertNotIn('ui start', self.read('log'))
        self.assertLess(out.index('fastpeer start'), out.index('fastpeer configure --server other.example.test'))
        self.assertLess(out.index('fastpeer configure'), out.index('fastpeer connect'))

    def test_macos_prompt(self):
        out = self.interactive([self.token], '--server', 'vpn.example.test', OS='Darwin', CPU='arm64')
        self.assertIn('vpn.example.test', out)
        self.assertIn('ui configure --server vpn.example.test --token-stdin', self.read('log'))

    def test_reinstall_preserves_user_profile(self):
        self.interactive([self.token], '--user', '--no-tun', '--server', 'vpn.example.test')
        config = self.dir / '.local/share/fastpeer/standalone/user.json'
        config.write_text('preserve me')
        (self.dir / 'log').write_text('')
        out = self.interactive([], '--user', '--no-tun')
        self.assertEqual(config.read_text(), 'preserve me')
        self.assertNotIn('ui configure', self.read('log'))
        self.assertNotIn('ui login', self.read('log'))

    def test_reject_token_as_server(self):
        p = self.run_script('--server', self.token)
        self.assertNotEqual(p.returncode, 0)
        self.assertIn('--server 只接受网关地址', p.stderr)
        self.assertFalse(self.read('log'))

    def test_linux_install_with_token(self):
        p = self.run_script('--token', self.token)
        self.assertEqual(p.returncode, 0, p.stderr)
        folder = self.root / 'usr/local/fastpeer'
        self.assertEqual((folder / 'fastpeer-update').read_bytes(), (folder / 'fastpeer').read_bytes())
        self.assertIn(f'fastpeer-{UI_VERSION}-linux-x86_64', p.stdout)
        log = self.read('log')
        for want in ('core --check-sdwan', 'core setup-service', 'ui status',
                     'ui configure --server fastpeer.cslee.cc:27183 --token-stdin', 'ui connect --wait 30'):
            self.assertIn(want, log)
        self.assertEqual(self.read('token').strip(), self.token)
        self.assertNotIn(self.token, self.read('sudo'))  # never a sudo argument
        self.assertTrue(self.tui())
        self.assertEqual(os.readlink(self.root / 'usr/local/bin/fastpeer'), '/usr/local/fastpeer/fastpeer')
        self.assertEqual(self.read('usermod'), '')
        self.assertIn('查看状态无需 sudo', p.stdout)

    def test_upgrade_existing_linux_entry(self):
        legacy = self.root / 'usr/local/fastpeer/fastp2p-tui'
        legacy.parent.mkdir(parents=True, exist_ok=True)
        legacy.write_text('old UI')
        old_link = self.root / 'usr/local/bin/fastp2p-tui'
        old_link.parent.mkdir(parents=True, exist_ok=True)
        old_link.symlink_to('/usr/local/fastpeer/fastp2p-tui')
        (self.dir / 'current').write_text('kept.example:27183')
        p = self.run_script('--no-prompt')
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(os.readlink(legacy), 'fastpeer')
        self.assertTrue(old_link.is_symlink())
        self.assertNotIn('configure', self.read('log'))
        self.assertEqual(self.read('current'), 'kept.example:27183')

    def test_linux_auto_fallback_and_saved_mode(self):
        p = self.run_script('--mode', 'auto', '--token', self.token, TUN_ERROR='1')
        self.assertEqual(p.returncode, 0, p.stderr)
        log = self.read('log')
        self.assertIn('core --check-sdwan', log)
        self.assertLess(log.index('ui mode no-tun'), log.index('ui connect'))
        self.assertIn('免密', p.stdout)
        (self.dir / 'log').write_text('')
        p = self.run_script('--no-prompt', CORE_TAG=TAG)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertNotIn('ui mode', self.read('log'))
        self.assertNotIn('ui disconnect', self.read('log'))
        p = self.run_script('--mode', 'tun', '--no-connect', CORE_TAG=TAG)
        self.assertEqual(p.returncode, 0, p.stderr)
        log = self.read('log')
        self.assertLess(log.index('ui disconnect'), log.index('ui mode tun'))
        self.assertNotIn('--reconnect', log)
        self.assertNotIn('ui connect', log)

    def test_linux_strict_tun_and_mode_errors(self):
        p = self.run_script('--mode', 'tun', TUN_ERROR='1')
        self.assertNotEqual(p.returncode, 0)
        self.assertFalse(self.tui())
        self.assertNotIn('setup-service', self.read('log'))
        for args in [('--mode',), ('--mode', ''), ('--mode', 'wrong'), ('--no-tun', '--mode', 'tun')]:
            self.assertNotEqual(self.run_script(*args).returncode, 0)
        p = self.run_script('--mode', 'no-tun', '--token', self.token, MODE_ERROR='1')
        self.assertNotEqual(p.returncode, 0)
        self.assertNotIn('ui connect', self.read('log'))
        self.assertNotIn('ui configure', self.read('log'))

    def test_linux_explicit_no_tun(self):
        p = self.run_script('--no-tun', '--token', self.token, '--no-connect', TUN_ERROR='1')
        self.assertEqual(p.returncode, 0, p.stderr)
        log = self.read('log')
        self.assertNotIn('--check-sdwan', log)
        self.assertIn('ui mode no-tun', log)
        self.assertNotIn('ui connect', log)
        self.assertIn('ui configure', log)

    def test_linux_container_without_manager(self):
        (self.root / 'run/systemd/system').rmdir()
        p = self.run_script('--token', self.token, TUN_ERROR='1')
        self.assertEqual(p.returncode, 0, p.stderr)
        log = self.read('log')
        self.assertIn('core control', log)
        self.assertIn('ui --user-setup no-tun 1', log)
        self.assertIn('ui start', log)
        self.assertNotIn('core run --config', log)
        self.assertNotIn('setup-service', log)
        self.assertNotIn(self.token, log)
        self.assertFalse(self.tui())
        self.assertEqual(self.read('sudo'), '')
        self.assertIn('127.0.0.1:1080', p.stdout)

    def test_linux_user_install_lifecycle(self):
        base = self.dir / '.local/share/fastpeer/standalone'
        p = self.run_script('--user', '--no-tun', '--no-prompt')
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertFalse((base / 'user.json').exists())
        self.assertNotIn('core run', self.read('log'))
        (self.dir / 'log').write_text('')
        p = self.run_script('--user', '--mode', 'no-tun', '--token', self.token, '--no-connect')
        self.assertNotIn('ui start', self.read('log'))
        self.assertIn('ui --user-setup no-tun 0', self.read('log'))
        self.assertEqual((base / 'fastpeer').stat().st_mode & 0o777, 0o700)
        self.assertTrue((self.dir / '.local/bin/fastpeer').samefile(base / 'fastpeer'))
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertNotIn('core run', self.read('log'))
        self.assertNotIn('--check-sdwan', self.read('log'))
        self.assertEqual(base.stat().st_mode & 0o777, 0o700)
        self.assertEqual((base / 'user.json').stat().st_mode & 0o777, 0o600)
        self.assertEqual((base / 'fastp2p').stat().st_mode & 0o777, 0o700)
        p = self.run_script('--mode', 'tun', '--no-prompt')
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn('ui --user-setup tun 1', self.read('log'))
        self.assertTrue(self.read('log').strip().endswith('ui start'))
        self.assertEqual(self.read('sudo'), '')
        self.assertEqual(self.run_script('--user', '--uninstall').returncode, 0)
        self.assertFalse((base / 'fastp2p').exists())
        self.assertFalse((base / 'fastpeer').exists())
        self.assertFalse((self.dir / '.local/bin/fastpeer').is_symlink())
        self.assertTrue((base / 'user.json').exists())
        self.assertEqual(self.run_script('--user', '--purge').returncode, 0)
        self.assertFalse(base.exists())

    def test_linux_user_dry_run_and_mac_isolation(self):
        p = self.run_script('--user', '--mode', 'no-tun', '--dry-run')
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertFalse((self.dir / '.local').exists())
        for flag in ('--user', '--no-tun'):
            self.assertNotEqual(self.run_script(flag, OS='Darwin').returncode, 0)
        self.assertNotEqual(self.run_script(OS='Darwin', TUN_ERROR='1').returncode, 0)

    def test_linux_existing_daemon_without_manager(self):
        self.assertEqual(self.run_script('--token', self.token).returncode, 0)
        (self.root / 'run/systemd/system').rmdir()
        (self.dir / 'log').write_text('')
        p = self.run_script('--no-prompt', CORE_TAG=TAG, TUN_ERROR='1')
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn('ui mode no-tun --reconnect', self.read('log'))
        self.assertNotIn('core run', self.read('log'))
        self.assertNotIn('setup-service', self.read('log'))

    def test_linux_user_refuses_unowned_directory_and_links(self):
        base = self.dir / '.local/share/fastpeer/standalone'
        base.mkdir(parents=True)
        self.assertNotEqual(self.run_script('--user', '--no-tun').returncode, 0)
        (base / '.installed').touch()
        other = self.dir / 'keep'
        other.write_text('untouched')
        (base / 'user.json').symlink_to(other)
        self.assertNotEqual(self.run_script('--user', '--no-tun', '--token', self.token).returncode, 0)
        self.assertEqual(other.read_text(), 'untouched')

    def test_interface_only_preserves_service_and_connection_intent(self):
        self.assertEqual(self.run_script('--token', self.token).returncode, 0)
        # The same or a newer core stays: fastpeer tags come after cslee ones.
        for current in (TAG, 'fastp2p-client-v2.0.204-cslee.12', 'fastpeer-v0.1.1'):
            (self.dir / 'log').write_text('')
            p = self.run_script('--no-prompt', CORE_TAG=current)
            self.assertEqual(p.returncode, 0, p.stderr)
            for unwanted in ('setup-service', 'ui configure', 'ui connect', 'ui disconnect', 'uninstall'):
                self.assertNotIn(unwanted, self.read('log'))
        # An older core, or one with a tag the script cannot read, is replaced.
        for current in ('fastp2p-client-v2.0.204-cslee.8', 'fastpeer-v0.1', 'development'):
            (self.dir / 'log').write_text('')
            p = self.run_script('--no-prompt', CORE_TAG=current)
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertIn('setup-service', self.read('log'), current)

    def test_linux_aarch64(self):
        p = self.run_script('--no-prompt', CPU='aarch64')
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn(f'fastpeer-{UI_VERSION}-linux-aarch64', p.stdout)

    def test_linux_install_without_token(self):
        p = self.run_script()
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertTrue(self.tui())
        self.assertNotIn('ui connect', self.read('log'))
        self.assertIn('sudo fastpeer login', p.stdout)
        self.assertNotIn('Token', p.stdout)

    def test_reinstall_keeps_settings(self):
        self.assertEqual(self.run_script('--token', self.token, '--server', 'vpn.example.test').returncode, 0)
        (self.dir / 'log').write_text('')
        p = self.run_script('--no-prompt')
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn('沿用已保存', p.stdout)
        self.assertNotIn('configure', self.read('log'))
        self.assertNotIn('disconnect', self.read('log'))
        p = self.run_script('--server', 'other.example.test', '--no-prompt')  # no token for it
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn('保留原来的配置', p.stdout)
        self.assertEqual(self.read('current').strip(), 'vpn.example.test:27183')
        (self.dir / 'log').write_text('')
        self.assertEqual(self.run_script('--token', self.token).returncode, 0)
        log = self.read('log')
        self.assertLess(log.index('ui disconnect'), log.index('ui configure'))

    def test_macos_install(self):
        p = self.run_script('--token', self.token, OS='Darwin', CPU='x86_64', APPLE_ARM='1')
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn(f'fastpeer-{UI_VERSION}-macos-arm64', p.stdout)  # Rosetta reports x86_64
        app = self.root / 'Applications/FastPeer.app/Contents/MacOS'
        self.assertTrue((app / 'fastpeer').exists())
        worker = self.root / 'usr/local/fastpeer/fastpeer-update'
        self.assertEqual(worker.read_bytes(), (app / 'fastpeer').read_bytes())
        # umask 077 must not leak into the installed app: the user runs the tray.
        for path in [self.root / 'Applications/FastPeer.app', *(self.root / 'Applications/FastPeer.app').rglob('*')]:
            mode = path.stat().st_mode
            self.assertEqual(mode & 0o044, 0o044, path)
            if path.is_dir() or path.parent == app:
                self.assertEqual(mode & 0o011, 0o011, path)
        self.assertIn('已打开', p.stdout)
        log = self.read('log')
        self.assertIn('pkill -x fastpeer', log)
        self.assertIn('core setup-service', log)
        self.assertIn('ui configure --server fastpeer.cslee.cc:27183 --token-stdin', log)
        self.assertIn(f'open {self.root}/Applications/FastPeer.app', log)
        self.assertFalse(self.tui())
        self.assertEqual(self.read('usermod'), '')
        p = self.run_script('--uninstall', OS='Darwin', CPU='arm64')
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertFalse((self.root / 'Applications/FastPeer.app').exists())
        self.assertFalse(worker.exists())
        self.assertIn('core uninstall --keep-config', self.read('log'))

    def test_macos_intel_without_token(self):
        p = self.run_script('--no-prompt', OS='Darwin', CPU='x86_64')
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn(f'fastpeer-{UI_VERSION}-macos-x86_64', p.stdout)
        self.assertIn('打开「设置」', p.stdout)

    def test_dry_run_and_local_package(self):
        p = self.run_script('--dry-run', '--package', str(self.pkgs / f'fastpeer-{UI_VERSION}-linux-x86_64.tar.gz'))
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn('SHA-256 正确', p.stdout)
        self.assertFalse(self.tui())
        self.assertEqual(self.read('sudo'), '')

    def test_rejections(self):
        for args, env in [(('--token',), {}), (('--token', '0123456789012345'), {}), (('--bogus',), {}),
                          ((), {'CPU': 'riscv64'}), ((), {'OS': 'FreeBSD'}), ((), {'CONTROL_ABI': '0'})]:
            self.assertNotEqual(self.run_script(*args, **env).returncode, 0, (args, env))
        p = self.run_script('--token', self.token, '--package', str(self.pkgs / f'fastpeer-{UI_VERSION}-linux-aarch64.tar.gz'))
        self.assertIn('SHA-256 不符', p.stderr)
        self.assertFalse(self.tui())
        self.assertNotIn('setup-service', self.read('log'))

    def test_uninstall(self):
        self.assertEqual(self.run_script('--no-prompt').returncode, 0)
        p = self.run_script('--uninstall')
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn('core uninstall --keep-config', self.read('log'))
        self.assertFalse(self.tui())
        self.assertEqual(self.run_script('--no-prompt').returncode, 0)
        self.assertEqual(self.run_script('--purge').returncode, 0)
        self.assertIn('core uninstall\n', self.read('log'))

    def test_render(self):
        self.assertIn(BASE, self.script)
        self.assertIn(BASE, self.ps1)
        windows = next(l.split()[0] for l in self.sums.splitlines() if 'windows' in l)
        self.assertIn(f"$expected = '{windows}'", self.ps1)
        self.ps1.encode('ascii')
        subprocess.run(['bash', '-n'], input=self.script, text=True, check=True)
        for broken in ('', self.sums * 2, '\n'.join(l for l in self.sums.splitlines() if 'aarch64' not in l)):
            with self.assertRaises(ValueError):
                render(TAG, broken)
        with self.assertRaises(ValueError):
            render('bad', self.sums)
        # A FastPeer tag must name the interface version in ui/VERSION.
        version = (Path(__file__).resolve().parents[1] / 'ui' / 'VERSION').read_text().strip()
        script, _ = render('fastpeer-v' + version, self.sums)
        self.assertIn("tag='fastpeer-v" + version + "'", script.replace('"', "'"))
        for wrong in ('fastpeer-v9.9.9', 'fastpeer-v' + version + '.1'):
            with self.assertRaises(ValueError):
                render(wrong, self.sums)


if __name__ == '__main__':
    unittest.main()
