"""A token saved by an earlier version for the built-in gateway is dropped once
the update is confirmed. Every profile here is told not to connect, so nothing
reaches a gateway."""
import hashlib
import json
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time

core = Path(sys.argv[1]).resolve()
preset = json.loads(Path(sys.argv[2]).read_text())
HOST, PORT, TOKEN = preset['host'], preset['port'], '4815162342108000'
TRUST = hashlib.sha256(preset['ca'].encode()).hexdigest()
RULE = {'AppName': 'shell', 'Enabled': 1, 'BindIP': '127.0.0.1', 'SrcPort': 20022, 'PeerNode': 'remoteLab',
        'DstHost': '127.0.0.1', 'DstPort': 22, 'Protocol': 'tcp', 'UnderlayProtocol': 'tcp'}

with tempfile.TemporaryDirectory(prefix='fpret-', dir='/tmp') as d:
    d = Path(d).resolve()
    exe, path, sock = d / 'fastp2p', d / 'profile', d / 'control.sock'
    shutil.copy2(core, exe)
    journals = [d / '.fastpeer-state' / 'pending', d / 'fastp2p.pending']
    journals[0].parent.mkdir()
    service = None

    def req(op, **kw):
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(5)
            s.connect(str(sock))
            s.sendall(json.dumps(dict(op=op, **kw)).encode() + b'\n')
            with s.makefile('rb') as f:
                return json.loads(f.readline())

    def status():
        return req('status')['status']

    def until(f, what):
        end = time.time() + 10
        while time.time() < end:
            try:
                if f():
                    return
            except OSError:
                pass
            time.sleep(.05)
        raise AssertionError(what)

    def start():
        global service
        service = subprocess.Popen([exe, 'control', '--config', path, '--socket', sock], cwd=d,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        until(status, 'no service')

    def stop():
        service.terminate()
        service.wait(10)

    def saved():
        return json.loads(path.read_text())

    def profile(host=HOST, port=PORT, connect=False, **more):
        path.write_text(json.dumps({'product': 'fastp2p', 'network': {
            'ServerHost': host, 'ServerPort': port, 'Token': TOKEN, 'Node': 'probeLab', 'DeviceID': 'a' * 32},
            'CACertBuiltin': TRUST, 'apps': [RULE], 'sdwan': {'Subnet': '10.8.0.0/24', 'Address': '10.8.0.1', 'Peers': []}, **more}))
        path.chmod(0o600)
        state = Path(f'{path}.ui-state')
        state.write_text(json.dumps({'connect': connect, 'mode': 'tun'}))
        state.chmod(0o600)

    def signed_out():
        s = status()
        return s['signedOut'] and not s['configured'] and not s['wanted'] and s['state'] == 'stopped'

    try:
        # Installed over the old version: signed out from the start, although
        # the device was to connect. Its rules and identity stay.
        profile(connect=True)
        start()
        assert signed_out(), status()
        p = saved()
        assert 'Token' not in p['network'] and 'sdwan' not in p, p
        assert p['network']['DeviceID'] == 'a' * 32 and p['network']['ServerHost'] == HOST and p['apps'] == [RULE], p
        assert TOKEN not in path.read_text()
        assert not json.loads(Path(f'{path}.ui-state').read_text())['connect']
        assert not req('connect')['ok']
        # A token given to this version is a choice, and stays.
        reply = req('configure', host=HOST, port=PORT, token=TOKEN)
        assert reply['ok'], reply
        stop(); start(); time.sleep(1.5)
        assert status()['configured'] and not status()['signedOut'] and saved()['network']['Token'] == TOKEN
        stop()

        # While either updater may still undo the update, the token stays.
        for journal in journals:
            profile()
            journal.write_text('saved-1')
            start(); time.sleep(1.5)
            assert status()['configured'] and saved()['network']['Token'] == TOKEN, journal
            journal.unlink()
            until(signed_out, f'not signed out after {journal.name}')
            assert 'Token' not in saved()['network']
            stop()

        # Other gateways and signed-in devices keep what they have.
        for kept in [dict(host='vpn.example.com'), dict(port=PORT + 1),
                     dict(account={'site': 'https://login.example.com', 'provider': 'microsoft', 'label': 'Ada'})]:
            profile(**kept)
            before = path.read_text()
            start(); time.sleep(1.5)
            assert status()['configured'] and path.read_text() == before, kept
            stop()
        print('PASS saved tokens of the built-in gateway are retired once, after the update')
    finally:
        if service and service.poll() is None:
            stop()
