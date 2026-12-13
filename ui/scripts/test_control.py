#!/usr/bin/env python3
"""Exercise the real C control server, using temporary profiles and a loopback gateway."""
import argparse
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import threading
import time
from contextlib import ExitStack

def free_port():
    with socket.socket() as s:
        s.bind(('127.0.0.1',0));return s.getsockname()[1]

def wait(f, msg, seconds=35):
    until=time.monotonic()+seconds
    while time.monotonic()<until:
        try:
            if v:=f():return v
        except (OSError,EOFError):pass
        time.sleep(.1)
    raise RuntimeError('timed out: '+msg)

def stop(p):
    if p.poll() is None:
        p.terminate()
        try:p.wait(4)
        except subprocess.TimeoutExpired:p.kill();p.wait()

def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--core',required=True,type=Path)
    ap.add_argument('--gateway',type=Path,help='optional real gateway binary')
    ap.add_argument("--peer-core",type=Path,help="older client for compatibility checks")
    a=ap.parse_args();core=a.core.resolve()
    with tempfile.TemporaryDirectory(prefix='fpui-',dir=None if os.name=='nt' else '/tmp') as d, ExitStack() as cleanup:
        d=Path(d);path=d/'control.sock';profile=d/'profile'
        def start(argv):
            p=subprocess.Popen(argv,cwd=d,env={k:v for k,v in os.environ.items() if not k.startswith('FASTP2P_')},
                stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            cleanup.callback(stop,p);return p
        args=[core,'control','--config',profile,'--socket',path]
        service=start(args)
        def channel(op,**kw):
            s=socket.socket(socket.AF_UNIX);s.settimeout(8)
            try:s.connect(str(path));s.sendall(json.dumps(dict(op=op,**kw)).encode()+b'\n')
            except BaseException:s.close();raise
            return s
        def req(op,**kw):
            with channel(op,**kw) as s, s.makefile('rb') as f:
                line=f.readline()
                if not line:raise EOFError()
                return json.loads(line)
        def status():return req('status')['status']
        wait(lambda:status()['state']=='stopped','first-run idle')
        assert 'localIP' not in status()
        if os.name!='nt':assert path.stat().st_mode&0o777==0o600
        assert not req('connect')['ok']
        token=str(secrets.randbelow(9*10**15)+10**15)
        assert not req('configure',host='host/path',port=27183,token=token)['ok']
        assert req('configure',host='localhost',port=27183,token=token)['ok']
        assert req('configure',host='localhost',port=27183)['ok']
        assert token not in json.dumps(status())
        assert not req('configure',host='example.invalid',port=27183)['ok']
        assert not req('configure',host='localhost',port=27184)['ok']
        assert status()['host']=='localhost'
        second=start(args);assert second.wait(4)!=0 and service.poll() is None
        stop(service);service=start(args)
        wait(lambda:status()['configured'] and status()['state']=='stopped','persisted state')
        print('PASS first-run, config, redaction, endpoint-scoped token, single instance, persisted pause',flush=True)
        if not a.gateway:return
        gateway=a.gateway.resolve()
        subprocess.run([gateway,'init','-dir',d/'gw','-host','127.0.0.1','-listen','127.0.0.1'],
            stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True)
        base=json.loads((d/'gw/client.json').read_text());gwfile=d/'gw/gateway.json'
        gc=json.loads(gwfile.read_text());gc['port']=free_port();gwfile.write_text(json.dumps(gc))
        base['network'].update(ServerPort=gc['port'],AutoNode=False,AutoPortMapping=False,UDPSTUNServers=[],TCPSTUNServers=[],TCPNatProbe='')
        gw=start([gateway,'serve','-config',gwfile]);time.sleep(.4);assert gw.poll() is None
        echo=socket.create_server(('127.0.0.1',0));cleanup.callback(echo.close)
        def echo_one():
            while True:
                try:
                    c,_=echo.accept()
                    with c:c.sendall(c.recv(1024))
                except OSError:return
        threading.Thread(target=echo_one,daemon=True).start()
        src=free_port();peer=d/'bravo';base['network']['Node']='uiTestBravo'
        peer.write_text(json.dumps(base));peer.chmod(0o600);start([(a.peer_core or core).resolve(),'run','--config',peer])
        stop(service);base['network']['Node']='uiTestAlpha'
        base['apps']=[dict(AppName='ui-echo',Protocol='tcp',BindIP='127.0.0.1',SrcPort=src,PeerNode='uiTestBravo',
                      DstHost='127.0.0.1',DstPort=echo.getsockname()[1],UnderlayProtocol='tcp')]
        profile.write_text(json.dumps(base));profile.chmod(0o600);service=start(args)
        wait(lambda:status()['host']=='127.0.0.1','seeded local CA')
        assert req('configure',host='127.0.0.1',port=gc['port'],token=str(base['network']['Token']))['ok']
        with channel('watch') as s, s.makefile('rb') as events:
            assert json.loads(events.readline())['status']['state']=='stopped'
            assert req('connect')['ok']
            for _ in range(12):
                if json.loads(events.readline())['status']['state']=='online':break
            else:raise RuntimeError('subscriber did not see online')
        assert any(p['name']=='uiTestBravo' for p in status()['peers'])
        assert 'localIP' not in status()  # Port forwarding only, no virtual interface.
        def transfer():
            with socket.create_connection(('127.0.0.1',src),timeout=1) as c:
                c.sendall(b'ui-echo');return c.recv(32)==b'ui-echo'
        wait(transfer,'forwarded echo',50)
        wait(lambda:any(p['name']=='uiTestBravo' and p['link']=='direct' for p in status()['peers']),'direct peer')
        def measured():
            return any(p['name']=='uiTestBravo' and p.get('rttUs',0)>0 for p in status()['peers'])
        wait(measured,'periodic heartbeat RTT',10)
        assert not req('ping',peer='unknown')['ok']
        assert not req('ping')['ok']
        for target in (dict(peer='uiTestBravo'),dict(all=True)):
            time.sleep(.55)
            assert req('ping',**target)['ok']
            wait(measured,'manual heartbeat RTT',3)
            assert transfer()
        assert req('disconnect')['ok']
        wait(lambda:status()['state']=='stopped' and not status()['peers'],'disconnect')
        assert service.poll() is None
        wrong=str(int(base['network']['Token'])+1)
        assert req('configure',host='127.0.0.1',port=gc['port'],token=wrong)['ok']
        assert req('connect')['ok']
        wait(lambda:'拒绝登录' in status().get('error',''),'redacted authentication error')
        assert req('disconnect')['ok'];wait(lambda:status()['state']=='stopped','stop after rejection')
        assert req('configure',host='127.0.0.1',port=gc['port'],token=str(base['network']['Token']))['ok']
        assert req('connect')['ok'];wait(lambda:status()['state']=='online','reconnect')
        assert req('disconnect')['ok'];wait(lambda:status()['state']=='stopped','second disconnect')
        stop(service);service=start(args);wait(lambda:status()['state']=='stopped','restarted disconnected')
        print('PASS watch, real gateway login, peer discovery, direct tunnel + echo, disconnect, reconnect, restart',flush=True)
if __name__=='__main__':main()
