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
    ap.add_argument("--cli",type=Path,help="exercise the UI CLI against the isolated service")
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
        def forward(action,index=0,rule=None,revision=None,ok=True):
            result=req('forward',action=action,index=index,rule=rule,
                       revision=revision or status()['forwardRevision'])
            assert result['ok']==ok,(action,result.get('error'))
        def cli(*args):
            env=dict(os.environ,FASTP2P_UI_SOCKET=str(path))
            return subprocess.run([a.cli.resolve(),'forward',*args],env=env,cwd=d,text=True,
                                  capture_output=True,check=True,timeout=10).stdout
        wait(lambda:status()['state']=='stopped','first-run idle')
        assert 'localIP' not in status()
        assert status()['mode']=='tun' and status()['socksPort']==1080 and not status()['socksListening']
        assert not req('setMode',mode='auto')['ok']
        assert not req('setMode',mode='tun',socksPort=1080)['ok']
        for bad in [0,1023,65536,True,None,1080.5,'1080']:
            assert not req('setMode',mode='no-tun',socksPort=bad)['ok']
        assert status()['mode']=='tun' and not profile.exists()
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
        assert status()['forwards']==[]
        sample=dict(name='shell',listen=free_port(),peer='uiTestBravo',host='127.0.0.1',
                    port=22,protocol='tcp',via='tcp',bind='127.0.0.1')
        rev=status()['forwardRevision']
        for change in [dict(listen=80),dict(port=65536),dict(peer='bad'),dict(host='bad host'),
                       dict(bind='0.0.0.0'),dict(protocol='http'),dict(via='udp'),dict(name='')]:
            forward('add',rule={**sample,**change},ok=False)
        forward('add',rule=sample)
        assert not req('setMode',mode='no-tun',socksPort=sample['listen'])['ok']
        with socket.create_server(('127.0.0.1',0)) as bound:
            forward('edit',1,dict(sample,listen=bound.getsockname()[1]),ok=False)
        forward('delete',1,revision=rev,ok=False)
        assert status()['forwards']==[dict(sample,state='stopped')]
        stop(service);service=start(args)
        wait(lambda:status()['forwards']==[dict(sample,state='stopped')],'saved forward')
        forward('delete',1)
        print('PASS first-run, config, redaction, endpoint-scoped token, single instance, persisted pause',flush=True)
        # Keep the control service and its existing identity. No external gateway,
        # STUN or elevated TUN operations are needed to probe the loopback listener.
        def greeting(p):
            with socket.create_connection(('127.0.0.1',p),timeout=1) as c:
                c.sendall(bytes([5,1,0]))
                with c.makefile('rb') as reply:
                    return reply.read(2)==bytes([5,0])
        def closed(p):
            with socket.socket() as sock:
                return sock.connect_ex(('127.0.0.1',p))!=0
        with socket.create_server(('127.0.0.1',0)) as occupied:
            busy=occupied.getsockname()[1]
            proxy=free_port()
            old=profile.read_bytes()
            assert req('setMode',mode='no-tun',socksPort=proxy)['ok']
            assert profile.read_bytes()==old and closed(proxy)
            assert not status()['socksListening'] and not status()['wanted']
            stop(service)
            seed=json.loads(old)
            seed['network'].update(ServerHost='127.0.0.1',ServerPort=free_port(),AutoPortMapping=False,
                                   TCPSTUNServers=[],UDPSTUNServers=[],TCPNatProbe='')
            profile.write_text(json.dumps(seed))
            service=start(args)
            wait(lambda:status()['mode']=='no-tun' and status()['socksPort']==proxy,'saved mode')
            assert req('connect')['ok']
            wait(lambda:status()['socksListening'] and greeting(proxy),'managed SOCKS5')
            live=dict(sample,listen=free_port())
            forward('add',rule=live)
            assert not closed(live['listen'])
            before=profile.read_bytes()
            for bad in (busy,proxy):
                forward('edit',1,dict(live,listen=bad),ok=False)
                assert profile.read_bytes()==before and not closed(live['listen']) and greeting(proxy)
            forward('add',rule=dict(live,name='duplicate'),ok=False)
            forward('add',rule=dict(live,name='dns',protocol='udp',via='quic'),ok=True)
            forward('disable',1)
            assert closed(live['listen']) and status()['forwards'][0]['state']=='disabled'
            forward('enable',1)
            assert not closed(live['listen'])
            forward('delete',2)
            forward('delete',1)
            assert closed(live['listen']) and greeting(proxy) and service.poll() is None
            # Mesh listeners share the original IP adapter. No legacy profile
            # mutation, restart or SOCKS5 disruption on edits or failed binds.
            assert status()['meshForward']
            initial=profile.read_bytes()
            mesh=dict(sample,name='mesh',via='mesh',peer='10.0.0.2',host='',listen=free_port())
            mp=mesh['listen']
            for invalid in [dict(host='127.0.0.1'),dict(bind='::1'),dict(peer='bad:22'),dict(listen=proxy)]:
                forward('add',rule=dict(mesh,**invalid),ok=False)
            forward('add',rule=mesh)
            assert status()['forwards']==[dict(mesh,state='listening')] and not closed(mp)
            assert not req('setMode',mode='no-tun',socksPort=mp,reconnect=True)['ok']
            revision=status()['forwardRevision']
            forward('edit',1,dict(mesh,listen=busy),ok=False)
            forward('edit',1,sample,ok=False)
            forward('add',rule=dict(sample,listen=mp),ok=False)
            forward('add',rule=dict(sample,name='mesh'),ok=False)
            assert revision==status()['forwardRevision'] and not closed(mp) and greeting(proxy)
            udp=dict(mesh,name='udp-mesh',protocol='udp',port=53,peer='uiTestBravo')
            forward('add',rule=udp)
            assert status()['forwards'][1]==dict(udp,state='listening')
            forward('delete',1,revision=revision,ok=False)
            assert profile.read_bytes()==initial
            forward('add',rule=live)
            assert status()['forwards'][1]['name']=='mesh'
            forward('disable',2)
            assert closed(mp) and not closed(live['listen']) and greeting(proxy)
            forward('enable',2)
            assert not closed(mp)
            forward('delete',1)
            forward('delete',2)
            assert not closed(mp)
            assert req('disconnect')['ok']
            wait(lambda:closed(mp) and status()['forwards'][0]['state']=='stopped','mesh disconnect')
            stop(service);service=start(args)
            wait(lambda:status()['forwards']==[dict(mesh,state='stopped')],'mesh persistence')
            assert req('setMode',mode='tun')['ok']
            assert status()['forwards'][0]['state']=='paused' and closed(mp)
            assert req('setMode',mode='no-tun')['ok']
            with socket.create_server(('127.0.0.1',mp)):
                assert req('connect')['ok']
                wait(lambda:greeting(proxy) and status()['forwards'][0]['state']=='unavailable','isolated bind failure')
            forward('enable',1)
            assert not closed(mp)
            stop(service);service=start(args)
            wait(lambda:greeting(proxy) and not closed(mp) and status()['forwards']==[dict(mesh,state='listening')],'restored mesh')
            forward('delete',1)
            assert closed(mp) and greeting(proxy)
            # One of 16 listener slots is reserved for SOCKS. Releasing one
            # slot must not require a reconnect or a change to legacy apps.
            for i in range(15):
                forward('add',rule=dict(mesh,name='managed-'+str(i),listen=free_port()))
            extra=dict(mesh,name='extra',listen=free_port())
            forward('add',rule=extra,ok=False)
            assert closed(extra['listen']) and greeting(proxy)
            forward('disable',1)
            forward('add',rule=extra)
            forward('enable',1,ok=False)
            assert not closed(extra['listen']) and greeting(proxy)
            for i in range(16,0,-1):
                forward('delete',i)
            assert not status()['forwards'] and greeting(proxy)
            print('PASS mesh control, live TCP/UDP, conflicts, stale edits, isolation, restart and pause',flush=True)
            if a.cli:
                p=free_port()
                cli('add','shell','--peer','uiTestBravo','--listen',str(p),'--port','22')
                assert 'uiTestBravo' in cli('list') and not closed(p)
                cli('edit','shell','--name','renamed','--port','2222')
                assert '127.0.0.1:2222' in cli('list')
                cli('disable','renamed')
                assert closed(p)
                cli('enable','#1')
                assert not closed(p)
                cli('delete','renamed')
                assert closed(p) and not status()['forwards']
                cli('add','mesh-cli','--via','mesh','--peer','uiTestBravo','--listen',str(p),'--port','22')
                assert 'TCP / Mesh' in cli('list') and not closed(p)
                cli('edit','mesh-cli','--port','2222')
                assert 'uiTestBravo:2222' in cli('list')
                cli('delete','mesh-cli')
                assert closed(p)
            print('PASS live forwards, conflicts, revision, saved rules and no-TUN proxy',flush=True)
            assert not req('setMode',mode='tun')['ok']
            assert not req('setMode',mode='tun',reconnect='true')['ok']
            assert not req('setMode',mode='no-tun',socksPort=busy,reconnect=True)['ok']
            assert status()['socksPort']==proxy and greeting(proxy)
            new=free_port()
            assert req('setMode',mode='no-tun',socksPort=new,reconnect=True)['ok']
            wait(lambda:closed(proxy) and greeting(new),'new proxy port')
            assert req('setMode',mode='tun',reconnect=True)['ok']
            wait(lambda:closed(new) and status()['mode']=='tun' and status()['wanted'],'TUN selected')
            assert req('setMode',mode='no-tun',reconnect=True)['ok']
            wait(lambda:greeting(new),'remember proxy port')
            stop(service)
            with socket.create_server(('127.0.0.1',new)):
                service=start(args)
                wait(lambda:status()['state']=='failed','busy port after restart')
                v=status()
                assert v['mode']=='no-tun' and not v['socksListening'] and 'SOCKS5' in v['error']
                assert req('setMode',mode='tun')['ok']
                assert status()['state']=='stopped' and not status()['wanted']
            stop(service)
            profile.write_bytes(old)
            Path(str(profile)+'.ui-state').write_text(json.dumps(dict(connect=False)))
            service=start(args)
            wait(lambda:status()['mode']=='tun' and status()['state']=='stopped','legacy default')
        print('PASS modes, validation, port conflict, restart, switch, SOCKS5 and TUN default',flush=True)
        if not a.gateway:return
        gateway=a.gateway.resolve()
        subprocess.run([gateway,'init','-dir',d/'gw','-host','127.0.0.1','-listen','127.0.0.1'],
            stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True)
        base=json.loads((d/'gw/client.json').read_text());gwfile=d/'gw/gateway.json'
        gc=json.loads(gwfile.read_text());gc['port']=free_port();gwfile.write_text(json.dumps(gc))
        base['network'].update(ServerPort=gc['port'],AutoNode=False,AutoPortMapping=False,UDPSTUNServers=[],TCPSTUNServers=[],TCPNatProbe='')
        gw=start([gateway,'serve','-config',gwfile]);time.sleep(.4);assert gw.poll() is None
        echo=socket.create_server(('127.0.0.1',0));cleanup.callback(echo.close)
        def echo_stream(c):
            try:
                with c:
                    while data:=c.recv(1024):c.sendall(data)
            except OSError:pass
        def echo_one():
            while True:
                try:
                    c,_=echo.accept()
                    threading.Thread(target=echo_stream,args=(c,),daemon=True).start()
                except OSError:return
        threading.Thread(target=echo_one,daemon=True).start()
        src=free_port();peer=d/'bravo';base['network']['Node']='uiTestBravo'
        peer.write_text(json.dumps(base));peer.chmod(0o600);bravo=start([(a.peer_core or core).resolve(),'run','--config',peer])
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
        def keep(stream):
            stream.sendall(b'held')
            with stream.makefile('rb') as reply:
                assert reply.read(4)==b'held'
        with socket.create_connection(('127.0.0.1',src),timeout=5) as held:
            keep(held)
            extra=dict(sample,listen=free_port(),port=echo.getsockname()[1])
            forward('add',rule=extra)
            wait(lambda:status()['forwards'][1]['state']=='direct','new live forward')
            with socket.create_connection(('127.0.0.1',extra['listen']),timeout=5) as second:
                keep(second)
                forward('edit',2,dict(extra,name='renamed'))
                keep(second)
            forward('disable',2)
            keep(held)
            forward('enable',2)
            forward('delete',2)
            keep(held)
            # Use a fresh UDP listener and verify real bidirectional
            # payloads through a QUIC rule, not just an entry in the snapshot.
            with socket.socket(type=socket.SOCK_DGRAM) as dest, socket.socket(type=socket.SOCK_DGRAM) as client:
                dest.bind(('127.0.0.1',0))
                dest.settimeout(4)
                client.settimeout(4)
                with socket.socket(type=socket.SOCK_DGRAM) as probe:
                    probe.bind(('127.0.0.1',0))
                    local=probe.getsockname()[1]
                udp=dict(sample,listen=local,port=dest.getsockname()[1],protocol='udp',via='quic')
                forward('add',rule=udp)
                wait(lambda:status()['forwards'][1]['state']=='direct','live UDP forward')
                client.sendto(b'query',('127.0.0.1',local))
                data,addr=dest.recvfrom(128)
                assert data==b'query'
                dest.sendto(b'answer',addr)
                assert client.recv(128)==b'answer'
                forward('delete',2)
                keep(held)
                print('PASS dynamic UDP round trip with existing TCP stream',flush=True)
            assert service.poll() is None and status()['state']=='online'
        print('PASS live add, rename, disable, enable and delete preserved existing stream',flush=True)
        wait(lambda:any(p['name']=='uiTestBravo' and p['link']=='direct' for p in status()['peers']),'direct peer')
        def measured():
            return any(p['name']=='uiTestBravo' and p.get('rttUs',0)>0 for p in status()['peers'])
        wait(measured,'round trip time',10)
        assert not req('ping',peer='unknown')['ok']
        assert not req('ping')['ok']
        # Only members of a mesh are connected to for a test.
        assert not req('ping',peer='uiTestBravo')['ok'] and not req('ping',all=True)['ok']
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
        test_port=free_port()
        for i in range(2):
            assert req('setMode',mode='no-tun',socksPort=test_port,reconnect=True)['ok']
            wait(lambda:status()['state']=='online' and greeting(test_port),'online with SOCKS5')
            assert status()['node']=='uiTestAlpha'
            wait(transfer,'existing TCP forward after no-TUN switch',50)
            assert req('setMode',mode='tun',reconnect=True)['ok']
            wait(lambda:closed(test_port) and status()['state']=='online','online with TUN selected')
            assert status()['node']=='uiTestAlpha' and service.poll() is None
            wait(transfer,'existing TCP forward after TUN switch',50)
        assert req('disconnect')['ok'];wait(lambda:status()['state']=='stopped','second disconnect')
        stop(service);service=start(args);wait(lambda:status()['state']=='stopped','restarted disconnected')
        print('PASS watch, gateway login, peer discovery, echo, authentication rejection, two mode cycles with TCP forwarding',flush=True)
        if a.peer_core:return  # Meshes of old and new clients do not mix.
        # A mesh without TUN: members rest until something needs them.
        stop(service);stop(bravo);stop(gw)
        (d/'gw/overlay.json').write_text(json.dumps(dict(home=dict(revision=1,subnet='10.78.0.0/24',mode='mesh',devices=[
            dict(node='uiTestAlpha',address='10.78.0.1'),dict(node='uiTestBravo',address='10.78.0.2')]))))
        gw=start([gateway,'serve','-config',gwfile]);time.sleep(.4);assert gw.poll() is None
        port=echo.getsockname()[1]
        start([core,'run','--config',peer,'--no-tun','--socks5',str(free_port()),'--allow-tcp',f'uiTestAlpha:{port}'])
        service=start(args);wait(lambda:status()['state']=='stopped','start for the mesh')
        assert req('setMode',mode='no-tun',socksPort=free_port())['ok'] and req('connect')['ok']
        def member():return next((p for p in status()['peers'] if p['name']=='uiTestBravo' and 'traffic' in p),{})
        def said(*words):
            env=dict(os.environ,FASTP2P_UI_SOCKET=str(path))
            return subprocess.run([a.cli.resolve(),*words],env=env,cwd=d,text=True,capture_output=True,timeout=20).stdout
        wait(lambda:member().get('gatewayOnline') and status()['ipReady'],'mesh member')
        # Forwards that are only configured do not connect either.
        while status()['forwards']:forward('delete',1)
        time.sleep(2);assert member()['link']=='none' and 'rttUs' not in member(),member()
        if a.cli:
            assert '待用' in said('status'),said('status')
            out=said('ping','uiTestBravo');assert '直连' in out and ' ms' in out,out
        else:assert req('ping',all=True)['ok']
        wait(lambda:member()['link']=='direct' and member().get('rttUs',0)>0,'connection for a ping',10)
        src=free_port()
        forward('add',rule=dict(sample,name='over-mesh',listen=src,port=port,via='mesh',host=''))
        wait(transfer,'echo over the mesh',10)
        assert member()['traffic']['direct']['tx']>0
        print('PASS mesh at rest, connection for a ping, forward over the mesh',flush=True)
if __name__=='__main__':main()
