"""Exercise the foreground CLI with a private temporary profile and loopback only."""
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import subprocess
import sys
import tempfile
import time


def tcp_listener():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen()
    return s


with tempfile.TemporaryDirectory() as tmp, tcp_listener() as gateway, tcp_listener() as busy:
    binary = str(Path(sys.argv[1]).resolve())
    profile = Path(tmp) / "local.json"
    profile.write_text(json.dumps({
        "network": {"ServerHost": "127.0.0.1", "ServerPort": gateway.getsockname()[1],
                    "Node": "client-a", "Token": secrets.randbits(52) + 1,
                    "AutoPortMapping": False, "TCPSTUNServers": [], "UDPSTUNServers": [],
                    "TCPNatProbe": ""},
        "sdwan": {"Subnet": "10.238.42.0/24", "Address": "10.238.42.1",
                  "Peers": [{"Node": "client-b", "Address": "10.238.42.2"}]},
    }))
    profile.chmod(0o600)
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(("FASTPEER_", "FASTP2P_")) and not k.lower().endswith("_proxy")}
    env.update(HOME=tmp, FASTP2P_NEAR_NAT_PROBE="0", FASTP2P_NAT_TYPE="1")
    cmd = [binary, "run", "--config", str(profile)]
    for args in [["--socks5", "1080"], ["--no-tun", "--forward-tcp", "8080::80"],
                 ["--no-tun", "--background"], ["--no-tun", "--socks5", "65536"],
                 ["--allow-tcp", "client-b:22"], ["--no-tun", "--allow-tcp", "*:22"],
                 ["--no-tun", "--allow-tcp", "10.238.42.2:22"],
                 ["--no-tun", "--allow-tcp", "client-b:0"],
                 ["--no-tun", "--allow-udp", "client-b:65536"],
                 ["--no-tun", "--allow-udp", "client-b:9000", "--forward-udp", "9000:client-b:53"],
                 ["--no-tun", "--allow-tcp", "client-b:2222:22"],
                 ["--no-tun", "--allow-tcp", "client-b:1080", "--socks5", "1080"]]:
        assert subprocess.run(cmd + args, cwd=tmp, env=env, capture_output=True, timeout=5).returncode == 2
    inbound = subprocess.run(cmd + ["--no-tun", "--allow-tcp", "example-mac:22",
                                    "--allow-udp", "example-mac:22", "--run-seconds", "1"],
                             cwd=tmp, env=env, capture_output=True, timeout=6)
    # The mock gateway accepts TCP but never completes login before the deadline.
    assert inbound.returncode == 1 and b"inbound TCP 22 allowed from mesh node example-mac" in inbound.stderr
    assert b"Client failed" in inbound.stderr
    assert b"inbound UDP 22 allowed from mesh node example-mac" in inbound.stderr
    assert b"no-TUN SOCKS5" not in inbound.stderr
    with tcp_listener() as probe:
        endpoint = probe.getsockname()
    start = cmd + ["--no-tun", "--socks5", str(endpoint[1])]
    conflict = subprocess.run(start + ["--forward-tcp", f"{busy.getsockname()[1]}:client-b:80"],
                              cwd=tmp, env=env, capture_output=True, timeout=5)
    assert conflict.returncode and b"Cannot bind no-TUN" in conflict.stderr
    proc = subprocess.Popen(start, cwd=tmp, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        for _ in range(150):
            if proc.poll() is not None:
                raise AssertionError("foreground client exited before handshake")
            try:
                client = socket.create_connection(endpoint, timeout=1)
                break
            except OSError:
                time.sleep(0.02)
        else:
            raise AssertionError("no loopback listener")
        with client:
            client.sendall(bytes([5, 1, 0, 5, 1, 0, 1, 10, 238, 42, 9, 0, 80]))
            assert client.recv(12, socket.MSG_WAITALL) == bytes([5, 0, 5, 2, 0, 1, 0, 0, 0, 0, 0, 0])
        proc.send_signal(signal.SIGTERM)
        out, err = proc.communicate(timeout=4)
        assert proc.returncode == 0 and b"no-TUN SOCKS5" in err
        assert b"TUN interface ready" not in out and b"firewall:" not in out
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
    print("PASS foreground no-TUN CLI, uid", os.geteuid())
