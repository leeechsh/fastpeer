#!/usr/bin/env python3
"""Exercise the public mobile SDK against a disposable loopback gateway."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import copy
import socket
import socketserver
import struct
from collections import deque
import resource
import threading
import ctypes as C
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time

parser = argparse.ArgumentParser()
parser.add_argument("library", type=Path)
parser.add_argument("gateway", type=Path, help="path to a local fastp2p-gateway binary")
parser.add_argument("--idle", type=int, default=0, help="extra low-power idle seconds")
parser.add_argument("--vpn", action="store_true", help="use fresh gateway-issued host routes")
parser.add_argument("--route-validator", type=Path, help="Swift RoutePlan test binary (with --vpn)")
args = parser.parse_args()
validator = args.route_validator.resolve() if args.route_validator else None

sdk = C.CDLL(str(args.library.resolve()))
gateway = args.gateway.resolve()
ptr = C.c_void_p
create = sdk.fastp2p_client_create_json
create.argtypes = [C.c_char_p] * 3 + [ptr, ptr, C.POINTER(ptr)]
mobile = sdk.fastp2p_client_set_mobile_state
mobile.argtypes = [ptr, C.c_uint64, C.c_uint]
sdk.fastp2p_client_destroy.restype = None


def check(result):
    if result:
        raise RuntimeError(f"SDK call failed ({result})")


def snapshot(client):
    buf, n = C.create_string_buffer(65536), C.c_size_t()
    check(sdk.fastp2p_client_snapshot(client, buf, len(buf), C.byref(n)))
    return json.loads(buf.value)


def online(client):
    start = time.monotonic()
    while time.monotonic() < start + 35:
        check(sdk.fastp2p_client_step(client, 250))
        if sdk.fastp2p_client_state(client) == 2:
            assert snapshot(client)["gatewayOnline"] == 1
            return round((time.monotonic() - start) * 1000)
    raise TimeoutError("loopback login")


def measure(c, flags):
    check(mobile(c, 1, flags))
    start = time.monotonic()
    steps = 0
    while time.monotonic() < start + 2:
        check(sdk.fastp2p_client_step(c, 250))
        steps += 1
    assert snapshot(c)["gatewayOnline"]
    return round(steps / (time.monotonic() - start), 1)


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        while block := self.request.recv(65536):
            self.request.sendall(block)


def transfer(port):
    data = os.urandom(64 * 1024)
    with socket.create_connection(("127.0.0.1", port), 10) as conn:
        conn.sendall(data)
        buf = bytearray()
        while len(buf) < len(data):
            block = conn.recv(65536)
            if not block:
                raise OSError("peer closed")
            buf.extend(block)
        assert data == buf


def exercise(sender, receiver, ports):
    for protocol, port in ports.items():
        start = time.monotonic()
        with ThreadPoolExecutor(1) as pool:
            while True:
                worker = pool.submit(transfer, port)
                while not worker.done():
                    for c in (receiver, sender):
                        check(sdk.fastp2p_client_step(c, 2))
                try:
                    worker.result()
                    break
                except OSError:
                    if time.monotonic() - start > 35:
                        raise
        print("PASS", protocol, "64 KiB echo ms", round((time.monotonic() - start) * 1000), flush=True)


def data_test(config, target):
    receiver = copy.deepcopy(config)
    receiver["network"]["Node"] = "mobilePeer"
    sender = copy.deepcopy(config)
    ports = {}
    for protocol in ("tcp", "quic"):
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            ports[protocol] = probe.getsockname()[1]
    sender["apps"] = [dict(AppName="loop-" + proto, Protocol="tcp", BindIP="127.0.0.1",
                           SrcPort=port, PeerNode="mobilePeer", DstHost="127.0.0.1",
                           DstPort=target, UnderlayProtocol=proto) for proto, port in ports.items()]
    clients = []
    try:
        for cfg in (receiver, sender):
            c = ptr()
            check(create(json.dumps(cfg).encode(), None, None, None, None, C.byref(c)))
            clients.append(c)
            check(sdk.fastp2p_client_set_enrollment_seed(c, os.urandom(32), C.c_size_t(32)))
            check(mobile(c, 1, 1))
            check(sdk.fastp2p_client_start(c))
            online(c)
        rx, tx = clients
        exercise(tx, rx, ports)
        check(mobile(tx, 2, 0))
        check(mobile(rx, 2, 7))
        check(mobile(tx, 3, 3))
        exercise(tx, rx, ports)
    finally:
        for c in clients:
            sdk.fastp2p_client_destroy(c)


class PacketPort:
    callback = C.CFUNCTYPE(C.c_int, ptr, ptr, C.c_size_t)

    def __init__(self):
        self.outgoing = deque()
        self.incoming = deque()
        self.read = self.callback(self._read)
        self.write = self.callback(self._write)

    def _read(self, _, dest, capacity):
        if not self.outgoing:
            return 0
        packet = self.outgoing.popleft()
        if len(packet) > capacity:
            return -1
        C.memmove(dest, packet, len(packet))
        return len(packet)

    def _write(self, _, source, length):
        self.incoming.append(C.string_at(source, length))
        return 0


def install(c, peer):
    deadline = time.monotonic() + 12
    while not snapshot(c)["installPending"]:
        if time.monotonic() > deadline:
            raise TimeoutError("no mobile topology")
        check(sdk.fastp2p_client_step(c, 30))
    status = snapshot(c)
    assert status["admitted"] and not status["ipReady"] and status["routes"] == [peer + "/32"]
    if validator:
        subprocess.run([validator, "--snapshot"], input=json.dumps(status).encode(), check=True)
    epoch = status["routeEpoch"]
    assert sdk.fastp2p_client_confirm_routes(c, C.c_uint64(epoch - 1), 1) == -3
    check(sdk.fastp2p_client_confirm_routes(c, C.c_uint64(epoch), 1))
    assert snapshot(c)["ipReady"] and not snapshot(c)["installPending"]
    print("PASS fresh host routes and stale completion rejection", epoch, flush=True)


def packet_test(config):
    ports = [PacketPort(), PacketPort()]
    clients = []
    names = ["mobilePhoneA", "mobilePhoneB"]
    ips = ["10.78.0.1", "10.78.0.2"]
    try:
        for i, port in enumerate(ports):
            cfg = copy.deepcopy(config)
            cfg["network"]["Node"] = names[i]
            cfg["sdwan"] = dict(Subnet="10.78.0.0/24", Address=ips[i],
                                Peers=[dict(Node=names[1-i], Address=ips[1-i])])
            if args.vpn:
                del cfg["sdwan"]
            c = ptr()
            check(create(json.dumps(cfg).encode(), None, None, None, None, C.byref(c)))
            clients.append(c)
            if args.vpn:
                check(sdk.fastp2p_client_set_enrollment_seed(c, os.urandom(32), C.c_size_t(32)))
                check(sdk.fastp2p_client_enable_mobile_vpn(c))
            check(sdk.fastp2p_client_set_ip_io(c, port.read, port.write, None))
            check(mobile(c, 1, 1))
            check(sdk.fastp2p_client_start(c))
            online(c)
            if args.vpn:
                install(c, ips[1-i])
            status = snapshot(c)
            assert status["ipReady"] and not status["tunActive"]
            assert status["localIP"] == ips[i] and ips[1-i] + "/32" in status["routes"]
        for gen in (1, 2):
            if gen > 1:
                check(mobile(clients[0], gen, 9))
                assert not snapshot(clients[0])["ipReady"]
                check(mobile(clients[0], gen, 7))
                online(clients[0])
                if args.vpn:
                    install(clients[0], ips[1])
            for i in (0, 1):
                hdr = bytes.fromhex("450000300001000040110000")
                hdr += socket.inet_aton(ips[i]) + socket.inet_aton(ips[1-i])
                total = sum(struct.unpack("!10H", hdr))
                while total >> 16:
                    total = (total & 65535) + (total >> 16)
                hdr = hdr[:10] + struct.pack("!H", total ^ 65535) + hdr[12:]
                packet = hdr + bytes.fromhex("12342345001c0000") + os.urandom(20)
                start = time.monotonic()
                sent = 0
                while packet not in ports[1-i].incoming:
                    elapsed = time.monotonic() - start
                    if elapsed > 20:
                        raise TimeoutError("external IP delivery")
                    if elapsed >= sent * 0.2:
                        ports[i].outgoing.append(packet)
                        sent += 1
                    for c in clients:
                        check(sdk.fastp2p_client_step(c, 3))
                print("PASS external IPv4", gen, i, "attempts", sent, flush=True)
            for i, c in enumerate(clients):
                assert any(p["link"] == "direct" for p in snapshot(c)["peers"])
                check(sdk.fastp2p_client_probe_peer(c, names[1-i].encode()))
    finally:
        for c in clients:
            sdk.fastp2p_client_destroy(c)


def verify(config):
    config["network"].update(Node="mobileLab", AutoNode=False, AutoPortMapping=False,
                             UDPSTUNServers=[], TCPSTUNServers=[], TCPNatProbe="")
    c = ptr()
    check(create(json.dumps(config).encode(), None, None, None, None, C.byref(c)))
    try:
        check(sdk.fastp2p_client_set_enrollment_seed(c, os.urandom(32), C.c_size_t(32)))
        check(mobile(c, 1, 1))
        check(sdk.fastp2p_client_start(c))
        first = online(c)
        print("online ms", first, "client bytes", snapshot(c)["clientBytes"], flush=True)
        rates = [measure(c, flags) for flags in (1, 3, 7, 1)]
        print("steps/s foreground, locked, low power, foreground", rates, flush=True)
        assert rates[1] < 15 and rates[2] < 10 and rates[2] < rates[0]
        assert not snapshot(c)["transportRestarts"]
        if args.idle > 0:
            check(mobile(c, 1, 7))
            start = time.monotonic()
            steps = 0
            while time.monotonic() < start + args.idle:
                check(sdk.fastp2p_client_step(c, 250))
                assert sdk.fastp2p_client_state(c) == 2
                steps += 1
            print("PASS sustained low power", args.idle, "seconds, steps", steps, flush=True)
            check(mobile(c, 1, 1))
        restored = []
        for gen in range(2, 8):
            start = time.monotonic()
            if gen % 2:
                check(mobile(c, gen, 0))
                check(mobile(c, gen, 9))
                assert not snapshot(c)["gatewayOnline"] and snapshot(c)["paused"]
                assert not sdk.fastp2p_client_public_port(c)
            check(mobile(c, gen, 1))
            check(mobile(c, gen, 1))
            assert mobile(c, gen - 1, 0) == -3
            online(c)
            restored.append(round((time.monotonic() - start) * 1000))
            assert snapshot(c)["transportRestarts"] == gen - 1
        print("handover/recovery ms", restored, flush=True)
        check(mobile(c, 8, 9))
        check(sdk.fastp2p_client_stop(c))
        check(mobile(c, 9, 1))
        assert sdk.fastp2p_client_step(c, 0) == -3
        assert not snapshot(c)["gatewayOnline"]
        assert not list(Path.cwd().rglob("*.relay-id"))
        print("PASS stop cancels resume, no file identity")
    finally:
        sdk.fastp2p_client_destroy(c)
    packet_test(config)
    with socketserver.ThreadingTCPServer(("127.0.0.1", 0), Echo) as echo:
        threading.Thread(target=echo.serve_forever, daemon=True).start()
        try:
            data_test(config, echo.server_address[1])
        finally:
            echo.shutdown()


with tempfile.TemporaryDirectory(prefix="mobile-loopback-") as tmp:
    old = os.getcwd()
    os.chdir(tmp)
    try:
        subprocess.run([gateway, "init", "-dir", "data", "-host", "127.0.0.1", "-listen", "127.0.0.1"],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if args.vpn:
            devices = [{"node": "mobilePhoneA", "address": "10.78.0.1"},
                       {"node": "mobilePhoneB", "address": "10.78.0.2", "routes": ["10.55.0.0/24"]}]
            plan = dict(revision=1, subnet="10.78.0.0/24", mode="mesh", devices=devices)
            Path("data/overlay.json").write_text(json.dumps({"home": plan}))
        with subprocess.Popen([gateway, "serve", "-config", "data/gateway.json"],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as server:
            try:
                time.sleep(0.6)
                if server.poll() is not None:
                    raise RuntimeError("isolated gateway unavailable")
                verify(json.loads(Path("data/client.json").read_text()))
                print("host harness peak RSS (getrusage)", resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
            finally:
                server.terminate()
    finally:
        os.chdir(old)
