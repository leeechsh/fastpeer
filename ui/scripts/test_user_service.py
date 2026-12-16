"""Private POSIX user installation. Run with a TUI binary, core and test gateway."""
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess as sp
import sys
import tempfile
import time


def check(condition, message):
    if not condition:
        raise AssertionError(message)


def wait_for(predicate, description):
    for _ in range(100):
        if predicate():
            return
        time.sleep(.1)
    raise AssertionError(description)


def main(ui, core, gateway):
    os.umask(0o077)
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="fpu-") as td:
        root = Path(td)
        base = root / ".local/share/fastpeer/standalone"
        base.mkdir(parents=True)
        (base / ".installed").touch()
        shutil.copy2(ui, base / "fastpeer")
        shutil.copy2(core, base / "real")
        # Simulate one early crash. Count launches without signalling any process by name.
        wrapper = base / "fastp2p"
        wrapper.write_text("""#!/bin/sh
if [ "$1" = control ]; then
  echo start >> launches
  if [ ! -f crashed ]; then touch crashed; exit 17; fi
fi
exec "$(dirname "$0")/real" "$@"
""")
        wrapper.chmod(0o700)
        cli = root / "fastpeer"
        cli.symlink_to(base / "fastpeer")
        env = dict(HOME=td, PATH=os.environ["PATH"], FASTP2P_NEAR_NAT_PROBE="0",
                   FASTP2P_UI_SOCKET=str(root / "unrelated.sock"))

        def run(*args, success=True):
            p = sp.run([cli, *args], env=env, cwd=root, capture_output=True, text=True,
                       stdin=sp.DEVNULL, timeout=24, start_new_session=True)
            check((p.returncode == 0) == success, f"{args[0]} returned {p.returncode}")
            return p.stdout

        def launches():
            return len((base / "launches").read_text().splitlines())

        sp.run([gateway, "init", "-dir", "data", "-host", "127.0.0.1", "-listen", "127.0.0.1"],
               cwd=root, capture_output=True, check=True, timeout=10)
        data = root / "data"
        cfg = json.loads((data / "client.json").read_text())
        cfg["network"].update(AutoNode=False, Node="testUser", AutoPortMapping=False,
                              UDPSTUNServers=[], TCPSTUNServers=[], TCPNatProbe="")
        cfg["apps"] = []
        (base / "user.json").write_text(json.dumps(cfg))
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        gw = sp.Popen([gateway, "serve", "-config", "data/gateway.json", "-punch-roles=false"],
                      cwd=root, stdin=sp.DEVNULL, stdout=sp.DEVNULL, stderr=sp.DEVNULL)
        try:
            run("--user-setup", "no-tun", "0")
            check("已停止" in run("status"), "stopped status")
            run("start")
            run("start")
            check(launches() == 2, "crash recovery / duplicate start")
            check((base / "control.sock").stat().st_mode & 0o777 == 0o600, "socket permissions")
            check(gw.poll() is None, "test gateway stopped")
            run("mode", "no-tun", "--port", str(port))
            run("connect", "--wait", "12")
            check(str(port) in run("mode"), "saved port")
            run("forward", "list")
            run("restart")
            check(launches() == 3 and str(port) in run("mode"), "restart")
            wait_for(lambda: "已登录网关" in run("status"), "reconnect")
            run("disconnect")
            run("restart")
            check(not json.loads((base / "user.json.ui-state").read_text())["connect"], "disconnect intent")
            check("no-tun" in (base / "user.json.ui-state").read_text(), "mode persistence")
            run("status")
            check("重启核心" in run("logs"), "supervisor diagnostics")
            with (root / "tail").open("w") as output:
                follow = sp.Popen([cli, "logs", "-f"], cwd=root, env=env, stdout=output, stderr=sp.DEVNULL)
                try:
                    wait_for(lambda: (root / "tail").stat().st_size > 0, "log tail")
                    before = (root / "tail").stat().st_size
                    run("stop")
                    wait_for(lambda: (root / "tail").stat().st_size > before, "follow stop")
                finally:
                    follow.terminate()
                    follow.wait(timeout=5)
            check(not (base / "control.sock").exists(), "socket cleanup")
            run("stop")
            print("PASS private daemon, crash recovery, duplicate start, login, restart, mode, disconnect, logs, stop")
        finally:
            try:
                run("stop")
            finally:
                gw.terminate()
                gw.wait(timeout=5)


if __name__ == "__main__":
    main(*(Path(a).resolve() for a in sys.argv[1:]))
