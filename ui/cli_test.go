package main

import (
	"bytes"
	"encoding/json"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/leeechsh/fastpeer/ui/internal/control"
	"github.com/leeechsh/fastpeer/ui/internal/service"
)

// fakeControl answers like the C service: configure saves, connect goes online.
func fakeControl(t *testing.T, readOnly bool) *[]control.Request {
	t.Helper()
	ln, err := net.Listen("unix", filepath.Join(t.TempDir(), "s"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	t.Setenv("FASTP2P_UI_SOCKET", ln.Addr().String())
	old := inspect
	t.Cleanup(func() { inspect = old })
	inspect = func() service.State { return service.State{Checked: true, Installed: true} }
	var mu sync.Mutex
	var got []control.Request
	state := control.Status{State: "stopped", ReadOnly: readOnly, Mode: "tun", SocksPort: 1080}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			var r control.Request
			if json.NewDecoder(c).Decode(&r) == nil {
				mu.Lock()
				got = append(got, r)
				reply := map[string]any{"ok": true}
				switch r.Op {
				case "setMode":
					state.Mode = r.Mode
					if r.SocksPort != 0 {
						state.SocksPort = r.SocksPort
					}
				case "configure":
					if r.Host == "bad.example" {
						reply = map[string]any{"ok": false, "error": "请为此服务器输入 Token"}
					} else {
						state.Host, state.Port, state.Configured = r.Host, r.Port, true
					}
				case "ping":
					for i := range state.Peers {
						if r.All || state.Peers[i].Name == r.Peer {
							state.Peers[i].Link, state.Peers[i].RTTUs = "relay", 4250 // it connects
						}
					}
				case "connect":
					state.CanPing = true
					state.State, state.Wanted, state.Node = "online", true, "lab-node"
					state.LocalIP = "10.1.1.1"
					online := true
					state.Peers = []control.Peer{{Name: "peer-a", IP: "10.1.1.2", Link: "none", GatewayOnline: &online, Traffic: &control.Traffic{}}}
				}
				reply["status"] = state
				mu.Unlock()
				json.NewEncoder(c).Encode(reply)
			}
			c.Close()
		}
	}()
	return &got
}

func run(t *testing.T, input string, args ...string) (int, string, string) {
	t.Helper()
	var out, errs bytes.Buffer
	handled, code := runCLI(args, strings.NewReader(input), &out, &errs)
	if !handled {
		t.Fatal("not handled")
	}
	return code, out.String(), errs.String()
}

func TestCLI(t *testing.T) {
	got := fakeControl(t, false)
	token := "4" + strings.Repeat("2", 15)
	code, out, errs := run(t, token+"\n", "configure", "--server", "gw.example.test", "--token-stdin")
	if code != 0 || !strings.Contains(out, "gw.example.test:27183") || strings.Contains(out+errs, token) {
		t.Fatalf("%d %q %q", code, out, errs)
	}
	if len(*got) != 2 || (*got)[0].Op != "status" {
		t.Fatal("missing permission check")
	}
	if r := (*got)[1]; r.Op != "configure" || r.Host != "gw.example.test" || r.Port != 27183 || r.Token != token {
		t.Fatalf("%+v", r)
	}
	if code, _, errs = run(t, "123\n", "configure", "--server", "gw.example.test", "--token-stdin"); code == 0 || !strings.Contains(errs, "16 位") {
		t.Fatal("short token accepted")
	}
	if code, _, errs = run(t, "", "configure", "--server", "bad.example:443", "--token-stdin"); code == 0 || !strings.Contains(errs, "请为此服务器输入 Token") {
		t.Fatal("service error not shown")
	}
	if code, _, _ = run(t, "", "configure"); code == 0 {
		t.Fatal("missing server accepted")
	}
	// The built-in gateway takes accounts only: no token is even read.
	before := len(*got)
	for _, server := range []string{"fastpeer.cslee.cc", "FastPeer.cslee.cc:27183"} {
		if code, _, errs = run(t, token+"\n", "configure", "--server", server, "--token-stdin"); code == 0 || !strings.Contains(errs, "只能用账号登录") || !strings.Contains(errs, "login") {
			t.Fatalf("%s: %d %q", server, code, errs)
		}
	}
	if len(*got) != before {
		t.Fatalf("asked the service: %+v", (*got)[before:])
	}
	code, out, _ = run(t, "", "connect", "--wait", "3")
	if code != 0 || !strings.Contains(out, "已登录网关 · lab-node") || !strings.Contains(out, "peer-a  10.1.1.2  ·  待用") {
		t.Fatalf("%d %q", code, out)
	}
	if code, out, _ = run(t, "", "status"); code != 0 || !strings.Contains(out, "网关：gw.example.test:27183") ||
		!strings.Contains(out, "本机组网 IP：10.1.1.1") {
		t.Fatal(out)
	}
	if code, _, _ = run(t, "", "nonsense"); code != 2 {
		t.Fatal("unknown command accepted")
	}
	if handled, _ := runCLI(nil, nil, nil, nil); handled {
		t.Fatal("no arguments must open the interface")
	}
}

func TestForwardCLICompatibility(t *testing.T) {
	if !cliCommand("forward") {
		t.Fatal("forward must dispatch from the tray executable")
	}
	for _, viewer := range []bool{false, true} {
		got := fakeControl(t, viewer)
		code, _, msg := run(t, "", "forward", "delete", "example")
		if code != 1 || len(*got) != 1 || (*got)[0].Op != "status" || !strings.Contains(msg, map[bool]string{true: "只读", false: "升级后台"}[viewer]) {
			t.Fatal("unexpected operation with unsupported daemon or viewer access")
		}
	}
	duplicates := []control.Forward{{Name: "db"}, {Name: "db"}}
	if _, err := forwardIndex(duplicates, "db"); err == nil {
		t.Fatal("ambiguous rule accepted")
	}
	if id, err := forwardIndex(duplicates, "#2"); err != nil || id != 2 {
		t.Fatal(id, err)
	}
}

func TestSplitServer(t *testing.T) {
	for in, want := range map[string]string{
		"vpn.example.com":     "vpn.example.com 27183",
		"vpn.example.com:443": "vpn.example.com 443",
		"[2001:db8::1]:27183": "2001:db8::1 27183",
		"2001:db8::1":         "2001:db8::1 27183",
		" 192.0.2.1:8443 ":    "192.0.2.1 8443",
	} {
		h, p, err := splitServer(in)
		if err != nil || h+" "+strconv.Itoa(p) != want {
			t.Fatalf("%q: %s %d %v", in, h, p, err)
		}
	}
	for _, bad := range []string{"", "host:0", "host:x", ":27183"} {
		if _, _, err := splitServer(bad); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
}

func TestFastPeerVersionWithoutBackend(t *testing.T) {
	t.Setenv("FASTP2P_UI_SOCKET", filepath.Join(t.TempDir(), "absent"))
	code, out, errs := run(t, "", "--version")
	if code != 0 || out != productLabel+"\n" || !strings.HasPrefix(out, "FastPeer ") || errs != "" {
		t.Fatalf("version = %d %q %q", code, out, errs)
	}
}

func TestReadOnlyCLI(t *testing.T) {
	got := fakeControl(t, true)
	code, out, _ := run(t, "", "status")
	if code != 0 || !strings.Contains(out, readOnlyNotice) || strings.Contains(out, "Token") {
		t.Fatal("missing read-only status or misleading setup prompt")
	}
	var stdout, stderr bytes.Buffer
	secret := strings.NewReader("must not be consumed")
	_, code = runCLI([]string{"configure", "--server", "invalid.example", "--token-stdin"}, secret, &stdout, &stderr)
	if code == 0 || !strings.Contains(stderr.String(), readOnlyNotice) || int64(secret.Len()) != secret.Size() {
		t.Fatal("read-only configure should fail before requesting a secret")
	}
	if len(*got) != 2 || (*got)[1].Op != "status" {
		t.Fatal("unexpected write request")
	}
}

func TestPingCLI(t *testing.T) {
	got := fakeControl(t, false)
	if code, _, _ := run(t, "", "ping", "--all"); code == 0 {
		t.Fatal("old service accepted ping")
	}
	if code, _, err := run(t, "", "connect"); code != 0 {
		t.Fatal(err)
	}
	for _, target := range []string{"peer-a", "10.1.1.2", "--all"} {
		code, out, err := run(t, "", "ping", target)
		if code != 0 || !strings.Contains(out, "站点中继 · 4.25 ms") {
			t.Fatalf("%s: %q %q", target, out, err)
		}
		req := (*got)[len(*got)-2]
		if req.Op != "ping" || req.All != (target == "--all") || (!req.All && req.Peer != "peer-a") {
			t.Fatalf("bad ping: %+v", req)
		}
	}
	if code, _, _ := run(t, "", "ping", "unknown"); code == 0 {
		t.Fatal("unknown peer accepted")
	}
}

func TestModeCLI(t *testing.T) {
	got := fakeControl(t, false)
	if code, out, _ := run(t, "", "mode"); code != 0 || !strings.Contains(out, "TUN（系统网卡）") {
		t.Fatal(out)
	}
	for _, args := range [][]string{{"mode", "auto"}, {"mode", "tun", "--port", "1080"}, {"mode", "no-tun", "--port", "1023"}, {"mode", "no-tun", "--port", "65536"}} {
		if code, _, _ := run(t, "", args...); code != 2 {
			t.Fatal(args)
		}
	}
	if code, out, _ := run(t, "", "mode", "no-tun", "--port", "11080", "--reconnect"); code != 0 || !strings.Contains(out, "127.0.0.1:11080（未监听）") {
		t.Fatal(out)
	}
	if r := (*got)[len(*got)-2]; r.Op != "setMode" || r.Mode != "no-tun" || r.SocksPort != 11080 || !r.Reconnect {
		t.Fatal("incorrect mode command")
	}
	if code, out, _ := run(t, "", "mode", "tun"); code != 0 || !strings.Contains(out, "TUN（系统网卡）") {
		t.Fatal(out)
	}
}
func TestModeReadOnly(t *testing.T) {
	got := fakeControl(t, true)
	if code, _, _ := run(t, "", "mode", "no-tun"); code != 1 || len(*got) != 1 || (*got)[0].Op != "status" {
		t.Fatal("viewer tried to change mode")
	}
}

func TestMeshForwardDisplay(t *testing.T) {
	offline := false
	peers := []control.Peer{{Name: "remote", IP: "10.0.0.2", Link: "relay", GatewayOnline: &offline, Traffic: &control.Traffic{}}}
	f := control.Forward{Name: "db", Bind: "127.0.0.1", Listen: 15432, Port: 5432, Peer: "10.0.0.2", Protocol: "tcp", Via: "mesh", State: "listening"}
	if forwardRoute(f) != "127.0.0.1:15432 → 10.0.0.2:5432" || forwardLabel(f, peers) != "db · 监听中 · 站点中继 · TCP / Mesh" {
		t.Fatal(forwardLabel(f, peers))
	}
	f.Peer, peers[0].Link = "remote", "none"
	if !strings.Contains(forwardLabel(f, peers), "离线") {
		t.Fatal("missing offline peer")
	}
	f.Via = "tcp"
	if got := forwardLabel(f, peers); got != "db · 监听中，使用时连接 · TCP" {
		t.Fatal(got)
	}
	f.Via, f.State = "mesh", "paused"
	if got := forwardLabel(f, peers); strings.Contains(got, "离线") || !strings.Contains(got, "已暂停") {
		t.Fatal("paused rule reported as active")
	}
}

// Everybody sees that the device waits for a login, and what to run.
func TestSignedOutStatus(t *testing.T) {
	for _, s := range []control.Status{
		{State: "stopped", SignedOut: true},
		{State: "stopped", SignedOut: true, ReadOnly: true},
	} {
		var out bytes.Buffer
		printStatus(&out, s)
		if !strings.Contains(out.String(), "状态：尚未登录") || !strings.Contains(out.String(), "fastpeer login") {
			t.Fatal(out.String())
		}
	}
	// The installer looks for this line.
	var out bytes.Buffer
	printStatus(&out, control.Status{State: "stopped", SignedOut: true})
	if !strings.Contains(out.String(), "\n配置：尚未") {
		t.Fatal(out.String())
	}
	if got := stateText(control.Status{State: "stopped", Configured: true}, service.State{}); got != "已断开" {
		t.Fatal(got)
	}
}
