package main

import (
	"crypto/rand"
	"encoding/json"
	"math/big"
	"net"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/leeechsh/fastpeer/ui/internal/control"
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
)

// A real private stream, with a deterministic service stand-in. The C server
// and real gateway are tested separately by scripts/test_control.py.
func TestFormActions(t *testing.T) {
	ln, err := net.Listen("unix", filepath.Join(t.TempDir(), "s"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	t.Setenv("FASTP2P_UI_SOCKET", ln.Addr().String())
	requests := make(chan control.Request, 4)
	var mu sync.Mutex
	var subscriber net.Conn
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	go func() {
		for {
			conn, e := ln.Accept()
			if e != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				var req control.Request
				if json.NewDecoder(c).Decode(&req) != nil {
					return
				}
				if req.Op == "watch" {
					mu.Lock()
					subscriber = c
					json.NewEncoder(c).Encode(map[string]any{"ok": true, "status": control.Status{State: "stopped"}})
					mu.Unlock()
					<-stop
					return
				}
				requests <- req
				json.NewEncoder(c).Encode(map[string]bool{"ok": true})
			}(conn)
		}
	}()
	app := nsgotest.Start(t, func(cx *core.Scope) core.Node { return screen(cx, newModel(cx)) }, nsgotest.Size(480, 640))
	app.WaitUntil(3*time.Second, func() bool { return app.Exists("text:已断开") })
	// The account login comes first; the self-hosted gateway form is one press away.
	if !app.Exists("text:使用 Microsoft 登录") || app.Exists("id:server") {
		t.Fatal("the Microsoft login is not the default")
	}
	app.Press("id:use-token")
	app.Press("id:save")
	if !app.Exists("text:请输入主机和端口，例如 vpn.example.com:27183") {
		t.Fatal("address validation not shown")
	}
	// The built-in gateway takes accounts only; the service is not asked.
	app.Type("id:server", "FastPeer.cslee.cc:27183")
	app.Press("id:save")
	if !app.Exists("text:" + accountOnly) {
		t.Fatal("a token for the built-in gateway was not refused")
	}
	select {
	case r := <-requests:
		t.Fatalf("asked the service: %+v", r)
	default:
	}
	app.Clear("id:server")
	app.Type("id:server", "localhost:27183")
	n, err := rand.Int(rand.Reader, big.NewInt(9000000000000000))
	if err != nil {
		t.Fatal(err)
	}
	key := n.Add(n, big.NewInt(1000000000000000)).String()
	app.Type("id:token", key)
	app.Press("id:save")
	take := func(op string) control.Request {
		t.Helper()
		select {
		case r := <-requests:
			if r.Op != op {
				t.Fatal("unexpected action")
			}
			return r
		case <-time.After(3 * time.Second):
			t.Fatal("action timed out")
		}
		return control.Request{}
	}
	r := take("configure")
	if r.Token != key || r.Host != "localhost" || r.Port != 27183 {
		t.Fatal("incorrect configuration request")
	}
	app.WaitUntil(time.Second, func() bool { return app.Exists("text:操作已提交") })
	app.Press("id:toggle")
	take("connect")
	mu.Lock()
	json.NewEncoder(subscriber).Encode(map[string]any{"ok": true, "status": control.Status{State: "online", Wanted: true, Configured: true, Host: "localhost", Port: 27183, CanPing: true, Peers: []control.Peer{{Name: "sample-peer", Link: "direct", RTTUs: 4250, Traffic: &control.Traffic{}}}}})
	mu.Unlock()
	app.WaitUntil(time.Second, func() bool {
		return app.Exists("text:已登录网关") && app.Exists("text:断开连接") && app.Exists("id:ping-all") && app.Exists("id:ping-sample-peer") && app.Exists("label:sample-peer  ·  直连 · 4.25 ms")
	})
	app.WaitUntil(time.Second, func() bool { return app.Exists("text:操作已提交") })
	// The same peer over another path.
	mu.Lock()
	err = json.NewEncoder(subscriber).Encode(map[string]any{"ok": true, "status": control.Status{
		State: "online", Wanted: true, Configured: true, CanPing: true, Peers: []control.Peer{
			{Name: "sample-peer", Link: "relay", RTTUs: 9500, Traffic: &control.Traffic{LastTx: "site"}},
		},
	}})
	mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	app.WaitUntil(time.Second, func() bool {
		return app.Exists("label:sample-peer  ·  站点中继 · 9.50 ms") && app.Exists("label:最近发送 · 中继站点") &&
			!app.Exists("label:sample-peer  ·  直连 · 4.25 ms")
	})
	app.Press("id:toggle")
	take("disconnect")

	if app.Exists("id:no-tun") {
		t.Fatal("older service exposes mode switch")
	}
	publish := func(s control.Status) {
		mu.Lock()
		defer mu.Unlock()
		if err := json.NewEncoder(subscriber).Encode(map[string]any{"ok": true, "status": s}); err != nil {
			t.Fatal(err)
		}
	}
	publish(control.Status{State: "online", Mode: "tun", SocksPort: 11080, Wanted: true, Configured: true})
	app.WaitUntil(time.Second, func() bool { return app.Exists("id:no-tun") && app.Exists("text:切换到无 TUN 并重连") })
	app.Press("id:no-tun")
	if r := take("setMode"); r.Mode != "no-tun" || r.SocksPort != 11080 || !r.Reconnect {
		t.Fatal("bad no-TUN request")
	}
	publish(control.Status{State: "online", Mode: "no-tun", SocksPort: 11080, SocksListening: true, Wanted: true, Configured: true})
	app.WaitUntil(time.Second, func() bool { return app.Exists("id:tun") && app.Exists("text:操作已提交") })
	app.Press("id:tun")
	if r := take("setMode"); r.Mode != "tun" || r.SocksPort != 0 || !r.Reconnect {
		t.Fatal("bad TUN request")
	}

	// A service snapshot drives the rule list, with an isolated editor draft.
	if app.Exists("id:forwards") {
		t.Fatal("older service advertised forward management")
	}
	s := control.Status{State: "online", Configured: true, Wanted: true, ForwardRevision: "first", Peers: []control.Peer{{Name: "sample-peer"}}}
	publish(s)
	app.WaitUntil(time.Second, func() bool { return app.Exists("id:forwards") && app.Exists("text:操作已提交") })
	app.Press("id:forwards")
	app.Press("id:forward-add")
	app.Type("id:forward-name", "auto-ssh")
	app.Type("id:forward-listen", "2222")
	app.Press("id:forward-choose")
	app.Press("id:forward-peer-sample-peer")
	app.Type("id:forward-port", "22")
	app.Press("id:forward-save")
	add := take("forward")
	if add.Action != "add" || add.Revision != "first" || add.Rule == nil || add.Rule.Host != "127.0.0.1" || add.Rule.Listen != 2222 || add.Rule.Port != 22 || add.Rule.Peer != "sample-peer" || add.Rule.Via != "quic" {
		t.Fatal("incorrect forward form")
	}
	s.ForwardRevision = "second"
	s.Forwards = []control.Forward{*add.Rule}
	s.Forwards[0].State, s.Forwards[0].Via = "direct", "tcp" // an old rule keeps its setting
	publish(s)
	app.WaitUntil(time.Second, func() bool { return app.Exists("id:forward-edit-1") })
	app.Press("id:forward-edit-1")
	app.Press("id:forward-save")
	if r := take("forward"); r.Action != "edit" || r.Index != 1 || r.Rule.Via != "tcp" || r.Revision != "second" {
		t.Fatal("incorrect edit")
	}
	app.WaitUntil(time.Second, func() bool { return app.Exists("id:forward-toggle-1") })
	app.Press("id:forward-toggle-1")
	if r := take("forward"); r.Action != "disable" || r.Index != 1 {
		t.Fatal("incorrect toggle")
	}
	app.WaitUntil(time.Second, func() bool { return app.Exists("text:操作已提交") })
	app.Press("id:forward-delete-1")
	app.Press("id:forward-keep-1")
	app.Press("id:forward-delete-1")
	app.Press("id:forward-confirm-1")
	if r := take("forward"); r.Action != "delete" || r.Index != 1 {
		t.Fatal("incorrect delete")
	}
	if app.Exists("id:forward-mesh") {
		t.Fatal("mesh shown on old service")
	}
	s.Mode, s.MeshForward, s.Forwards, s.ForwardRevision = "no-tun", true, nil, "third"
	publish(s)
	app.WaitUntil(time.Second, func() bool { return app.Exists("id:forward-mesh") })
	app.Press("id:forward-mesh")
	for _, field := range []string{"host", "bind-::1"} {
		if app.Exists("id:forward-" + field) {
			t.Fatal("other field in mesh form", field)
		}
	}
	app.Type("id:forward-name", "mesh")
	app.Type("id:forward-listen", "2200")
	app.Type("id:forward-peer", "10.0.0.2")
	app.Type("id:forward-port", "22")
	app.Press("id:forward-save")
	if r := take("forward"); r.Rule == nil || r.Rule.Via != "mesh" || r.Rule.Host != "" || r.Rule.Peer != "10.0.0.2" || r.Revision != "third" {
		t.Fatal("bad mesh rule")
	}
	app.WaitUntil(time.Second, func() bool { return app.Exists("id:forward-mesh") })
	app.Press("id:forward-back")
	// A reconnected daemon can grant less access. Never leave the old
	// credential fields, service actions or connect button mounted.
	mu.Lock()
	err = json.NewEncoder(subscriber).Encode(map[string]any{"ok": true, "status": control.Status{
		State: "online", ReadOnly: true, Mode: "no-tun", Node: "viewer-node", LocalIP: "10.20.30.40",
		Peers: []control.Peer{{Name: "visible-peer", Link: "relay"}},
	}})
	mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	app.WaitUntil(time.Second, func() bool {
		return app.Exists("text:"+readOnlyNotice) && app.Exists("label:visible-peer  ·  站点中继") &&
			app.Exists("text:本机组网 IP：10.20.30.40")
	})
	for _, id := range []string{"server", "token", "save", "toggle", "service", "uninstall", "no-tun", "tun", "socks-port", "forwards"} {
		if app.Exists("id:" + id) {
			t.Fatalf("read-only form exposes %s", id)
		}
	}
	mu.Lock()
	err = json.NewEncoder(subscriber).Encode(map[string]any{"ok": true, "status": control.Status{State: "stopped", ReadOnly: true}})
	mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	app.WaitUntil(time.Second, func() bool {
		return app.Exists("text:已断开") && !app.Exists("text:本机组网 IP：10.20.30.40")
	})
}
