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
	app.Press("id:save")
	if !app.Exists("text:请输入主机和端口，例如 vpn.example.com:27183") {
		t.Fatal("address validation not shown")
	}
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
	json.NewEncoder(subscriber).Encode(map[string]any{"ok": true, "status": control.Status{State: "online", Wanted: true, Configured: true, Host: "localhost", Port: 27183, CanPing: true, Peers: []control.Peer{{Name: "sample-peer", Link: "direct", RTTUs: 4250}}}})
	mu.Unlock()
	app.WaitUntil(time.Second, func() bool {
		return app.Exists("text:已登录网关") && app.Exists("text:断开连接") && app.Exists("id:ping-all") && app.Exists("id:ping-sample-peer") && app.Exists("text:sample-peer  ·  直连 · 4.25 ms")
	})
	app.WaitUntil(time.Second, func() bool { return app.Exists("text:操作已提交") })
	// Same peer, same ready tunnel, new preferred and observed data path.
	mu.Lock()
	err = json.NewEncoder(subscriber).Encode(map[string]any{"ok": true, "status": control.Status{
		State: "online", Wanted: true, Configured: true, CanPing: true, Peers: []control.Peer{
			{Name: "sample-peer", Link: "direct", RTTUs: 4250, Traffic: &control.Traffic{Preferred: "site", LastTx: "node"}},
		},
	}})
	mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	app.WaitUntil(time.Second, func() bool {
		return app.Exists("text:sample-peer  ·  私有站点") && app.Exists("text:最近发送 · 节点中继") &&
			!app.Exists("text:sample-peer  ·  直连 · 4.25 ms")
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
		return app.Exists("text:"+readOnlyNotice) && app.Exists("text:visible-peer  ·  中继") &&
			app.Exists("text:本机组网 IP：10.20.30.40")
	})
	for _, id := range []string{"server", "token", "save", "toggle", "service", "uninstall", "no-tun", "tun", "socks-port"} {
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
