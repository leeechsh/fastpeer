package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/leeechsh/fastpeer/ui/internal/control"
	"github.com/leeechsh/fastpeer/ui/internal/login"
	"github.com/leeechsh/fastpeer/ui/internal/service"
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
)

// The settings screen signs in with Microsoft, then points the service at the
// account gateway: disconnect, configure with the site's node, connect.
func TestMicrosoftLoginFromSettings(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	key := hex.EncodeToString(pub)

	// The login site, as far as the app sees it.
	var provider string
	mux := http.NewServeMux()
	mux.HandleFunc("GET /login/{provider}", func(w http.ResponseWriter, r *http.Request) {
		provider = r.PathValue("provider")
		q := r.URL.Query()
		http.Redirect(w, r, "http://127.0.0.1:"+q.Get("port")+"/callback?"+url.Values{"state": {q.Get("state")}, "code": {"a-code"}}.Encode(), http.StatusSeeOther)
	})
	var site *httptest.Server
	mux.HandleFunc("POST /api/token", func(w http.ResponseWriter, r *http.Request) {
		var q struct{ Code, Key, Node, Name, Signature string }
		json.NewDecoder(r.Body).Decode(&q)
		sig, _ := hex.DecodeString(q.Signature)
		if q.Key != key || !ed25519.Verify(pub, login.TokenMessage(site.URL, q.Code, q.Key, q.Node, q.Name), sig) {
			w.WriteHeader(400)
			w.Write([]byte(`{"error":"invalid_request"}`))
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"space": "0123456789abcdef", "app": "fastpeer", "node": "settled-name",
			"token": "4815162342108000", "account": map[string]string{"provider": "microsoft", "label": "Ada"}})
	})
	site = httptest.NewServer(mux)
	t.Cleanup(site.Close)
	t.Setenv("FASTPEER_LOGIN_URL", site.URL)
	t.Setenv("FASTPEER_LOGIN_GATEWAY", "gw.example.test:27183")
	openBrowser = func(address string) error {
		go func() {
			if r, err := http.Get(address); err == nil {
				r.Body.Close()
			}
		}()
		return nil
	}
	t.Cleanup(func() { openBrowser = login.Browser })
	browserHere(t, true)

	// The service, connected to a gateway of its own until now.
	ln, err := net.Listen("unix", filepath.Join(t.TempDir(), "s"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	t.Setenv("FASTP2P_UI_SOCKET", ln.Addr().String())
	requests := make(chan control.Request, 16)
	status := control.Status{State: "online", Wanted: true, Configured: true, Node: "this-computer", Host: "own.example.test", Port: 27183}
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
				out := json.NewEncoder(c)
				switch req.Op {
				case "watch", "status":
					out.Encode(map[string]any{"ok": true, "status": status})
					if req.Op == "watch" {
						time.Sleep(time.Hour)
					}
					return
				case "loginSign":
					reply := map[string]any{"ok": true, "key": key}
					if req.Message != "" {
						reply["signature"] = hex.EncodeToString(ed25519.Sign(priv, []byte(req.Message)))
					}
					out.Encode(reply)
					return
				}
				requests <- req
				out.Encode(map[string]bool{"ok": true})
			}(conn)
		}
	}()

	app := nsgotest.Start(t, func(cx *core.Scope) core.Node { return screen(cx, newModel(cx)) }, nsgotest.Size(480, 640))
	app.WaitUntil(3*time.Second, func() bool { return app.Exists("id:login") })
	if !app.Exists("text:登录后，本机加入你账号下的设备网络，不需要 Token。本机现在用 Token 加入了其他网络，登录后会离开那个网络。") {
		t.Fatal("no warning that the current network is left")
	}
	app.Press("id:login")
	var got []control.Request
	for len(got) < 3 {
		select {
		case r := <-requests:
			got = append(got, r)
		case <-time.After(5 * time.Second):
			t.Fatalf("got only %+v", got)
		}
	}
	if provider != "microsoft" {
		t.Fatal("not Microsoft:", provider)
	}
	c := got[1]
	if got[0].Op != "disconnect" || c.Op != "configure" || got[2].Op != "connect" {
		t.Fatalf("order %+v", got)
	}
	if c.Host != "gw.example.test" || c.Port != 27183 || c.Token != "4815162342108000" || c.Node != "settled-name" ||
		c.Account == nil || *c.Account != (control.Account{Site: site.URL, Provider: "microsoft", Label: "Ada"}) {
		t.Fatalf("configure %+v", c)
	}
	app.WaitUntil(3*time.Second, func() bool { return app.Exists("text:已登录 Ada，正在连接") })
}

// browserHere settles whether a browser can open, whatever runs the tests.
func browserHere(t *testing.T, yes bool) {
	before := needsCode
	needsCode = func() bool { return !yes }
	t.Cleanup(func() { needsCode = before })
}

// Without a browser the terminal interface leaves the screen to the address
// and the code. A window has a browser next to it.
func TestTerminalLoginLeavesTheScreen(t *testing.T) {
	if !inTerminal {
		t.Skip("the terminal interface only")
	}
	browserHere(t, false)
	t.Cleanup(func() { afterQuit = nil })
	fakeService(t, service.State{Checked: true, Installed: true}, nil)
	app := nsgotest.Start(t, func(cx *core.Scope) core.Node {
		return screen(cx, initialModel(cx, control.Status{State: "stopped", SignedOut: true}))
	}, nsgotest.Size(480, 640))
	if !app.Exists("text:尚未登录") || afterQuit != nil || app.Exists("id:toggle") {
		t.Fatal("not waiting for a login")
	}
	app.Press("id:login")
	if afterQuit == nil {
		t.Fatal("the login did not take over the terminal")
	}
}

// The terminal interface quits with q alone, which a text field still takes.
func TestTerminalQuitKey(t *testing.T) {
	if !inTerminal {
		t.Skip("the terminal interface only")
	}
	fakeService(t, service.State{Checked: true, Installed: true}, nil)
	app := nsgotest.Start(t, func(cx *core.Scope) core.Node {
		return screen(cx, initialModel(cx, control.Status{State: "stopped"}))
	}, nsgotest.Size(480, 640), nsgotest.Environment(core.Environment{OS: core.OSLinux}))
	app.Press("id:use-token")
	app.Focus("id:server")
	app.Key("q")
	if app.Quits != 0 || app.Find("id:server").Text != "q" {
		t.Fatal("the text field did not take q")
	}
	app.Key("ctrl+q")
	if app.Quits != 0 {
		t.Fatal("Ctrl+Q still quits")
	}
	app.Focus("id:save")
	app.Key("q")
	if app.Quits != 1 {
		t.Fatalf("q quit %d times", app.Quits)
	}
}

func TestLoginGateway(t *testing.T) {
	t.Setenv("FASTPEER_LOGIN_GATEWAY", "")
	if h, p, err := loginGateway("https://login.example.com", ""); h != "login.example.com" || p != 27183 || err != nil {
		t.Fatal(h, p, err)
	}
	if h, p, _ := loginGateway("https://login.example.com", "gw.example.com:443"); h != "gw.example.com" || p != 443 {
		t.Fatal(h, p)
	}
	// The core trusts the certificate of its built-in gateway only by this name.
	if h, p, err := loginGateway(defaultLoginSite, ""); h != "fastpeer.cslee.cc" || p != 27183 || err != nil {
		t.Fatal(h, p, err)
	}
	if !strings.HasPrefix(defaultLoginSite, "https://") {
		t.Fatal("the default site must use HTTPS")
	}
}

// account is a site and a service for one signed-in device. The service takes
// changes only while disconnected, and a moment after it was told to.
type accountRig struct {
	mu      sync.Mutex
	status  control.Status
	ops     []string
	settle  int    // refusals before a change is taken
	broken  string // what the service says to every change
	clock   int64  // the site's, if not the real one
	refuse  int    // status of the site
	logouts int
}

func newAccountRig(t *testing.T) *accountRig {
	x := &accountRig{settle: 1}
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	key := hex.EncodeToString(pub)
	mux := http.NewServeMux()
	var site *httptest.Server
	mux.HandleFunc("POST /api/token", func(w http.ResponseWriter, r *http.Request) {
		var q struct{ Code string }
		json.NewDecoder(r.Body).Decode(&q)
		if q.Code != strings.Repeat("c", 43) {
			w.WriteHeader(400)
			w.Write([]byte(`{"error":"invalid_grant"}`))
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"app": "fastpeer", "node": "settled-name", "token": "4815162342108000",
			"account": map[string]string{"provider": "microsoft", "label": "Ada"}})
	})
	mux.HandleFunc("POST /api/logout", func(w http.ResponseWriter, r *http.Request) {
		x.mu.Lock()
		defer x.mu.Unlock()
		var q struct {
			Key, Signature string
			Time           int64
		}
		json.NewDecoder(r.Body).Decode(&q)
		sig, _ := hex.DecodeString(q.Signature)
		switch {
		case x.refuse != 0:
			w.WriteHeader(x.refuse)
			w.Write([]byte(`{"error":"server_error"}`))
		case q.Key != key || !ed25519.Verify(pub, login.LogoutMessage(site.URL, key, q.Time), sig):
			w.WriteHeader(400)
			w.Write([]byte(`{"error":"invalid_request"}`))
		case x.clock != 0 && q.Time != x.clock:
			w.WriteHeader(400)
			json.NewEncoder(w).Encode(map[string]any{"error": "wrong_time", "time": x.clock})
		default:
			x.logouts++
			w.Write([]byte("{}"))
		}
	})
	site = httptest.NewServer(mux)
	t.Cleanup(site.Close)
	t.Setenv("FASTPEER_LOGIN_URL", site.URL)
	x.status = control.Status{State: "online", Wanted: true, Configured: true, Node: "this-computer", Host: "gw.example.test", Port: 27183,
		Account: &control.Account{Site: site.URL, Provider: "microsoft", Label: "Ada"}}

	ln, err := net.Listen("unix", filepath.Join(t.TempDir(), "s"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	t.Setenv("FASTP2P_UI_SOCKET", ln.Addr().String())
	go func() {
		for {
			c, e := ln.Accept()
			if e != nil {
				return
			}
			var q control.Request
			json.NewDecoder(c).Decode(&q)
			x.mu.Lock()
			reply := map[string]any{"ok": true}
			switch q.Op {
			case "status":
				reply["status"] = x.status
			case "loginSign":
				reply["key"] = key
				if q.Message != "" {
					reply["signature"] = hex.EncodeToString(ed25519.Sign(priv, []byte(q.Message)))
				}
			case "connect", "disconnect":
				x.ops = append(x.ops, q.Op)
				x.status.Wanted = q.Op == "connect"
			case "signOut", "configure":
				if x.status.Wanted || x.settle > 0 {
					x.settle--
					reply = map[string]any{"ok": false, "error": "请先断开连接，再修改配置"}
				} else if x.broken != "" {
					reply = map[string]any{"ok": false, "error": x.broken}
				} else {
					x.ops = append(x.ops, q.Op)
					x.status.Account, x.status.Configured = q.Account, q.Op == "configure"
				}
			}
			x.mu.Unlock()
			json.NewEncoder(c).Encode(reply)
			c.Close()
		}
	}()
	return x
}

func (x *accountRig) did() string {
	x.mu.Lock()
	defer x.mu.Unlock()
	return strings.Join(x.ops, " ")
}

func TestSignOut(t *testing.T) {
	x := newAccountRig(t)
	x.clock = 1000 // this computer's clock is far off
	if code, out, errs := run(t, "", "status"); code != 0 || !strings.Contains(out, "账号：Ada（Microsoft）") {
		t.Fatal(code, out, errs)
	}
	code, out, errs := run(t, "", "logout")
	if code != 0 || !strings.Contains(out, "已退出账号") || x.did() != "disconnect signOut" || x.logouts != 1 {
		t.Fatal(code, out, errs, x.did(), x.logouts)
	}
	if code, _, errs := run(t, "", "logout"); code == 0 || !strings.Contains(errs, "没有登录账号") || x.logouts != 1 {
		t.Fatal(code, errs)
	}
	if code, out, _ := run(t, "", "status"); code != 0 || !strings.Contains(out, "尚未登录") {
		t.Fatal(out)
	}
}

// A device that the site did not remove must not look signed out.
func TestSignOutNeedsTheSite(t *testing.T) {
	x := newAccountRig(t)
	x.refuse = 500
	if code, _, errs := run(t, "", "logout"); code == 0 || !strings.Contains(errs, "没有退出登录") || x.did() != "" {
		t.Fatal(code, errs, x.did())
	}
}

func TestFailedChangeReconnects(t *testing.T) {
	x := newAccountRig(t)
	x.broken = "无法保存配置"
	code, _, errs := run(t, strings.Repeat("c", 43)+"\n", "login", "--code")
	if code == 0 || !strings.Contains(errs, "无法保存配置") || x.did() != "disconnect connect" {
		t.Fatal(code, errs, x.did())
	}
}

func TestLoginWithCode(t *testing.T) {
	x := newAccountRig(t)
	opened := false
	openBrowser = func(string) error { opened = true; return nil }
	t.Cleanup(func() { openBrowser = login.Browser })
	good := strings.Repeat("c", 43)
	code, out, errs := run(t, "half-a-code\n  "+good+" \n", "login", "--code", "--wait", "1")
	if code != 0 || !strings.Contains(out, "已登录 Ada（Microsoft），本机节点名 settled-name") || x.did() != "disconnect configure connect" {
		t.Fatal(code, out, errs, x.did())
	}
	if opened || !strings.Contains(errs, "&port=0&") || !strings.Contains(errs, "代码不完整") || strings.Contains(out+errs, good) {
		t.Fatal(opened, errs)
	}
	if code, _, errs := run(t, "", "login", "--code"); code == 0 || !strings.Contains(errs, "登录已取消") || x.did() != "disconnect configure connect" {
		t.Fatal(code, errs, x.did())
	}
	if code, _, errs := run(t, strings.Repeat("d", 43)+"\n", "login", "--code"); code == 0 || !strings.Contains(errs, "授权码已失效") {
		t.Fatal(code, errs)
	}
}

func TestCodeNeeded(t *testing.T) {
	for _, c := range []struct {
		system string
		uid    int
		env    string
		want   bool
	}{
		{"darwin", 501, "", false}, {"darwin", 501, "SSH_CONNECTION", true}, {"windows", -1, "", false},
		{"linux", 1000, "", true}, {"linux", 1000, "DISPLAY", false}, {"linux", 1000, "WAYLAND_DISPLAY", false},
		{"linux", 0, "DISPLAY", true}, {"linux", 1000, "SSH_TTY", true},
	} {
		got := codeNeeded(c.system, c.uid, func(name string) string {
			if name == c.env {
				return "x"
			}
			return ""
		})
		if got != c.want {
			t.Errorf("%+v", c)
		}
	}
}

func TestSignOutFromSettings(t *testing.T) {
	x := newAccountRig(t)
	app := nsgotest.Start(t, func(cx *core.Scope) core.Node {
		m := initialModel(cx, x.status)
		return settings(cx, m)
	}, nsgotest.Size(480, 640))
	if !app.Exists("text:已登录 Ada（Microsoft）。同一账号下的 FastPeer 设备会自动组网。") || app.Exists("id:use-token") {
		t.Fatal("the account is not shown")
	}
	app.Press("id:logout")
	app.WaitUntil(5*time.Second, func() bool { return x.did() == "disconnect signOut" })
}
