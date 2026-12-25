//go:build !nsgotui && (darwin || windows)

package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"github.com/leeechsh/fastpeer/ui/internal/control"
	"image/png"
	"net"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/leeechsh/fastpeer/ui/internal/service"
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
)

func TestMain(m *testing.M) { nsgotest.Main(m) }

var desktopEnv = nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop})

func TestTrayOffersInstallAndOpensSettings(t *testing.T) {
	actions := fakeService(t, service.State{Checked: true}, nil)
	app := nsgotest.StartApp(t, trayApp, desktopEnv)
	app.WaitUntil(3*time.Second, func() bool { return len(app.Surfaces()) > 1 })
	settings := app.Surface("index:1")
	if runtime.GOOS == "darwin" {
		settings.Find("id:login")
	}
	app.WaitUntil(3*time.Second, func() bool { return settings.Exists("id:service") })
	app.ClickTray("index:0", core.MouseButtonRight)
	app.ChoosePopup("安装后台服务…")
	if a := <-actions; a != service.Install {
		t.Fatal("unexpected action")
	}
}

func TestTrayPurgeAsksFirst(t *testing.T) {
	actions := fakeService(t, service.State{Checked: true, Installed: true}, nil)
	app := nsgotest.StartApp(t, trayApp, desktopEnv)
	app.WaitUntil(3*time.Second, func() bool {
		app.ClickTray("index:0", core.MouseButtonRight)
		for _, row := range app.PopupMenu {
			if row.Label == "后台服务" {
				return true
			}
		}
		app.ClosePopup()
		return false
	})
	app.ChoosePopup("后台服务", "卸载并删除配置…")
	if len(app.Alerts()) != 1 {
		t.Fatal("no confirmation")
	}
	app.Answer(0)
	if len(actions) != 0 {
		t.Fatal("canceled purge ran")
	}
	app.ClickTray("index:0", core.MouseButtonRight)
	app.ChoosePopup("后台服务", "卸载并删除配置…")
	app.Answer(1)
	if a := <-actions; a != service.Purge {
		t.Fatal("unexpected action")
	}
}

func TestViewerMenu(t *testing.T) {
	actions := fakeService(t, service.State{Checked: true, Installed: true, Outdated: true}, nil)
	ln, err := net.Listen("unix", filepath.Join(t.TempDir(), "s"))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	t.Setenv("FASTP2P_UI_SOCKET", ln.Addr().String())
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(4 * time.Second))
		if !bufio.NewScanner(c).Scan() {
			return
		}
		c.Write([]byte(`{"ok":true,"status":{"state":"online","node":"viewer","mode":"tun","localIP":"10.20.30.40","readOnly":true,"peers":[{"name":"peer","link":"direct","traffic":{"preferred":"direct","nodeState":"standby"}}]}}` + "\n"))
		<-stop
	}()
	app := nsgotest.StartApp(t, trayApp, desktopEnv)
	app.WaitUntil(3*time.Second, func() bool {
		app.ClickTray("index:0", core.MouseButtonRight)
		for _, row := range app.PopupMenu {
			if row.Label == "只读模式" {
				return true
			}
		}
		app.ClosePopup()
		return false
	})
	found, localIP := false, false
	for _, row := range app.PopupMenu {
		switch row.Label {
		case "本机组网 IP：10.20.30.40":
			localIP = row.Disabled
		case "节点":
			found = len(row.Items) == 3 && row.Items[0].Label == "peer  ·  直连" && row.Items[2].Label == "查看节点详情…"
		case "查看状态…", "检查更新…", "登录时打开 FastPeer", "退出托盘":
		default:
			if !row.Disabled && !row.Separator {
				t.Fatalf("unexpected viewer action %q", row.Label)
			}
		}
	}
	if !found || !localIP {
		t.Fatal("missing peer or read-only local IP")
	}
	app.ChoosePopup("节点", "查看节点详情…")
	app.WaitUntil(3*time.Second, func() bool { return len(app.Surfaces()) > 1 })
	details := app.Surface("index:1")
	details.Find("text:节点详情")
	details.Find("label:节点中继 · 已验证待命")
	app.ClickTray("index:0", core.MouseButtonRight)
	app.ChoosePopup("查看状态…")
	app.WaitUntil(3*time.Second, func() bool { return len(app.Surfaces()) > 2 })
	view := app.Surface("index:2")
	view.Find("text:" + readOnlyNotice)
	view.Find("text:本机组网 IP：10.20.30.40")
	view.Find("label:peer  ·  直连")
	for _, id := range []string{"server", "token", "toggle", "save", "service", "uninstall", "service-stop", "service-start"} {
		if view.Exists("id:" + id) {
			t.Fatalf("viewer can access %s", id)
		}
	}
	if len(actions) != 0 {
		t.Fatal("viewer triggered service management")
	}
}

// The menu bar draws the glyph as a template: an 18 pt square mask at 2x
// with clear holes in the peers. Windows shows the app icon itself.
func TestTrayIcon(t *testing.T) {
	g, err := png.Decode(bytes.NewReader(trayGlyph()))
	if err != nil || g.Bounds().Dx() != glyphW || g.Bounds().Dy() != glyphH {
		t.Fatal("glyph", err)
	}
	alpha := func(x, y int) uint32 { _, _, _, a := g.At(x, y).RGBA(); return a >> 8 }
	px := func(v float64) int { return int(v) }
	row, hole := px((580-glyphY)/glyphScale), px((330-glyphX)/glyphScale)
	if alpha(0, 0) != 0 || alpha(glyphW/2, row) != 255 || alpha(hole, row) != 0 {
		t.Error("bar, hole or background")
	}
	w, err := png.Decode(bytes.NewReader(icoPNG(appICO, 32)))
	if err != nil || w.Bounds().Dx() != 32 {
		t.Fatal("app icon", err)
	}
	// Outside the tile the icon is clear, not white (make-icons.py).
	if _, _, _, a := w.At(0, 0).RGBA(); a != 0 {
		t.Error("app icon has an opaque corner")
	}
	if icoPNG([]byte("not an icon"), 32) != nil || icoPNG(appICO, 33) != nil {
		t.Error("bad ICO accepted")
	}
}

// The tray restarts only after a different program has settled at its path.
func TestReplacedWatch(t *testing.T) {
	old := programStamp{1, time.Unix(1, 0)}
	next := programStamp{2, time.Unix(2, 0)}
	w := &replacedWatch{start: old}
	for i, c := range []struct {
		stamp programStamp
		ok    bool
		want  bool
	}{
		{old, true, false},
		{programStamp{}, false, false},                  // mid-swap: the path is missing
		{next, true, false},                             // first sight of the new program
		{programStamp{3, time.Unix(3, 0)}, true, false}, // still changing
		{programStamp{3, time.Unix(3, 0)}, true, true},
	} {
		if got := w.poll(c.stamp, c.ok); got != c.want {
			t.Fatalf("poll %d: %v", i, got)
		}
	}
}

func TestTrayStopThenStart(t *testing.T) {
	actions := fakeService(t, service.State{Checked: true, Installed: true}, nil)
	app := nsgotest.StartApp(t, trayApp, desktopEnv)
	for _, step := range []struct {
		label  string
		action service.Action
	}{{"停止后台服务", service.Stop}, {"启动后台服务", service.Start}} {
		app.WaitUntil(3*time.Second, func() bool {
			app.ClickTray("index:0", core.MouseButtonRight)
			for _, top := range app.PopupMenu {
				if top.Label == "后台服务" {
					for _, item := range top.Items {
						if item.Label == step.label && !item.Disabled {
							return true
						}
					}
				}
			}
			app.ClosePopup()
			return false
		})
		app.ChoosePopup("后台服务", step.label)
		select {
		case got := <-actions:
			if got != step.action {
				t.Fatalf("got %v for %s", got, step.label)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("did not dispatch %s", step.label)
		}
	}
}

func TestModeTrayConfirmation(t *testing.T) {
	fakeService(t, service.State{Checked: true, Installed: true}, nil)
	ln, err := net.Listen("unix", filepath.Join(t.TempDir(), "s"))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	t.Setenv("FASTP2P_UI_SOCKET", ln.Addr().String())
	got := make(chan control.Request, 2)
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				c.SetDeadline(time.Now().Add(5 * time.Second))
				var r control.Request
				if json.NewDecoder(c).Decode(&r) != nil {
					return
				}
				if r.Op == "watch" {
					json.NewEncoder(c).Encode(map[string]any{"ok": true, "status": control.Status{
						Mode: "tun", SocksPort: 12080, State: "online", Configured: true, Wanted: true,
						ForwardRevision: "v1", MeshForward: true,
					}})
					<-stop
					return
				}
				got <- r
				json.NewEncoder(c).Encode(map[string]bool{"ok": true})
			}(conn)
		}
	}()
	app := nsgotest.StartApp(t, trayApp, desktopEnv)
	choose := func() {
		app.WaitUntil(3*time.Second, func() bool {
			app.ClickTray("index:0", core.MouseButtonRight)
			for _, row := range app.PopupMenu {
				if row.Label == "切换到无 TUN…" && !row.Disabled {
					return true
				}
			}
			app.ClosePopup()
			return false
		})
		for _, row := range app.PopupMenu {
			if row.Label == "端口转发…" {
				t.Fatal("forwarding should be inside settings")
			}
		}
		app.ChoosePopup("切换到无 TUN…")
		if len(app.Alerts()) != 1 {
			t.Fatal("no confirmation")
		}
	}
	choose()
	app.Answer(0)
	if len(got) > 0 {
		t.Fatal("canceled switching sent a command")
	}
	choose()
	app.Answer(1)
	select {
	case req := <-got:
		if req.Op != "setMode" || req.Mode != "no-tun" || req.SocksPort != 12080 || !req.Reconnect {
			t.Fatal("unexpected mode command")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("missing mode command")
	}
}

// Push several snapshots through a single real watch socket. Reopening a
// native menu for each snapshot would mask the stale-on-screen regression.
func TestTrayLivePanel(t *testing.T) {
	fakeService(t, service.State{Checked: true, Installed: true}, nil)
	ln, err := net.Listen("unix", filepath.Join(t.TempDir(), "s"))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	t.Setenv("FASTP2P_UI_SOCKET", ln.Addr().String())
	ready := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		c.SetDeadline(time.Now().Add(30 * time.Second))
		var req control.Request
		if json.NewDecoder(c).Decode(&req) != nil || req.Op != "watch" {
			c.Close()
			return
		}
		ready <- c
	}()
	app := nsgotest.StartApp(t, trayApp, desktopEnv)
	var c net.Conn
	select {
	case c = <-ready:
		defer c.Close()
	case <-time.After(3 * time.Second):
		t.Fatal("missing watch")
	}
	panel := app.Surface("index:0")
	app.ClickTray("index:0", core.MouseButtonLeft)
	publish := func(s control.Status, text string) {
		t.Helper()
		if err := json.NewEncoder(c).Encode(map[string]any{"ok": true, "status": s}); err != nil {
			t.Fatal(err)
		}
		app.WaitUntil(2*time.Second, func() bool { return panel.Exists("text:" + text) })
		if nsgotest.Target() != "" && !panel.WindowState().Visible {
			t.Fatal("panel closed during watch update")
		}
	}
	online := true
	p := control.Peer{Name: "alpha", IP: "10.1.0.2", Link: "direct", RTTUs: 7250, GatewayOnline: &online, Traffic: &control.Traffic{Preferred: "direct"}}
	s := control.Status{State: "online", Wanted: true, Node: "local", Configured: true, Mode: "tun", LocalIP: "10.1.0.1", CanPing: true, Peers: []control.Peer{p}}
	publish(s, "7.25 ms")
	panel.Find(`text:"直连"`)
	panel.Find("id:tray-toggle")
	panel.Find("text:本机组网 IP：10.1.0.1")
	s.Peers[0].RTTUs = 11950
	publish(s, "11.95 ms")
	s.Peers[0].Traffic.Preferred = "node"
	s.Peers[0].NodeName = "relay-b"
	publish(s, "relay-b")
	panel.Find("text:节点中继")
	s.Peers[0].Traffic.Preferred = "site"
	s.Peers[0].SiteHost = "site.example"
	publish(s, "site.example")
	panel.Find("text:站点中继")
	online = false
	s.Peers[0].Traffic.Preferred = "none"
	s.Peers[0].Link = "none"
	s.ReadOnly = true
	s.Peers = append(s.Peers, control.Peer{Name: "bravo", Link: "pending"})
	publish(s, "离线")
	panel.Find(`text:"2"`)
	panel.Find("text:只读模式")
	panel.Find("id:tray-peer-bravo")
	if panel.Exists("id:tray-toggle") || panel.Exists("id:tray-ping-all") || panel.Exists("text:11.95 ms") {
		t.Fatal("stale action or previous route")
	}
	s.Peers = nil
	s.State = "reconnecting"
	s.LocalIP = ""
	publish(s, "正在重新连接 · local")
	panel.Find("text:暂无节点")
	if panel.Exists("id:tray-peer-alpha") || panel.Exists("text:本机组网 IP：10.1.0.1") {
		t.Fatal("stale node or address")
	}
	app.ClickTray("index:0", core.MouseButtonLeft)
	if panel.Exists("text:暂无节点") {
		t.Fatal("hidden list still mounted")
	}
	app.ClickTray("index:0", core.MouseButtonLeft)
	s.State = "online"
	s.Peers = []control.Peer{{Name: "bravo", Link: "pending"}}
	publish(s, "连接中")
	panel.Press("id:tray-details")
	app.WaitUntil(time.Second, func() bool { return len(app.Surfaces()) == 2 })
	app.Surface("index:1").Find("text:节点详情")
	if panel.Exists("id:tray-peer-bravo") {
		t.Fatal("opening details should hide panel")
	}
}

// An update dropped the device's token: the settings open once, with the
// login, and the tray offers it in place of connecting.
func TestTrayAsksToSignInAfterUpdate(t *testing.T) {
	fakeService(t, service.State{Checked: true, Installed: true}, nil)
	ln, err := net.Listen("unix", filepath.Join(t.TempDir(), "s"))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	t.Setenv("FASTP2P_UI_SOCKET", ln.Addr().String())
	ready := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		c.SetDeadline(time.Now().Add(30 * time.Second))
		var req control.Request
		if json.NewDecoder(c).Decode(&req) == nil {
			ready <- c
		}
	}()
	app := nsgotest.StartApp(t, trayApp, desktopEnv)
	var c net.Conn
	select {
	case c = <-ready:
		defer c.Close()
	case <-time.After(3 * time.Second):
		t.Fatal("missing watch")
	}
	panel := app.Surface("index:0")
	app.ClickTray("index:0", core.MouseButtonLeft)
	publish := func(s control.Status, text string) {
		t.Helper()
		if err := json.NewEncoder(c).Encode(map[string]any{"ok": true, "status": s}); err != nil {
			t.Fatal(err)
		}
		app.WaitUntil(2*time.Second, func() bool { return panel.Exists("text:" + text) })
	}
	publish(control.Status{State: "online", Configured: true, Wanted: true}, "已登录网关")
	if len(app.Surfaces()) != 1 || panel.Exists("id:tray-login") {
		t.Fatal("asked to sign in while the token works")
	}
	publish(control.Status{State: "stopped", SignedOut: true}, "尚未登录")
	app.WaitUntil(3*time.Second, func() bool { return len(app.Surfaces()) > 1 })
	settings := app.Surface("index:1")
	settings.Find("id:login")
	if settings.Exists("id:toggle") || !panel.Exists("id:tray-login") || panel.Exists("id:tray-toggle") {
		t.Fatal("connecting is offered without a login")
	}
	app.ClickTray("index:0", core.MouseButtonRight)
	labels := map[string]bool{}
	for _, row := range app.PopupMenu {
		labels[row.Label] = true
	}
	if !labels["使用 Microsoft 登录…"] || labels["连接"] {
		t.Fatalf("menu %v", labels)
	}
}
