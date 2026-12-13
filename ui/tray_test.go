//go:build !nsgotui && (darwin || windows)

package main

import (
	"bufio"
	"bytes"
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

var desktopEnv = nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop})

func TestTrayOffersInstallAndOpensSettings(t *testing.T) {
	actions := fakeService(t, service.State{Checked: true}, nil)
	app := nsgotest.StartApp(t, trayApp, desktopEnv)
	app.WaitUntil(3*time.Second, func() bool { return len(app.Surfaces()) > 0 })
	settings := app.Surface("index:0")
	if runtime.GOOS == "darwin" {
		settings.Find("id:server")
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
		c.Write([]byte(`{"ok":true,"status":{"state":"online","node":"viewer","localIP":"10.20.30.40","readOnly":true,"peers":[{"name":"peer","link":"direct"}]}}` + "\n"))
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
			found = len(row.Items) == 1 && row.Items[0].Label == "peer  ·  直连"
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
	app.ChoosePopup("查看状态…")
	app.WaitUntil(3*time.Second, func() bool { return len(app.Surfaces()) > 0 })
	view := app.Surface("index:0")
	view.Find("text:" + readOnlyNotice)
	view.Find("text:本机组网 IP：10.20.30.40")
	view.Find("text:peer  ·  直连")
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
