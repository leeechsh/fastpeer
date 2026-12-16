package main

import (
	"context"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/leeechsh/fastpeer/ui/internal/control"
	"github.com/leeechsh/fastpeer/ui/internal/service"
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
)

// fakeService stands in for the installation and the administrator prompt.
func fakeService(t *testing.T, state service.State, result error) chan service.Action {
	t.Helper()
	t.Setenv("FASTP2P_UI_SOCKET", filepath.Join(t.TempDir(), "absent"))
	actions := make(chan service.Action, 4)
	oldInspect, oldRun := inspect, runService
	t.Cleanup(func() { inspect, runService = oldInspect, oldRun })
	var mu sync.Mutex
	inspect = func() service.State {
		mu.Lock()
		defer mu.Unlock()
		return state
	}
	runService = func(_ context.Context, a service.Action) error {
		actions <- a
		if result == nil {
			mu.Lock()
			switch a {
			case service.Install:
				state.Installed = true
			case service.Stop:
				state.Stopped = true
			case service.Start:
				state.Stopped = false
			}
			mu.Unlock()
		}
		return result
	}
	return actions
}

func TestInstallFromSettings(t *testing.T) {
	actions := fakeService(t, service.State{Checked: true}, nil)
	app := nsgotest.Start(t, func(cx *core.Scope) core.Node { return screen(cx, newModel(cx)) }, nsgotest.Size(480, 760))
	app.WaitUntil(3*time.Second, func() bool { return app.Exists("text:后台服务未安装") })
	if app.Exists("id:uninstall") || len(actions) != 0 {
		t.Fatal("uninstall offered without a service")
	}
	app.Press("id:service")
	if a := <-actions; a != service.Install {
		t.Fatal("unexpected action")
	}
	app.WaitUntil(3*time.Second, func() bool {
		return app.Exists("text:无法连接本机控制接口") && app.Exists("text:未找到本机控制接口，请检查后台服务是否启动并支持本地控制")
	})
	if app.Exists("text:后台服务已安装，可以连接") {
		t.Fatal("installer success obscured the control connection failure")
	}
	app.WaitUntil(time.Second, func() bool { return app.Exists("text:重新安装后台服务") })
}

func TestManualCommandAndCancel(t *testing.T) {
	cmd := "sudo '/opt/fastp2p/fastp2p' setup-service"
	fakeService(t, service.State{Checked: true}, service.ManualError{Command: cmd})
	app := nsgotest.Start(t, func(cx *core.Scope) core.Node { return screen(cx, newModel(cx)) }, nsgotest.Size(480, 760))
	app.WaitUntil(3*time.Second, func() bool { return app.Exists("text:安装后台服务") })
	app.Press("id:service")
	app.WaitUntil(3*time.Second, func() bool { return app.Exists("text:需要管理员权限，请在终端运行：" + cmd) })

	fakeService(t, service.State{Checked: true, Installed: true, Outdated: true}, service.ErrCanceled)
	app = nsgotest.Start(t, func(cx *core.Scope) core.Node { return screen(cx, newModel(cx)) }, nsgotest.Size(480, 760))
	app.WaitUntil(3*time.Second, func() bool { return app.Exists("text:更新后台服务") })
	app.Press("id:service")
	app.WaitUntil(3*time.Second, func() bool { return app.Exists("text:已取消，后台服务没有改动") })
}

func TestStopAndStartFromServicePanel(t *testing.T) {
	actions := fakeService(t, service.State{Checked: true, Installed: true}, nil)
	app := nsgotest.Start(t, func(cx *core.Scope) core.Node { return screen(cx, newModel(cx)) }, nsgotest.Size(600, 900))
	app.WaitUntil(3*time.Second, func() bool { return app.Exists("id:service-stop") })
	app.Press("id:service-stop")
	app.WaitUntil(3*time.Second, func() bool { return app.Exists("text:后台服务已停止") })
	if got := <-actions; got != service.Stop {
		t.Fatalf("stop dispatched %v", got)
	}
	app.Press("id:service-start")
	app.WaitUntil(3*time.Second, func() bool { return app.Exists("text:后台服务已启动") })
	if got := <-actions; got != service.Start {
		t.Fatalf("start dispatched %v", got)
	}
}

func TestDisconnectedServiceIsStillRunning(t *testing.T) {
	s := control.Status{State: "stopped"}
	v := service.State{Checked: true, Installed: true}
	if stateText(s, v) != "已断开" || serviceText(v, s) != "后台服务正在运行" {
		t.Fatal("disconnect was reported as a stopped service")
	}
}
