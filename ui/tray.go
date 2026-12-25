//go:build !nsgotui && (darwin || windows)

package main

import (
	"fmt"
	"github.com/leeechsh/fastpeer/ui/internal/control"
	"github.com/leeechsh/fastpeer/ui/internal/service"
	"github.com/nsgo-dev/nsgo"
	"github.com/nsgo-dev/nsgo/base"
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/desktop"
	"os"
	"runtime"
)

func main() {
	handleWorker()
	if len(os.Args) > 1 && cliCommand(os.Args[1]) {
		if os.Args[1] != "--version" {
			attachConsole()
		}
		_, code := runCLI(os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
		os.Exit(code)
	}
	nsgo.Run(trayApp, nsgo.HideDock())
}

// purge asks first: the node identity cannot be recovered.
func purge(cx *core.Scope, m *model) {
	base.ShowAlertDialog(cx, base.AlertDialog{
		Title:       "卸载后台服务并删除配置？",
		Description: "将删除网关地址、Token 和节点身份。以后重新安装时，本机会以新设备的身份加入，需要新的 Token 或邀请码。",
		Actions:     []core.AlertAction{{Label: "取消", Role: core.AlertCancel}, {Label: "删除", Role: core.AlertDestructive}},
	}, func(label string) {
		if label == "删除" {
			m.manage(service.Purge)
		}
	})
}

func trayPingable(s control.Status, p control.Peer) bool {
	return s.CanPing && p.Link == "direct" && peerRoute(p) == "direct" && !peerOffline(p)
}

func trayApp(cx *core.Scope) {
	desktop.SetShutdownMode(cx, desktop.ShutdownOnExplicit)
	restartWhenReplaced(cx)
	m := newModel(cx)
	settings := func() {
		title := "FastPeer · 连接设置"
		if m.state.Get().ReadOnly {
			title = "FastPeer · 连接状态"
		}
		desktop.OpenWindow(cx, desktop.WindowOptions{Title: title, Key: "settings", Width: 460, Height: 680}, func(s *core.Scope) core.Node { return screen(s, m) })
	}
	details := func() {
		desktop.OpenWindow(cx, desktop.WindowOptions{Title: "FastPeer · 节点详情", Key: "peers", Width: 520, Height: 650}, func(*core.Scope) core.Node {
			return page(m, peerList(m))
		})
	}
	login := core.NewSignal(cx, false)
	desktop.LaunchAtLogin(cx, func(on bool) { cx.Post(func() { login.Set(on) }) })
	// On a first manual start without the service, show where to install it.
	shown := desktop.LaunchedAtLogin(cx)
	cx.Effect(func() {
		if v := m.svc.Get(); v.Checked && !shown {
			shown = true
			if !v.Installed {
				cx.Post(settings)
			}
		}
	})
	// An update to account logins drops the old token, and the network with it.
	// Say so once, with the button to sign in. The same goes for whoever opens
	// the app before signing in.
	asked, byToken := desktop.LaunchedAtLogin(cx), false
	cx.Effect(func() {
		s := m.state.Get()
		if s.Configured {
			asked, byToken = true, s.Account == nil
		} else if s.SignedOut && canEdit(s) && (byToken || !asked) {
			asked, byToken = true, false
			cx.Post(settings)
		}
	})
	panel := desktop.OpenPanel(cx, desktop.PanelOptions{Width: 396, Height: 510, HideOnBlur: true},
		func(scope *core.Scope) core.Node { return statusPanel(scope, m, settings, details) })
	menu := func() []desktop.MenuItem {
		s, v, busy := m.state.Get(), m.svc.Get(), m.busy.Get()
		rows := []desktop.MenuItem{{Label: productLabel, Disabled: true}, {Label: stateText(s, v), Disabled: true}}
		if hasModes(s) {
			rows = append(rows, desktop.MenuItem{Label: modeText(s), Disabled: true})
		}
		if s.LocalIP != "" {
			rows = append(rows, desktop.MenuItem{Label: localIPText(s), Disabled: true})
		}
		if text := message(m); text != "" {
			rows = append(rows, desktop.MenuItem{Label: text, Disabled: true})
		}
		var peers []desktop.MenuItem
		for _, p := range s.Peers {
			item := desktop.MenuItem{Label: linkText(p), Disabled: true}
			if t := p.Traffic; t != nil && (t.Preferred == "site" || t.Preferred == "node" || t.Preferred == "relay") {
				item.Disabled = false
				item.OnSelect = details
			} else if trayPingable(s, p) {
				item.Disabled = busy || p.Testing
				item.OnSelect = func() { m.ping(p.Name) }
			}
			peers = append(peers, item)
		}
		if len(peers) > 0 || s.NodeProvider != nil {
			if len(peers) > 0 {
				peers = append(peers, desktop.MenuItem{Separator: true})
			}
			peers = append(peers, desktop.MenuItem{Label: "查看节点详情…", OnSelect: details})
		}
		if canPingAll(s) {
			peers = append(peers, desktop.MenuItem{Label: "测试全部直连节点延迟", Disabled: busy, OnSelect: func() { m.ping("") }})
		}
		nodes := desktop.MenuItem{Label: "节点", Items: peers, Disabled: len(peers) == 0}
		if s.ReadOnly {
			rows = append(rows,
				desktop.MenuItem{Label: "只读模式", Disabled: true},
				nodes,
				desktop.MenuItem{Label: "查看状态…", OnSelect: settings},
				desktop.MenuItem{Separator: true})
		} else if runtime.GOOS != "windows" || s.State != "loading" || (v.Checked && !v.Installed) {
			install := func() { m.manage(service.Install) }
			if v.Checked && !v.Installed {
				rows = append(rows, desktop.MenuItem{Label: "安装后台服务…", Disabled: busy, OnSelect: install})
			} else if canEdit(s) {
				if s.SignedOut {
					rows = append(rows, desktop.MenuItem{Label: "使用 Microsoft 登录…", Disabled: busy, OnSelect: func() { m.signIn(defaultProvider) }})
				} else {
					lbl, op := action(s)
					rows = append(rows, desktop.MenuItem{Label: lbl, Disabled: busy || !s.Configured, OnSelect: func() { m.send(cx, control.Request{Op: op}, nil) }})
				}
				if hasModes(s) {
					rows = append(rows, desktop.MenuItem{Label: switchLabel(s) + "…", Disabled: busy, OnSelect: func() {
						description := "恢复使用系统虚拟网卡，关闭本机 SOCKS5 并暂停 Mesh 端口转发。"
						if s.Mode == "tun" {
							description = fmt.Sprintf("在 127.0.0.1:%d 开启免密 SOCKS5。本机其他用户也能使用。Mesh 对端可 Ping 本机，并按网关授权访问本机服务。", s.SocksPort)
						}
						if s.Wanted {
							description += " 切换会中断现有连接，客户端将自动重连。"
						}
						label := switchLabel(s)
						base.ShowAlertDialog(cx, base.AlertDialog{Title: label + "？", Description: description,
							Actions: []core.AlertAction{{Label: "取消", Role: core.AlertCancel}, {Label: label}}},
							func(choice string) {
								if choice == label {
									m.send(cx, switchRequest(s), nil)
								}
							})
					}})
				}
				if v.Outdated {
					rows = append(rows, desktop.MenuItem{Label: "更新后台服务…", Disabled: busy, OnSelect: install})
				}
			}
			var manage []desktop.MenuItem
			if v.Installed {
				manage = append(manage,
					desktop.MenuItem{Label: "启动后台服务", Disabled: busy, OnSelect: func() { m.manage(service.Start) }},
					desktop.MenuItem{Label: "停止后台服务", Disabled: busy, OnSelect: func() { m.manage(service.Stop) }},
					desktop.MenuItem{Separator: true})
			}
			manage = append(manage,
				desktop.MenuItem{Label: installLabel(v) + "…", Disabled: busy, OnSelect: install},
				desktop.MenuItem{Label: "卸载，保留配置…", Disabled: busy || !v.Installed, OnSelect: func() { m.manage(service.Uninstall) }},
				desktop.MenuItem{Label: "卸载并删除配置…", Disabled: busy || !v.Installed, OnSelect: func() { purge(cx, m) }})
			rows = append(rows, nodes,
				desktop.MenuItem{Label: "连接设置…", OnSelect: settings},
				desktop.MenuItem{Separator: true},
				desktop.MenuItem{Label: "后台服务", Items: manage})
		}
		rows = append(rows, desktop.MenuItem{Label: "检查更新…", Disabled: busy, OnSelect: m.checkUpdate})
		if tag := m.updateTag.Get(); tag != "" && !s.ReadOnly {
			rows = append(rows, desktop.MenuItem{Label: "更新至 " + service.ShortTag(tag) + "…", Disabled: busy, OnSelect: func() {
				base.ShowAlertDialog(cx, base.AlertDialog{Title: "更新 FastPeer 至 " + service.ShortTag(tag) + "？", Description: "同时更新核心和托盘，服务重启时隧道会短暂断开。", Actions: []core.AlertAction{{Label: "取消", Role: core.AlertCancel}, {Label: "更新并重启"}}}, func(answer string) {
					if answer == "更新并重启" && m.updateTag.Get() == tag {
						m.installUpdate()
					}
				})
			}})
		}
		return append(rows,
			desktop.MenuItem{Label: "登录时打开 FastPeer", Checkable: true, Checked: login.Get(), OnSelect: func() {
				on := !login.Get()
				desktop.SetLaunchAtLogin(cx, on)
				login.Set(on)
			}},
			desktop.MenuItem{Separator: true},
			desktop.MenuItem{Label: "退出托盘", Role: desktop.MenuQuit})
	}
	desktop.NewTray(cx, desktop.TrayOptions{
		Icon: icon(), Template: true, Panel: panel, Menu: menu,
		Tooltip: productLabel + " · 左键查看实时状态，右键打开菜单",
	})
}
