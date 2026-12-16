//go:build !nsgotui && (darwin || windows)

package main

import (
	"strconv"
	"strings"

	"github.com/leeechsh/fastpeer/ui/internal/control"
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/desktop"
	"github.com/nsgo-dev/nsgo/icons/lucide"
)

const (
	panelTitle   = "font-semibold text-slate-900 dark:text-slate-100"
	panelNote    = "text-xs text-slate-500 dark:text-slate-400"
	panelInk     = "text-slate-700 dark:text-slate-200"
	panelEdge    = "border-slate-200 dark:border-slate-700"
	panelSurface = "bg-slate-50 dark:bg-slate-900"
	panelHover   = "hover:bg-slate-100 dark:hover:bg-slate-800"
	panelBlue    = "text-blue-700 dark:text-blue-300"
)

// Only mount the list while visible. The panel, settings and node details
// all use the same watch and address peers by name across status updates.
func statusPanel(cx *core.Scope, m *model, settings, details func()) core.Node {
	panel := desktop.CurrentWindow(cx)
	return core.View{TestID: "tray-panel", Class: "flex-1 bg-white dark:bg-slate-950", Children: []core.Node{
		core.Show{When: panel.Visible, Then: func(*core.Scope) core.Node {
			open := func(show func()) func() {
				return func() { panel.Hide(); show() }
			}
			return trayStatus(m, open(settings), open(details))
		}},
	}}
}

func trayStatus(m *model, settings, details func()) core.Node {
	state := m.state.Get
	return core.View{Class: "flex-1", Children: []core.Node{
		panelHeader(m),
		core.View{Class: "flex-row items-center gap-2 pl-5 pr-3 pt-2 pb-1", Children: []core.Node{
			core.Text{Content: "节点", Class: "text-sm " + panelTitle},
			core.View{Class: "rounded-full px-2 bg-slate-100 dark:bg-slate-800", Children: []core.Node{
				core.Text{ContentFunc: func() string { return strconv.Itoa(len(state().Peers)) }, Class: "text-xs font-semibold " + panelInk},
			}},
			core.View{Class: "flex-1"},
			core.Show{When: func() bool { return canPingAll(state()) }, Then: func(*core.Scope) core.Node {
				return panelAction("tray-ping-all", lucide.Activity(), func() string { return "测试直连延迟" }, func() { m.ping("") }, m.busy.Get, "px-2 h-8 "+panelHover, panelBlue)
			}},
		}},
		core.Show{When: func() bool { return len(state().Peers) > 0 }, Then: func(*core.Scope) core.Node {
			return core.Scroll{Class: "flex-1", Children: []core.Node{
				core.View{Class: "px-2 pb-1", Children: []core.Node{
					core.Each(func() []control.Peer { return state().Peers }, func(p control.Peer) string { return p.Name },
						func(_ *core.Scope, peer func() control.Peer, _ func() int) core.Node {
							return trayPeer(m, peer, details)
						}),
				}},
			}}
		}, Else: func(*core.Scope) core.Node {
			return core.View{Class: "flex-1 items-center justify-center gap-2", Children: []core.Node{
				core.Icon{SVG: lucide.Network(), Class: "size-8 text-slate-400 dark:text-slate-500"},
				core.Text{Content: "暂无节点", Class: "text-sm " + panelInk},
			}}
		}},
		core.View{Class: "flex-row items-center p-2 border-t " + panelEdge + " " + panelSurface, Children: []core.Node{
			panelAction("tray-details", lucide.ListTree(), func() string { return "节点详情" }, details, nil, "flex-1 h-9 "+panelHover, panelInk),
			core.View{Class: "border-l h-5 " + panelEdge},
			panelAction("tray-settings", lucide.Settings(), func() string {
				if state().ReadOnly {
					return "查看状态"
				}
				return "连接设置"
			}, settings, nil, "flex-1 h-9 "+panelHover, panelInk),
		}},
	}}
}

func panelHeader(m *model) core.Node {
	state := m.state.Get
	return core.View{Class: "px-5 py-3 gap-2 border-b " + panelSurface + " " + panelEdge, Children: []core.Node{
		core.View{Class: "flex-row items-center gap-2", Children: []core.Node{
			core.Image{Source: core.ImageSource{Data: icoPNG(appICO, 64)}, Class: "size-8", ResizeMode: core.Contain},
			core.Text{Content: "FastPeer", Class: "text-lg " + panelTitle},
			core.Text{Content: strings.TrimSpace(versionFile), Class: panelNote},
			core.View{Class: "flex-1"},
			core.Show{When: func() bool { return state().ReadOnly }, Then: func(*core.Scope) core.Node {
				return core.Text{Content: "只读模式", Class: panelNote}
			}},
			core.Show{When: func() bool { return canEdit(state()) && state().Configured }, Then: func(*core.Scope) core.Node {
				return panelAction("tray-toggle", lucide.Power(), func() string { label, _ := action(state()); return label }, func() {
					s := state()
					if s.Configured {
						_, op := action(s)
						m.send(m.owner, control.Request{Op: op}, nil)
					}
				}, m.busy.Get, "px-3 h-8 border bg-white dark:bg-slate-900 "+panelEdge+" "+panelHover, panelInk)
			}},
		}},
		core.View{Class: "gap-1", Children: []core.Node{
			core.View{Class: "flex-row gap-2 items-center", Children: []core.Node{
				core.View{ClassFunc: func() string {
					const dot = "size-2 rounded-full "
					switch state().State {
					case "online":
						return dot + "bg-emerald-500"
					case "connecting", "reconnecting":
						return dot + "bg-amber-500"
					case "failed", "unavailable":
						return dot + "bg-rose-500"
					default:
						return dot + "bg-slate-400"
					}
				}},
				core.Text{ContentFunc: func() string { return stateText(state(), m.svc.Get()) }, Class: "flex-1 text-sm " + panelTitle, MaxLines: 1},
				core.Show{When: func() bool { return hasModes(state()) }, Then: func(*core.Scope) core.Node {
					return core.View{Class: "rounded px-2 py-0.5 bg-blue-100 dark:bg-blue-950", Children: []core.Node{
						core.Text{ContentFunc: func() string {
							if state().Mode == "tun" {
								return "TUN"
							}
							return "无 TUN"
						}, Class: "text-xs font-semibold " + panelBlue},
					}}
				}},
			}},
			core.Show{When: func() bool { return state().LocalIP != "" || state().Mode == "no-tun" && state().SocksPort > 0 }, Then: func(*core.Scope) core.Node {
				return core.Text{ContentFunc: func() string {
					s := state()
					if s.LocalIP != "" {
						return localIPText(s)
					}
					return proxyText(s)
				}, Class: "pl-4 " + panelNote, MaxLines: 2}
			}},
		}},
		core.Show{When: func() bool { return message(m) != "" }, Then: func(*core.Scope) core.Node {
			return core.Text{ContentFunc: func() string { return message(m) }, Class: "text-xs " + panelInk, MaxLines: 2}
		}},
	}}
}

func panelAction(id string, icon *core.SVG, label func() string, run func(), disabled func() bool, layout, ink string) core.Node {
	return core.View{Role: core.RoleButton, TestID: id, LabelFunc: label, Disabled: disabled,
		Class:   "flex-row items-center justify-center gap-2 rounded-lg disabled:opacity-50 " + layout,
		OnPress: func(core.PressEvent) { run() }, Children: []core.Node{
			core.Icon{SVG: icon, Class: "size-4 " + ink},
			core.Text{ContentFunc: label, Class: "text-[13px] font-medium " + ink},
		}}
}

type routeStyle struct {
	icon      *core.SVG
	tile, ink string
}

func trayRouteStyle(p control.Peer) routeStyle {
	if !peerOffline(p) {
		switch peerRoute(p) {
		case "direct":
			return routeStyle{lucide.ArrowRightLeft(), "bg-emerald-50 dark:bg-emerald-950", "text-emerald-700 dark:text-emerald-300"}
		case "site":
			return routeStyle{lucide.Cloud(), "bg-violet-50 dark:bg-violet-950", "text-violet-700 dark:text-violet-300"}
		case "relay", "node":
			return routeStyle{lucide.Waypoints(), "bg-blue-50 dark:bg-blue-950", panelBlue}
		}
		if peerConnecting(p) {
			return routeStyle{lucide.Clock3(), "bg-amber-50 dark:bg-amber-950", "text-amber-700 dark:text-amber-300"}
		}
	}
	return routeStyle{lucide.Link2Off(), "bg-slate-100 dark:bg-slate-800", "text-slate-500 dark:text-slate-400"}
}

func trayPeer(m *model, peer func() control.Peer, details func()) core.Node {
	style := func() routeStyle { return trayRouteStyle(peer()) }
	detail := func() string { _, v := peerPathParts(peer()); return v }
	return core.View{TestID: "tray-peer-" + peer().Name, Role: core.RoleButton,
		LabelFunc: func() string { return linkText(peer()) },
		Disabled:  func() bool { return m.busy.Get() || peer().Testing },
		OnPress: func(core.PressEvent) {
			p := peer()
			if trayPingable(m.state.Get(), p) {
				m.ping(p.Name)
			} else {
				details()
			}
		},
		Class: "flex-row items-center gap-3 rounded-lg px-3 py-1.5 " + panelHover,
		Children: []core.Node{
			core.View{ClassFunc: func() string {
				return "size-8 rounded-lg items-center justify-center " + style().tile + " " + style().ink
			}, Children: []core.Node{
				core.Icon{SVGFunc: func() *core.SVG { return style().icon }, Class: "size-4"},
			}},
			core.View{Class: "flex-1 gap-0.5", Children: []core.Node{
				core.Text{ContentFunc: func() string { return peer().Name }, ClassFunc: func() string {
					if peerOffline(peer()) {
						return "text-sm font-medium text-slate-500 dark:text-slate-400"
					}
					return "text-sm " + panelTitle
				}, MaxLines: 1, EllipsizeMode: core.EllipsizeMiddle},
				core.Show{When: func() bool { return peer().IP != "" }, Then: func(*core.Scope) core.Node {
					return core.Text{ContentFunc: func() string { return peer().IP }, Class: panelNote, MaxLines: 1}
				}},
			}},
			core.View{Class: "max-w-36 gap-0.5 items-end", Children: []core.Node{
				core.Text{ContentFunc: func() string { label, _ := peerPathParts(peer()); return label }, ClassFunc: func() string { return "text-[13px] font-semibold " + style().ink }, MaxLines: 1},
				core.Show{When: func() bool { return detail() != "" }, Then: func(*core.Scope) core.Node {
					return core.Text{ContentFunc: detail, Class: "text-right " + panelNote, MaxLines: 1, EllipsizeMode: core.EllipsizeMiddle}
				}},
			}},
		}}
}
