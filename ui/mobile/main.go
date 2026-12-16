// FastPeerUI is embedded by the phone app, never by the VPN process.
package main

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"time"

	"github.com/nsgo-dev/nsgo"
	"github.com/nsgo-dev/nsgo/core"
)

type counters struct{ Tx, Rx uint64 }
type traffic struct {
	Preferred                 string
	Direct, Relay, Site, Node counters
	IdleMs                    *uint64
}
type peer struct {
	Name, IP, Link    string
	RttUs             uint64
	TimedOut, Testing bool
	Traffic           traffic
}
type status struct {
	Session, RouteEpoch, Revision    uint64
	Running, VPN                     bool
	GatewayOnline, Admitted, IPReady int
	Message, LocalIP, Node           string
	Routes                           []string
	Peers                            []peer
}

func (s status) ready() bool {
	return s.Running && s.VPN && s.IPReady == 1 && s.GatewayOnline == 1 && s.Admitted == 1
}

func (s status) title() string {
	switch {
	case !s.Running:
		return "未连接"
	case s.GatewayOnline == 0:
		return "正在连接网关"
	case s.Admitted == 0:
		return "等待审批或组网配置"
	case !s.ready():
		return "正在准备组网"
	default:
		return "已连接"
	}
}

func (s status) detail() string {
	if s.ready() {
		return fmt.Sprintf("%s   ·   %d 条主机路由", s.Node, len(s.Routes))
	}
	if s.Message != "" && s.Message != s.title() {
		return s.Message
	}
	if !s.Running {
		return "连接后可使用其他应用访问组网设备"
	}
	if s.Admitted == 0 && s.GatewayOnline == 1 {
		return "请在网关确认设备审批和分组"
	}
	return "等待系统 VPN 和授权路由生效"
}

func (p peer) path() string {
	route := p.Traffic.Preferred
	if route == "" || route == "none" {
		route = p.Link
	}
	var title string
	switch route {
	case "direct":
		title = "直连"
	case "node":
		title = "节点中继"
	case "site":
		title = "站点中继"
	case "relay":
		title = "中继"
	case "pending":
		title = "正在建链"
	default:
		return "尚未验证路径"
	}
	if route == "direct" {
		switch {
		case p.Testing:
			title += " · 探测中"
		case p.TimedOut:
			title += " · 探测超时"
		case p.RttUs > 0:
			title += fmt.Sprintf(" · %.1f ms", float64(p.RttUs)/1000)
		}
	}
	return title
}

func size(n uint64) string {
	if n < 1024 {
		return fmt.Sprintf("%d B", n)
	}
	if n < 1<<20 {
		return fmt.Sprintf("%.1f KiB", float64(n)/1024)
	}
	return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
}

func (p peer) stats() string {
	var tx, rx uint64
	for _, b := range []counters{p.Traffic.Direct, p.Traffic.Relay, p.Traffic.Site, p.Traffic.Node} {
		tx += b.Tx
		rx += b.Rx
	}
	value := "↑ " + size(tx) + "    ↓ " + size(rx)
	if v := p.Traffic.IdleMs; v != nil && *v < 1<<42 {
		value += "    最近发送 " + (time.Duration(*v) * time.Millisecond).Round(time.Second).String() + " 前"
	}
	return value
}

// Each native host sends a complete snapshot. A page cannot revive an older
// session or display peer information while routes are being replaced.
func decode(raw any, old status) (status, bool) {
	text, ok := raw.(string)
	var s status
	if !ok || len(text) > 1<<20 || json.Unmarshal([]byte(text), &s) != nil ||
		s.Session < old.Session || (s.Session == old.Session && s.Running && s.RouteEpoch < old.RouteEpoch) ||
		len(s.Peers) > 32 {
		return old, false
	}
	if !s.ready() {
		s.Peers = nil
		s.LocalIP = ""
	}
	return s, true
}

func text(id, class string, f func() string) core.Node {
	return core.Text{TestID: id, ContentFunc: f, Class: class}
}
func button(id, class string, label func() string, press func()) core.Node {
	return core.View{TestID: id, Role: core.RoleButton, LabelFunc: label, Class: "rounded-xl items-center justify-center " + class,
		OnPress: func(core.PressEvent) { press() }, Children: []core.Node{
			text("", "font-semibold text-slate-900", label),
		}}
}
func fixed(s string) func() string { return func() string { return s } }

func screen(cx *core.Scope) core.Node {
	model := core.NewSignal(cx, &status{})
	update := func(value any) {
		if next, ok := decode(value, *model.Get()); ok {
			model.Set(&next)
		}
	}
	cx.OnHostEvent("status", update)
	cx.CallHost("status", nil, func(r any, e error) {
		if e == nil {
			update(r)
		}
	})
	copyIP := func(ip string) {
		if v, err := netip.ParseAddr(ip); err == nil && v.Is4() {
			cx.PostHost("copy", ip)
		}
	}
	peers := core.Each(func() []peer { return model.Get().Peers }, func(p peer) string { return p.Name },
		func(_ *core.Scope, get func() peer, _ func() int) core.Node {
			key := get().Name
			return core.View{Class: "bg-white rounded-2xl p-4 gap-3", Children: []core.Node{
				core.View{Class: "flex-row items-center gap-2", Children: []core.Node{
					text("name-"+key, "flex-1 text-lg font-semibold text-slate-900", func() string { return get().Name }),
					text("path-"+key, "text-sm font-medium text-teal-700", func() string { return get().path() }),
				}},
				core.View{Class: "flex-row gap-3 items-center", Children: []core.Node{
					button("copy-"+key, "px-3 h-10 bg-slate-100", func() string { return get().IP + "   复制" }, func() { copyIP(get().IP) }),
					core.Show{When: func() bool { return get().Link == "direct" }, Then: func(_ *core.Scope) core.Node {
						return button("probe-"+key, "px-3 h-10 bg-teal-100", fixed("测延迟"), func() {
							cx.PostHost("probe", map[string]any{"peer": get().Name, "session": model.Get().Session})
						})
					}},
				}},
				text("stats-"+key, "text-xs text-slate-500", func() string { return get().stats() }),
			}}
		})
	return core.Scroll{Class: "flex-1 bg-slate-100", Children: []core.Node{
		core.View{Class: "p-5 gap-4", Children: []core.Node{
			core.View{Class: "flex-row items-center", Children: []core.Node{
				core.Text{Content: "FastPeer", Class: "flex-1 text-2xl font-bold text-slate-900"},
				core.Show{When: func() bool { return !model.Get().Running }, Then: func(_ *core.Scope) core.Node {
					return button("enroll", "bg-white px-3 h-10", fixed("输入接入码"), func() { cx.PostHost("enroll", nil) })
				}},
			}},
			core.View{Class: "rounded-2xl p-5 gap-3 bg-slate-900", Children: []core.Node{
				text("layers", "text-sm text-teal-200", func() string {
					s := model.Get()
					g, v := "离线", "未启用"
					if s.GatewayOnline == 1 {
						g = "在线"
					}
					if s.VPN {
						v = "已启用"
					}
					return "网关 " + g + "     /     VPN " + v
				}),
				text("title", "text-2xl font-semibold text-white", func() string { return model.Get().title() }),
				text("detail", "text-sm text-slate-300", func() string { return model.Get().detail() }),
				core.Show{When: func() bool { return model.Get().ready() }, Then: func(_ *core.Scope) core.Node {
					return button("local", "bg-white h-11", func() string { return model.Get().LocalIP + "    复制本机地址" }, func() { copyIP(model.Get().LocalIP) })
				}},
				button("toggle", "bg-teal-200 h-12", func() string {
					if model.Get().Running {
						return "断开连接"
					}
					return "连接组网"
				}, func() {
					if model.Get().Running {
						cx.PostHost("disconnect", nil)
					} else {
						cx.PostHost("connect", nil)
					}
				}),
			}},
			text("devices", "text-base font-semibold text-slate-700", func() string { return fmt.Sprintf("组网设备    %d", len(model.Get().Peers)) }),
			core.Show{When: func() bool { return len(model.Get().Peers) == 0 }, Then: func(_ *core.Scope) core.Node {
				return core.Text{Class: "text-sm text-slate-500", Content: "授权设备将在连接后显示。只有发起通信后，才能确认对端路径。"}
			}},
			peers,
		}},
	}}
}
func main() { nsgo.Run(screen, nsgo.WindowSize(390, 800)) }
