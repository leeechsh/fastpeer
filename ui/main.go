package main

import (
	"errors"

	"github.com/leeechsh/fastpeer/ui/internal/control"
	"github.com/leeechsh/fastpeer/ui/internal/service"
	"github.com/leeechsh/fastpeer/ui/internal/userdaemon"
	"github.com/nsgo-dev/nsgo/core"
	"net"
	"reflect"
	"runtime"
	"strconv"
	"strings"
)

type model struct {
	owner      *core.Scope
	client     control.Client
	state      *core.Signal[control.Status]
	notice     *core.Signal[string]
	busy       *core.Signal[bool]
	svc        *core.Signal[service.State]
	updateTag  *core.Signal[string]
	inspection uint64 // ignore older inspections that complete after a management operation
}

func initialModel(cx *core.Scope, state control.Status) *model {
	return &model{
		owner: cx, client: control.Default(),
		state:  core.NewSignalFunc(cx, state, func(a, b control.Status) bool { return reflect.DeepEqual(a, b) }),
		notice: core.NewSignal(cx, ""), busy: core.NewSignal(cx, false),
		svc: core.NewSignal(cx, service.State{}), updateTag: core.NewSignal(cx, ""),
	}
}
func newModel(cx *core.Scope) *model {
	m := initialModel(cx, control.Status{State: "loading"})
	ctx := cx.Context()
	go m.client.Watch(ctx, func(s control.Status) { cx.Post(func() { m.state.Set(s) }) })
	m.refresh()
	// Look again whenever the service appears or disappears.
	reachable := true
	cx.Effect(func() {
		now := m.state.Get().State != "unavailable"
		if now != reachable {
			reachable = now
			m.refresh()
		}
	})
	return m
}

// Replaced in tests, which must not depend on this machine's installation.
var (
	inspect    = service.Inspect
	runService = service.Run
)

// refresh inspects the installation off the interface thread: it reads files.
func (m *model) refresh() {
	m.inspection++
	generation := m.inspection
	check := inspect
	go func() {
		s := check()
		m.owner.Post(func() {
			if m.inspection == generation {
				m.svc.Set(s)
			}
		})
	}()
}

var serviceDone = map[service.Action]string{
	// The watch, not a successful installer exit, determines availability.
	service.Install:   "",
	service.Start:     "后台服务已启动",
	service.Stop:      "后台服务已停止，配置和节点身份已保留",
	service.Uninstall: "后台服务已卸载，配置和节点身份已保留",
	service.Purge:     "后台服务、配置和节点身份已删除",
}

// manage asks the system for administrator rights; only these actions need them.
func (m *model) manage(a service.Action) {
	if m.busy.Get() || m.state.Get().ReadOnly {
		return
	}
	if a != service.Install && !m.svc.Get().Installed {
		m.notice.Set("后台服务未安装")
		return
	}
	m.busy.Set(true)
	if userdaemon.Dir() != "" {
		m.notice.Set("正在管理用户后台…")
	} else {
		m.notice.Set("正在等待管理员授权…")
	}
	ctx := m.owner.Context()
	run, check := runService, inspect
	go func() {
		err := run(ctx, a)
		s := check()
		m.owner.Post(func() {
			m.busy.Set(false)
			m.inspection++
			m.svc.Set(s)
			switch {
			case errors.Is(err, service.ErrCanceled):
				m.notice.Set("已取消，后台服务没有改动")
			case err != nil:
				m.notice.Set(err.Error())
			default:
				m.notice.Set(serviceDone[a])
			}
		})
	}()
}

// message is the line under the status. The generic "service unreachable"
// error gives way to anything more specific.
func message(m *model) string {
	s, v := m.state.Get(), m.svc.Get()
	if s.Error != "" && s.State != "unavailable" {
		return s.Error
	}
	if n := m.notice.Get(); n != "" {
		return n
	}
	if s.State == "unavailable" && v.Checked && (!v.Installed || v.Stopped) {
		return ""
	}
	return s.Error
}
func serviceText(v service.State, s control.Status) string {
	switch {
	case !v.Checked:
		return "正在检查后台服务"
	case !v.Installed:
		return "后台服务未安装。安装服务和创建虚拟网卡需要管理员权限。"
	case v.Stopped && s.State == "unavailable":
		return "后台服务已停止，可以重新启动。"
	case v.Outdated:
		return "后台服务与本程序附带的版本不同，可以更新。"
	case s.State == "unavailable":
		return "后台服务已注册，正在重试本机控制连接。"
	}
	if s.State != "" && s.State != "loading" {
		return "后台服务正在运行"
	}
	return "后台服务已安装"
}
func installLabel(v service.State) string {
	switch {
	case v.Checked && !v.Installed:
		return "安装后台服务"
	case v.Outdated:
		return "更新后台服务"
	}
	return "重新安装后台服务"
}
func (m *model) send(cx *core.Scope, r control.Request, done func()) {
	if m.busy.Get() || !canEdit(m.state.Get()) {
		return
	}
	m.busy.Set(true)
	m.notice.Set("")
	ctx := m.owner.Context()
	go func() {
		err := m.client.Do(ctx, r)
		m.owner.Post(func() {
			m.busy.Set(false)
			if err != nil {
				m.notice.Set(err.Error())
			} else {
				m.notice.Set("操作已提交")
				if done != nil {
					cx.Post(done)
				}
			}
		})
	}()
}
func stateText(s control.Status, v service.State) string {
	if s.State == "unavailable" && v.Checked && !v.Installed {
		return "后台服务未安装"
	}
	if s.State == "unavailable" && v.Stopped {
		return "后台服务已停止"
	}
	label := map[string]string{"loading": "正在读取服务状态", "unavailable": "无法连接本机控制接口", "stopped": "已断开", "connecting": "正在连接网关", "online": "已登录网关", "reconnecting": "正在重新连接", "failed": "连接失败"}[s.State]
	if s.Node != "" {
		label += " · " + s.Node
	}
	return label
}
func localIPText(s control.Status) string {
	return "本机组网 IP：" + s.LocalIP
}
func tunnelText(p control.Peer) string {
	return strings.TrimSpace(p.Name+"  "+p.IP) + "  ·  " + withLabel(tunnelPathParts(p))
}
func tunnelPathParts(p control.Peer) (string, string) {
	v := map[string]string{"direct": "直连", "relay": "中继", "pending": "建链中", "none": "未建链"}[p.Link]
	if p.Link == "direct" {
		switch {
		case p.Testing:
			return v, "测试中…"
		case p.TimedOut:
			return v, "超时"
		case p.RTTUs > 0:
			return v, strconv.FormatFloat(float64(p.RTTUs)/1000, 'f', 2, 64) + " ms"
		}
	}
	return v, ""
}
func action(s control.Status) (string, string) {
	if s.Wanted {
		return "断开连接", "disconnect"
	}
	return "连接", "connect"
}
func button(id string, label func() string, fn func()) core.Node {
	return core.View{TestID: id, Role: core.RoleButton, LabelFunc: label, Class: "px-3 py-1 rounded bg-blue-700", OnPress: func(core.PressEvent) { fn() }, Children: []core.Node{core.Text{ContentFunc: label, Class: "text-white"}}}
}

var readOnlyNotice = func() string {
	if runtime.GOOS == "windows" {
		return "只读模式 · 本机已由其他账户管理，修改连接和配置需要管理员权限"
	}
	return "只读模式 · 修改连接和配置需要 root 或 fastpeer 组权限"
}()

func canEdit(s control.Status) bool {
	// Only macOS has an operator-only endpoint and accepts input before installation.
	return !s.ReadOnly && (runtime.GOOS == "darwin" || (s.State != "" && s.State != "loading" && s.State != "unavailable"))
}

// Scope the input values to this branch. Losing access or reconnecting
// unmounts the form and discards any unsaved credentials.
func settings(cx *core.Scope, m *model) core.Node {
	addr := core.NewSignal(cx, "")
	key := core.NewSignal(cx, "")
	edited := false
	cx.Effect(func() {
		s := m.state.Get()
		if !edited && s.Host != "" {
			addr.Set(net.JoinHostPort(s.Host, strconv.Itoa(s.Port)))
		}
	})
	save := func() {
		h, p, err := net.SplitHostPort(strings.TrimSpace(addr.Get()))
		n, e := strconv.Atoi(p)
		if err != nil || h == "" || e != nil || n < 1 || n > 65535 {
			m.notice.Set("请输入主机和端口，例如 vpn.example.com:27183")
			return
		}
		k := key.Get()
		if k != "" && (len(k) != 16 || k[0] == '0' || strings.Trim(k, "0123456789") != "") {
			m.notice.Set("Token 需要 16 位十进制数字，首位不能为零")
			return
		}
		m.send(cx, control.Request{Op: "configure", Host: h, Port: n, Token: k}, func() { key.Set(""); edited = false })
	}
	toggle := func() { _, op := action(m.state.Get()); m.send(cx, control.Request{Op: op}, nil) }
	field := "h-9 px-2 rounded border border-neutral-400 text-neutral-900 bg-white"
	return core.View{Class: "gap-2", Children: []core.Node{
		core.Show{When: func() bool { return hasModes(m.state.Get()) },
			Then: func(scope *core.Scope) core.Node { return modeSettings(scope, m, field) }},
		core.Text{Content: "服务器地址（主机:端口）"},
		core.Input{TestID: "server", Value: addr.Get, OnChange: func(v string) { edited = true; addr.Set(v) }, Placeholder: "vpn.example.com:27183", Class: field, MaxLength: 258},
		core.Text{ContentFunc: func() string {
			if m.state.Get().Configured {
				return "Token 已设置，同一服务器可留空"
			}
			return "Token"
		}},
		core.Input{TestID: "token", Value: key.Get, Masked: true, NoAutoCorrect: true, MaxLength: 16, OnChange: key.Set, Class: field},
		core.View{Class: "flex-row gap-2", Children: []core.Node{button("save", func() string { return "保存配置" }, save), button("toggle", func() string { v, _ := action(m.state.Get()); return v }, toggle)}},
	}}
}

func screen(cx *core.Scope, m *model) core.Node {
	cx.OnKeyWith("mod+q", core.KeyOptions{When: core.KeyAlways}, cx.Quit)
	forwards := core.NewSignal(cx, false)
	return core.Show{When: forwards.Get, Then: func(scope *core.Scope) core.Node {
		return forwardScreen(scope, m, func() { forwards.Set(false) })
	}, Else: func(scope *core.Scope) core.Node {
		return connectionScreen(scope, m, func() { forwards.Set(true) })
	}}
}

func connectionScreen(cx *core.Scope, m *model, openForwards func()) core.Node {
	return core.Scroll{Class: "flex-1", Children: []core.Node{core.View{Class: "p-4 gap-2", Children: []core.Node{
		core.Text{Content: productLabel, Class: "text-xl font-semibold"},
		core.Text{ContentFunc: func() string { return stateText(m.state.Get(), m.svc.Get()) }},
		core.Show{When: func() bool { return hasModes(m.state.Get()) }, Then: func(*core.Scope) core.Node {
			return core.Text{ContentFunc: func() string { return modeText(m.state.Get()) }, Class: "font-semibold"}
		}},
		core.Show{When: func() bool { return m.state.Get().LocalIP != "" }, Then: func(*core.Scope) core.Node {
			return core.Text{ContentFunc: func() string { return localIPText(m.state.Get()) }}
		}},
		core.Show{When: func() bool { return canForward(m.state.Get()) }, Then: func(*core.Scope) core.Node {
			return button("forwards", func() string { return "管理端口转发" }, openForwards)
		}},
		core.Show{When: func() bool { return canEdit(m.state.Get()) },
			Then: func(scope *core.Scope) core.Node { return settings(scope, m) },
			Else: func(*core.Scope) core.Node {
				return core.Text{ContentFunc: func() string {
					if m.state.Get().ReadOnly {
						return readOnlyNotice
					}
					return ""
				}}
			}},
		core.Text{ContentFunc: func() string { return message(m) }},
		button("check-update", func() string { return "检查更新" }, m.checkUpdate),
		core.Show{When: func() bool { return m.updateTag.Get() != "" && !m.state.Get().ReadOnly }, Then: func(*core.Scope) core.Node {
			return button("apply-update", func() string {
				return "更新至 " + service.ShortTag(m.updateTag.Get()) + " 并重启服务（隧道将断开）"
			}, m.installUpdate)
		}},
		peerList(m),
		core.Text{ContentFunc: func() string {
			if v := m.svc.Get().InstalledVersion; v != "" {
				return "后台服务 · " + v
			}
			return "后台服务"
		}, Class: "font-semibold"},
		core.Text{ContentFunc: func() string { return serviceText(m.svc.Get(), m.state.Get()) }},
		core.Show{When: func() bool {
			return !m.state.Get().ReadOnly && (runtime.GOOS == "darwin" || m.state.Get().State != "loading")
		},
			Then: func(*core.Scope) core.Node {
				return core.View{Class: "gap-2", Children: []core.Node{
					core.Show{When: func() bool { return m.svc.Get().Installed }, Then: func(*core.Scope) core.Node {
						return core.View{Class: "flex-row gap-2", Children: []core.Node{
							button("service-start", func() string { return "启动后台服务" }, func() { m.manage(service.Start) }),
							button("service-stop", func() string { return "停止后台服务" }, func() { m.manage(service.Stop) }),
						}}
					}},
					core.Show{When: func() bool { return userdaemon.Dir() == "" }, Then: func(*core.Scope) core.Node {
						return core.View{Class: "gap-2", Children: []core.Node{core.View{Class: "flex-row gap-2", Children: []core.Node{
							button("service", func() string { return installLabel(m.svc.Get()) }, func() { m.manage(service.Install) }),
							button("uninstall", func() string { return "卸载后台服务" }, func() { m.manage(service.Uninstall) })}},
							core.Text{Content: "卸载会保留配置和节点身份，重新安装后可直接连接。"}}}
					}},
				}}
			}},
		core.Text{Content: "退出界面不会断开连接。终端用 Tab 切换，Enter 确认，Ctrl+Q 退出。"}}}}}
}

func peerList(m *model) core.Node {
	return core.View{Class: "gap-2", Children: []core.Node{
		core.Show{When: func() bool { return m.state.Get().NodeProvider != nil }, Then: func(*core.Scope) core.Node {
			return core.Text{ContentFunc: func() string { return providerText(m.state.Get().NodeProvider) }, Class: "text-sm"}
		}},
		core.Text{Content: "节点详情", Class: "font-semibold"},
		core.Show{When: func() bool { return canPingAll(m.state.Get()) }, Then: func(*core.Scope) core.Node {
			return button("ping-all", func() string { return "测试全部直连节点延迟" }, func() { m.ping("") })
		}},
		core.Show{When: func() bool { return len(m.state.Get().Peers) == 0 }, Then: func(*core.Scope) core.Node {
			return core.Text{Content: "暂无节点"}
		}},
		core.Each(func() []control.Peer { return m.state.Get().Peers }, func(p control.Peer) string { return p.Name },
			func(_ *core.Scope, peer func() control.Peer, _ func() int) core.Node {
				label := func() string { return linkText(peer()) }
				details := func() string { return trafficDetails(peer()) }
				return core.View{Class: "p-2 gap-1 rounded border border-neutral-400", Children: []core.Node{
					core.View{Class: "flex-row gap-2", Children: []core.Node{
						core.Text{ContentFunc: label, Class: "flex-1 font-semibold"},
						core.Show{When: func() bool { return m.state.Get().CanPing && peer().Link == "direct" && !peerOffline(peer()) }, Then: func(*core.Scope) core.Node {
							return button("ping-"+peer().Name, func() string {
								if t := peer().Traffic; t != nil && t.Preferred != "direct" {
									return "测直连延迟"
								}
								return "测延迟"
							}, func() { m.ping(peer().Name) })
						}},
					}},
					core.Show{When: func() bool { return details() != "" }, Then: func(*core.Scope) core.Node {
						return core.Text{ContentFunc: details, Class: "text-sm"}
					}},
				}}
			}),
	}}
}
