package main

import (
	"errors"
	"fmt"

	"github.com/leeechsh/fastpeer/ui/internal/control"
	"github.com/leeechsh/fastpeer/ui/internal/login"
	"github.com/leeechsh/fastpeer/ui/internal/service"
	"github.com/leeechsh/fastpeer/ui/internal/userdaemon"
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/icons/lucide"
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
	if s.SignedOut && s.State == "stopped" {
		return "尚未登录"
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

// settings leads with the account login. The gateway and Token form stays one
// click away for self-hosted gateways.
func settings(cx *core.Scope, m *model) core.Node {
	manual := core.NewSignal(cx, false)
	return core.Show{When: manual.Get,
		Then: func(scope *core.Scope) core.Node { return tokenSettings(scope, m, func() { manual.Set(false) }) },
		Else: func(*core.Scope) core.Node { return accountSettings(m, func() { manual.Set(true) }) }}
}

func accountSettings(m *model, useToken func()) core.Node {
	return card(
		cardTitle(lucide.UserRound(), label("账号")),
		liveText(func() string { return accountNote(m.state.Get()) }, noteText),
		core.Show{When: func() bool { return m.state.Get().Account != nil },
			Then: func(*core.Scope) core.Node {
				return buttonRow(
					button("logout", secondary, lucide.LogOut(), label("退出登录"), m.signOut),
					button("login", secondary, lucide.LogIn(), label("重新登录"), func() { m.signIn(login.DefaultProvider) }),
				)
			},
			Else: func(*core.Scope) core.Node {
				return buttonRow(
					button("login", primary, lucide.LogIn(), label("使用 Microsoft 登录"), func() { m.signIn(login.DefaultProvider) }),
					button("use-token", secondary, lucide.KeyRound(), label("使用 Token"), useToken),
				)
			}},
	)
}

// afterQuit runs in the plain terminal once the terminal interface has closed.
// The interface then opens again with the line it returns.
var afterQuit func() string

// signIn waits in the background for the browser login to finish.
func (m *model) signIn(provider string) {
	if m.busy.Get() || !canEdit(m.state.Get()) {
		return
	}
	if inTerminal && needsCode() {
		// The address is too long for this screen: broken over lines between
		// borders, it cannot be copied. The plain terminal takes over for it.
		afterQuit = func() string { return terminalLogin(provider) }
		m.owner.Quit()
		return
	}
	m.busy.Set(true)
	m.notice.Set("已在浏览器中打开登录页面，完成后回到这里")
	ctx := m.owner.Context()
	go func() {
		res, err := signIn(ctx, m.client, loginRequest{provider: provider, site: loginSite(), open: openBrowser})
		m.owner.Post(func() {
			m.busy.Set(false)
			if err != nil {
				m.notice.Set(err.Error())
			} else {
				m.notice.Set(signedInText(res))
			}
		})
	}()
}

func (m *model) signOut() {
	if m.busy.Get() || !canEdit(m.state.Get()) {
		return
	}
	m.busy.Set(true)
	m.notice.Set("正在退出登录")
	ctx := m.owner.Context()
	go func() {
		err := signOut(ctx, m.client)
		m.owner.Post(func() {
			m.busy.Set(false)
			if err != nil {
				m.notice.Set(err.Error())
			} else {
				m.notice.Set("已退出账号")
			}
		})
	}()
}

// Scope the input values to this branch. Losing access or reconnecting
// unmounts the form and discards any unsaved credentials.
func tokenSettings(cx *core.Scope, m *model, useAccount func()) core.Node {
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
	return card(
		cardTitle(lucide.Server(), label("网关")),
		core.View{Class: stackField, Children: []core.Node{
			text("服务器地址（主机:端口）", noteText),
			core.Input{TestID: "server", Value: addr.Get, OnChange: func(v string) { edited = true; addr.Set(v) }, Placeholder: "vpn.example.com:27183", NoAutoCorrect: true, Class: inputLook, MaxLength: 258},
		}},
		core.View{Class: stackField, Children: []core.Node{
			liveText(func() string {
				if m.state.Get().Configured {
					return "Token 已设置，同一服务器可留空"
				}
				return "Token"
			}, noteText),
			core.Input{TestID: "token", Value: key.Get, Masked: true, NoAutoCorrect: true, MaxLength: 16, OnChange: key.Set, Placeholder: "16 位数字", Class: inputLook},
		}},
		buttonRow(
			button("save", primary, nil, label("保存配置"), save),
			button("use-account", secondary, lucide.LogIn(), label("改用 Microsoft 登录"), useAccount),
		),
	)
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
	state, svc := m.state.Get, m.svc.Get
	missing := func() bool { return svc().Checked && !svc().Installed }
	footer := "退出界面不会断开连接。"
	if inTerminal {
		footer += "Tab 切换，Enter 确认，Ctrl+Q 退出。"
	}
	return page(m,
		statusCard(cx, m),
		// Nothing else works before the service exists, so installing it comes first.
		when(missing, func() core.Node { return serviceCard(m) }),
		core.Show{When: func() bool { return canEdit(state()) },
			Then: func(scope *core.Scope) core.Node { return settings(scope, m) },
			Else: func(*core.Scope) core.Node {
				return when(func() bool { return state().ReadOnly }, func() core.Node {
					return card(core.View{Class: "flex-row items-center gap-2", Children: nodes(
						glyph(lucide.Lock(), "size-4 text-slate-500 dark:text-slate-400"),
						text(readOnlyNotice, "flex-1 "+bodyText),
					)})
				})
			}},
		core.Show{When: func() bool { return canEdit(state()) && hasModes(state()) },
			Then: func(scope *core.Scope) core.Node { return modeSettings(scope, m) }},
		when(func() bool { return canForward(state()) }, func() core.Node {
			return card(core.View{Class: twoLines + "gap-3", Children: nodes(
				core.View{Class: "flex-1 " + stackTight, Children: []core.Node{
					cardTitle(lucide.Cable(), label("端口转发")),
					liveText(func() string {
						if n := len(state().Forwards); n > 0 {
							return fmt.Sprintf("已有 %d 条规则", n)
						}
						return "把本机端口转发到其他节点的服务"
					}, noteText),
				}},
				button("forwards", secondary, nil, label("管理端口转发"), openForwards),
			)})
		}),
		peerList(m),
		when(func() bool { return !missing() }, func() core.Node { return serviceCard(m) }),
		text(footer, "text-center "+noteText),
	)
}

func statusCard(cx *core.Scope, m *model) core.Node {
	state := m.state.Get
	return card(
		core.View{Class: "flex-row items-center gap-2", Children: nodes(
			appMark(),
			text("FastPeer", heading),
			text(strings.TrimSpace(versionFile), "flex-1 "+noteText),
			when(func() bool {
				s := state()
				return canEdit(s) && !s.SignedOut && s.State != "unavailable" && s.State != "loading"
			}, func() core.Node {
				toggle := func() { _, op := action(state()); m.send(cx, control.Request{Op: op}, nil) }
				title := func() string { v, _ := action(state()); return v }
				return core.Show{When: func() bool { return state().Wanted },
					Then: func(*core.Scope) core.Node { return button("toggle", secondary, lucide.Power(), title, toggle) },
					Else: func(*core.Scope) core.Node { return button("toggle", primary, lucide.Power(), title, toggle) }}
			}),
		)},
		core.View{Class: stackTight, Children: []core.Node{
			core.View{Class: "flex-row items-center gap-2", Children: []core.Node{
				statusDot(func() string { return stateTone(state()) }),
				liveText(func() string { return stateText(state(), m.svc.Get()) }, "flex-1 "+titleText),
			}},
			when(func() bool { return state().LocalIP != "" }, func() core.Node {
				return liveText(func() string { return localIPText(state()) }, "pl-4 "+noteText)
			}),
			when(func() bool { return hasModes(state()) }, func() core.Node {
				return liveText(func() string { return modeText(state()) }, "pl-4 "+noteText)
			}),
		}},
	)
}

func serviceCard(m *model) core.Node {
	state, svc := m.state.Get, m.svc.Get
	return card(
		cardTitle(lucide.HardDrive(), func() string {
			if v := svc().InstalledVersion; v != "" {
				return "后台服务 · " + v
			}
			return "后台服务"
		}, button("check-update", quiet, lucide.RefreshCw(), label("检查更新"), m.checkUpdate)),
		liveText(func() string { return serviceText(svc(), state()) }, bodyText),
		when(func() bool { return m.updateTag.Get() != "" && !state().ReadOnly }, func() core.Node {
			return core.View{Class: stackTight + " items-start", Children: []core.Node{
				button("apply-update", primary, lucide.Download(), func() string {
					return "更新至 " + service.ShortTag(m.updateTag.Get()) + " 并重启服务"
				}, m.installUpdate),
				text("重启服务时隧道会短暂断开。", noteText),
			}}
		}),
		when(func() bool { return !state().ReadOnly && (runtime.GOOS == "darwin" || state().State != "loading") }, func() core.Node {
			system := userdaemon.Dir() == ""
			return core.View{Class: stackLoose, Children: nodes(
				when(func() bool { return svc().Installed }, func() core.Node {
					return buttonRow(
						button("service-start", secondary, lucide.Play(), label("启动后台服务"), func() { m.manage(service.Start) }),
						button("service-stop", secondary, lucide.Square(), label("停止后台服务"), func() { m.manage(service.Stop) }),
					)
				}),
				when(func() bool { return system && !svc().Installed }, func() core.Node {
					return buttonRow(button("service", primary, lucide.Download(), func() string { return installLabel(svc()) }, func() { m.manage(service.Install) }))
				}),
				when(func() bool { return system && svc().Installed }, func() core.Node {
					return core.View{Class: stackLoose, Children: []core.Node{
						buttonRow(
							button("service", secondary, lucide.RotateCw(), func() string { return installLabel(svc()) }, func() { m.manage(service.Install) }),
							button("uninstall", danger, lucide.Trash(), label("卸载后台服务"), func() { m.manage(service.Uninstall) }),
						),
						text("卸载会保留配置和节点身份，重新安装后可直接连接。", noteText),
					}}
				}),
			)}
		}),
	)
}

func peerList(m *model) core.Node {
	state := m.state.Get
	return core.View{Class: stackLoose, Children: []core.Node{
		when(func() bool { return state().NodeProvider != nil }, func() core.Node {
			return card(cardTitle(lucide.Waypoints(), label("本机节点中继")),
				core.View{Class: stackTight, Children: []core.Node{
					factRow(func() detail {
						p := state().NodeProvider
						if p == nil {
							return detail{}
						}
						return detail{Key: "配对", Value: fmt.Sprintf("已配对 %d · 等待 %d", p.Paired, p.Waiting)}
					}),
					factRow(func() detail {
						p := state().NodeProvider
						if p == nil {
							return detail{}
						}
						return detail{Key: "累计转发", Value: fmt.Sprintf("%s · %d 个业务包 · 验证包 %d", byteText(p.Bytes), p.Packets, p.Probes)}
					}),
				}})
		}),
		core.View{Class: "flex-row items-center gap-2", Children: []core.Node{
			text("节点详情", titleText),
			badge(func() string { return strconv.Itoa(len(state().Peers)) }, toneSlate),
			core.View{Class: "flex-1"},
			when(func() bool { return canPingAll(state()) }, func() core.Node {
				return button("ping-all", quiet, lucide.Activity(), label("测试全部直连节点延迟"), func() { m.ping("") })
			}),
		}},
		when(func() bool { return len(state().Peers) == 0 }, func() core.Node {
			return card(text("暂无节点", "text-center "+noteText))
		}),
		core.Each(func() []control.Peer { return state().Peers }, func(p control.Peer) string { return p.Name },
			func(_ *core.Scope, peer func() control.Peer, _ func() int) core.Node { return peerCard(m, peer) }),
	}}
}

func peerCard(m *model, peer func() control.Peer) core.Node {
	style := func() routeStyle { return peerStyle(peer()) }
	extra := func() string { _, v := peerPathParts(peer()); return v }
	facts := func(volume bool) func() []detail {
		return func() []detail {
			var out []detail
			for _, d := range peerDetails(peer()) {
				if d.Volume == volume {
					out = append(out, d)
				}
			}
			return out
		}
	}
	list := func(volume bool) core.Node {
		rows := facts(volume)
		return when(func() bool { return len(rows()) > 0 }, func() core.Node {
			return core.View{Class: stackLoose, Children: nodes(
				divider(),
				core.View{Class: stackTight, Children: []core.Node{
					core.Each(rows, func(d detail) string { return d.Key }, func(_ *core.Scope, d func() detail, _ func() int) core.Node { return factRow(d) }),
				}},
			)}
		})
	}
	return card(
		core.View{Class: twoLines + "gap-3", Children: []core.Node{
			core.View{Class: twoLines + "flex-1 gap-3", LabelFunc: func() string { return linkText(peer()) }, Children: []core.Node{
				routeTile(style),
				core.View{Class: "flex-1 " + stackTight, Children: []core.Node{
					core.Text{ContentFunc: func() string { return peer().Name }, Class: titleText, MaxLines: 1, EllipsizeMode: core.EllipsizeMiddle},
					when(func() bool { return peer().IP != "" }, func() core.Node { return liveText(func() string { return peer().IP }, noteText) }),
				}},
				core.View{Class: "max-w-40 items-end " + stackTight, Children: []core.Node{
					core.Text{ContentFunc: func() string { v, _ := peerPathParts(peer()); return v }, MaxLines: 1,
						ClassFunc: func() string { return buttonFont + style().ink }},
					when(func() bool { return extra() != "" }, func() core.Node {
						return core.Text{ContentFunc: extra, Class: "text-right " + noteText, MaxLines: 1, EllipsizeMode: core.EllipsizeMiddle}
					}),
				}},
			}},
			when(func() bool { return m.state.Get().CanPing && peer().Link == "direct" && !peerOffline(peer()) }, func() core.Node {
				return button("ping-"+peer().Name, secondary, nil, func() string {
					if t := peer().Traffic; t != nil && t.Preferred != "direct" {
						return "测直连延迟"
					}
					return "测延迟"
				}, func() { m.ping(peer().Name) })
			}),
		}},
		list(false), list(true),
	)
}

// factRow aligns values in a column. Sentences take the whole row.
func factRow(d func() detail) core.Node {
	return core.View{Class: "flex-row items-start gap-2", LabelFunc: func() string { return withLabel(d().Key, d().Value) }, Children: []core.Node{
		core.Text{ContentFunc: func() string { return d().Key }, ClassFunc: func() string {
			if d().Value == "" {
				return "flex-1 " + valueText
			}
			return "w-20 " + noteText
		}},
		when(func() bool { return d().Value != "" }, func() core.Node {
			return liveText(func() string { return d().Value }, "flex-1 "+valueText)
		}),
	}}
}
