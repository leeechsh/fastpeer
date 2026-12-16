package main

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/leeechsh/fastpeer/ui/internal/control"
	"github.com/nsgo-dev/nsgo/core"
)

// The editor owns its draft. Watch updates may change live route status but
// cannot replace typed values or silently move the edit to another rule.
func forwardPanel(cx *core.Scope, m *model) core.Node {
	draft := core.NewSignal(cx, control.Request{})
	start := func(index int, mesh bool) {
		s := m.state.Get()
		rule, action := newForward(), "add"
		if index > 0 {
			rule, action = s.Forwards[index-1], "edit"
		} else if mesh {
			rule.Host, rule.Via = "", "mesh"
		}
		m.notice.Set("")
		draft.Set(control.Request{Op: "forward", Action: action, Index: index, Revision: s.ForwardRevision, Rule: &rule})
	}
	return core.View{Class: "gap-2", Children: []core.Node{
		core.Text{Content: "端口转发", Class: "text-xl font-semibold"},
		core.Text{ContentFunc: func() string {
			if m.state.Get().MeshForward && m.state.Get().Mode == "tun" {
				return "TUN 模式可直接访问组网 IP。切换至无 TUN 模式可使用 Mesh 端口转发。"
			}
			if !m.state.Get().Wanted {
				return "当前已断开。保存后，下次连接时开始监听。"
			}
			return "仅本机监听。同一台电脑上的其他用户也可以访问这些端口。"
		}, Class: "text-sm"},
		core.Show{When: func() bool { return draft.Get().Rule != nil }, Then: func(scope *core.Scope) core.Node {
			return forwardEditor(scope, m, draft.Get(), func() { draft.Set(control.Request{}) })
		}, Else: func(scope *core.Scope) core.Node {
			confirm := core.NewSignal(scope, "")
			type row struct {
				index    int
				rule     control.Forward
				revision string
			}
			return core.View{Class: "gap-2", Children: []core.Node{
				core.Show{When: func() bool { return m.state.Get().MeshForward && m.state.Get().Mode == "no-tun" }, Then: func(*core.Scope) core.Node {
					return button("forward-mesh", func() string { return "添加 Mesh 转发" }, func() { start(0, true) })
				}},
				button("forward-add", func() string {
					if m.state.Get().MeshForward {
						return "高级 · 添加传统转发"
					}
					return "添加转发"
				}, func() { start(0, false) }),
				core.Show{When: func() bool { return len(m.state.Get().Forwards) == 0 }, Then: func(*core.Scope) core.Node {
					return core.Text{Content: "暂无规则。可将本机端口转发到对端的 SSH 或其他服务。"}
				}},
				core.Each(func() []row {
					s := m.state.Get()
					rows := make([]row, len(s.Forwards))
					for i, r := range s.Forwards {
						rows[i] = row{i + 1, r, s.ForwardRevision}
					}
					return rows
				}, func(r row) string { return r.revision + strconv.Itoa(r.index) }, func(_ *core.Scope, current func() row, _ func() int) core.Node {
					item := current()
					id := strconv.Itoa(item.index)
					key := item.revision + id
					send := func(action string) {
						m.send(scope, control.Request{Op: "forward", Revision: item.revision, Index: item.index, Action: action}, func() { confirm.Set("") })
					}
					return core.View{Class: "p-2 gap-1 rounded border border-neutral-400", Children: []core.Node{
						core.Text{ContentFunc: func() string { return forwardLabel(current().rule, m.state.Get().Peers) }, Class: "font-semibold"},
						core.Text{ContentFunc: func() string { return forwardRoute(current().rule) }, Class: "text-sm"},
						core.Show{When: func() bool { return confirm.Get() == key }, Then: func(*core.Scope) core.Node {
							return core.View{Class: "gap-1", Children: []core.Node{
								core.Text{Content: "删除后，此规则上的连接会关闭。"},
								core.View{Class: "flex-row gap-2", Children: []core.Node{
									button("forward-confirm-"+id, func() string { return "确认删除" }, func() { send("delete") }),
									button("forward-keep-"+id, func() string { return "取消" }, func() { confirm.Set("") }),
								}},
							}}
						}, Else: func(*core.Scope) core.Node {
							return core.View{Class: "flex-row gap-2", Children: []core.Node{
								core.Show{When: func() bool { return current().rule.State == "unavailable" }, Then: func(*core.Scope) core.Node {
									return button("forward-retry-"+id, func() string { return "重试" }, func() { send("enable") })
								}},
								button("forward-edit-"+id, func() string { return "编辑" }, func() {
									if m.state.Get().ForwardRevision == item.revision {
										start(item.index, false)
									}
								}),
								button("forward-toggle-"+id, func() string {
									if current().rule.State == "disabled" {
										return "启用"
									}
									return "停用"
								}, func() {
									if current().rule.State == "disabled" {
										send("enable")
									} else {
										send("disable")
									}
								}),
								button("forward-delete-"+id, func() string { return "删除" }, func() { confirm.Set(key) }),
							}}
						}},
					}}
				}),
			}}
		}},
	}}
}

func forwardEditor(cx *core.Scope, m *model, req control.Request, closeForm func()) core.Node {
	r := *req.Rule
	mesh := r.Via == "mesh"
	legacy := func(node core.Node) core.Node {
		return core.Show{When: func() bool { return !mesh }, Then: func(*core.Scope) core.Node { return node }}
	}
	peerLabel := "目标节点名"
	if mesh {
		peerLabel = "目标节点名或组网 IPv4"
	}
	number := func(n int) string {
		if n == 0 {
			return ""
		}
		return strconv.Itoa(n)
	}
	name, peer := core.NewSignal(cx, r.Name), core.NewSignal(cx, r.Peer)
	bind, host := core.NewSignal(cx, r.Bind), core.NewSignal(cx, r.Host)
	local, port := core.NewSignal(cx, number(r.Listen)), core.NewSignal(cx, number(r.Port))
	proto, via := core.NewSignal(cx, r.Protocol), core.NewSignal(cx, r.Via)
	choose := core.NewSignal(cx, false)
	field := func(key, label, example string, s *core.Signal[string], limit int) core.Node {
		class := "gap-1"
		if key == "listen" {
			class += " flex-1"
		}
		return core.View{Class: class, Children: []core.Node{
			core.Text{Content: label, Class: "text-sm"},
			core.Input{TestID: "forward-" + key, Value: s.Get, OnChange: s.Set, Placeholder: example, NoAutoCorrect: true, Class: "h-9 px-2 rounded border border-neutral-400 bg-white text-neutral-900", MaxLength: limit},
		}}
	}
	cycle := func(id, title, a, b string, s *core.Signal[string]) core.Node {
		return button("forward-"+id, func() string { return title + " " + strings.ToUpper(s.Get()) }, func() {
			if s.Get() == a {
				s.Set(b)
			} else {
				s.Set(a)
			}
		})
	}
	save := func() {
		if req.Revision != m.state.Get().ForwardRevision {
			m.notice.Set("规则已在其他窗口修改，请取消后重新编辑")
			return
		}
		f := control.Forward{Name: strings.TrimSpace(name.Get()), Peer: strings.TrimSpace(peer.Get()), Bind: bind.Get(), Host: strings.TrimSpace(host.Get()), Protocol: proto.Get(), Via: via.Get()}
		f.Listen, _ = strconv.Atoi(strings.TrimSpace(local.Get()))
		f.Port, _ = strconv.Atoi(strings.TrimSpace(port.Get()))
		if f.Name == "" || f.Peer == "" || (!mesh && f.Host == "") {
			m.notice.Set("请填写规则名和所有目标字段")
			return
		}
		if f.Listen < 1024 || f.Listen > 65535 || f.Port < 1 || f.Port > 65535 {
			m.notice.Set("本机端口应为 1024–65535，目标端口应为 1–65535")
			return
		}
		req.Rule = &f
		m.send(cx, req, closeForm)
	}
	title := "新建规则"
	if req.Index > 0 {
		title = fmt.Sprintf("编辑 #%d · 修改转发路径会关闭本规则上的连接", req.Index)
	}
	return core.View{Class: "gap-2", Children: []core.Node{
		core.Text{Content: title, Class: "font-semibold"},
		core.Show{When: func() bool { return mesh }, Then: func(*core.Scope) core.Node {
			return core.Text{Content: "仅监听 127.0.0.1，自动复用组网直连或中继。请确认可通过组网地址访问目标服务。"}
		}},
		field("name", "规则名", "autodl-ssh", name, 63),
		core.View{Class: "flex-row gap-2 items-center", Children: []core.Node{
			field("listen", "本机端口", "2222", local, 5),
			legacy(cycle("bind", "监听", "127.0.0.1", "::1", bind)),
		}},
		field("peer", peerLabel, "输入节点名或从列表选择", peer, 31),
		core.Show{When: func() bool { return len(m.state.Get().Peers) > 0 }, Then: func(*core.Scope) core.Node {
			return core.View{Class: "gap-1", Children: []core.Node{
				button("forward-choose", func() string {
					if choose.Get() {
						return "收起节点列表"
					}
					return "选择节点"
				}, func() { choose.Set(!choose.Get()) }),
				core.Show{When: choose.Get, Then: func(*core.Scope) core.Node {
					return core.Each(func() []control.Peer { return m.state.Get().Peers }, func(p control.Peer) string { return p.Name }, func(_ *core.Scope, p func() control.Peer, _ func() int) core.Node {
						return button("forward-peer-"+p().Name, func() string { return strings.TrimSpace(p().Name + "  " + p().IP) }, func() { peer.Set(p().Name); choose.Set(false) })
					})
				}},
			}}
		}},
		legacy(field("host", "目标主机（从对端访问）", "127.0.0.1", host, 253)),
		field("port", "目标端口", "22", port, 5),
		core.View{Class: "flex-row gap-2", Children: []core.Node{cycle("protocol", "业务", "tcp", "udp", proto), legacy(cycle("via", "隧道", "tcp", "quic", via))}},
		core.View{Class: "flex-row gap-2", Children: []core.Node{
			button("forward-save", func() string { return "保存规则" }, save),
			button("forward-cancel", func() string { return "取消" }, func() { m.notice.Set(""); closeForm() }),
		}},
	}}
}

func canForward(s control.Status) bool { return !s.ReadOnly && s.ForwardRevision != "" && s.Configured }

func forwardScreen(cx *core.Scope, m *model, back func()) core.Node {
	children := []core.Node{}
	if back != nil {
		children = append(children, button("forward-back", func() string { return "返回连接设置" }, back))
	}
	children = append(children, core.Text{ContentFunc: m.notice.Get}, core.Show{When: func() bool { return canForward(m.state.Get()) }, Then: func(scope *core.Scope) core.Node { return forwardPanel(scope, m) }, Else: func(*core.Scope) core.Node {
		return core.Text{Content: "请检查后台版本、配置和本机管理权限"}
	}})
	return core.Scroll{Class: "flex-1", Children: []core.Node{core.View{Class: "p-4 gap-2", Children: children}}}
}
