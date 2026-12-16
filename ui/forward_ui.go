package main

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/leeechsh/fastpeer/ui/internal/control"
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/icons/lucide"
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
	return core.View{Class: stackLoose, Children: []core.Node{
		core.View{Class: stackTight, Children: []core.Node{
			text("端口转发", heading),
			liveText(func() string {
				if m.state.Get().MeshForward && m.state.Get().Mode == "tun" {
					return "TUN 模式可直接访问组网 IP。切换至无 TUN 模式可使用 Mesh 端口转发。"
				}
				if !m.state.Get().Wanted {
					return "当前已断开。保存后，下次连接时开始监听。"
				}
				return "仅本机监听。同一台电脑上的其他用户也可以访问这些端口。"
			}, noteText),
		}},
		core.Show{When: func() bool { return draft.Get().Rule != nil }, Then: func(scope *core.Scope) core.Node {
			return forwardEditor(scope, m, draft.Get(), func() { draft.Set(control.Request{}) })
		}, Else: func(scope *core.Scope) core.Node {
			confirm := core.NewSignal(scope, "")
			type row struct {
				index    int
				rule     control.Forward
				revision string
			}
			mesh := func() bool { return m.state.Get().MeshForward && m.state.Get().Mode == "no-tun" }
			addLabel := func() string {
				if m.state.Get().MeshForward {
					return "高级 · 添加传统转发"
				}
				return "添加转发"
			}
			return core.View{Class: stackLoose, Children: []core.Node{
				core.Show{When: mesh, Then: func(*core.Scope) core.Node {
					return buttonRow(
						button("forward-mesh", primary, lucide.Plus(), label("添加 Mesh 转发"), func() { start(0, true) }),
						button("forward-add", secondary, nil, addLabel, func() { start(0, false) }),
					)
				}, Else: func(*core.Scope) core.Node {
					return buttonRow(button("forward-add", secondary, lucide.Plus(), addLabel, func() { start(0, false) }))
				}},
				when(func() bool { return len(m.state.Get().Forwards) == 0 }, func() core.Node {
					return card(text("暂无规则。可将本机端口转发到对端的 SSH 或其他服务。", "text-center "+noteText))
				}),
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
					return card(
						core.View{Class: stackTight, Children: []core.Node{
							core.View{Class: "flex-row items-center gap-2", LabelFunc: func() string { return forwardLabel(current().rule, m.state.Get().Peers) }, Children: []core.Node{
								core.Text{ContentFunc: func() string { return current().rule.Name }, Class: "flex-1 " + titleText, MaxLines: 1},
								badge(func() string { return strings.ToUpper(current().rule.Protocol) }, toneSlate),
								badge(func() string {
									if r := current().rule; r.Via != "mesh" {
										return "隧道 " + forwardVia(r)
									}
									return forwardVia(current().rule)
								}, toneBlue),
							}},
							liveText(func() string { return forwardRoute(current().rule) }, bodyText),
							core.View{Class: "flex-row items-center gap-2", Children: []core.Node{
								statusDot(func() string { return forwardTone(current().rule.State) }),
								liveText(func() string { return forwardState(current().rule, m.state.Get().Peers) }, "flex-1 "+noteText),
							}},
						}},
						divider(),
						core.Show{When: func() bool { return confirm.Get() == key }, Then: func(*core.Scope) core.Node {
							return core.View{Class: stackLoose, Children: []core.Node{
								text("删除后，此规则上的连接会关闭。", bodyText),
								buttonRow(
									button("forward-confirm-"+id, danger, lucide.Trash(), label("确认删除"), func() { send("delete") }),
									button("forward-keep-"+id, secondary, nil, label("取消"), func() { confirm.Set("") }),
								),
							}}
						}, Else: func(*core.Scope) core.Node {
							return buttonRow(
								when(func() bool { return current().rule.State == "unavailable" }, func() core.Node {
									return button("forward-retry-"+id, primary, lucide.RotateCw(), label("重试"), func() { send("enable") })
								}),
								button("forward-edit-"+id, secondary, nil, label("编辑"), func() {
									if m.state.Get().ForwardRevision == item.revision {
										start(item.index, false)
									}
								}),
								button("forward-toggle-"+id, secondary, nil, func() string {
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
								button("forward-delete-"+id, danger, nil, label("删除"), func() { confirm.Set(key) }),
							)
						}},
					)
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
	field := func(key, title, example string, s *core.Signal[string], limit int) core.Node {
		class := stackField
		if key == "listen" {
			class += " flex-1"
		}
		return core.View{Class: class, Children: []core.Node{
			text(title, noteText),
			core.Input{TestID: "forward-" + key, Value: s.Get, OnChange: s.Set, Placeholder: example, NoAutoCorrect: true, Class: inputLook, MaxLength: limit},
		}}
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
	title, warning := "新建规则", ""
	if req.Index > 0 {
		title, warning = fmt.Sprintf("编辑 #%d", req.Index), "修改转发路径会关闭本规则上的连接。"
	}
	if mesh {
		warning = strings.TrimSpace(warning + " 仅监听 127.0.0.1，自动复用组网直连或中继。请确认可通过组网地址访问目标服务。")
	}
	return card(
		cardTitle(lucide.Cable(), label(title)),
		when(func() bool { return warning != "" }, func() core.Node { return text(warning, noteText) }),
		field("name", "规则名", "autodl-ssh", name, 63),
		core.View{Class: "flex-row gap-3 items-end", Children: []core.Node{
			field("listen", "本机端口", "2222", local, 5),
			legacy(segments("forward-bind", "监听地址", bind, [2]string{"127.0.0.1", "127.0.0.1"}, [2]string{"::1", "::1"})),
		}},
		field("peer", peerLabel, "输入节点名或从列表选择", peer, 31),
		when(func() bool { return len(m.state.Get().Peers) > 0 }, func() core.Node {
			return core.View{Class: stackField, Children: []core.Node{
				core.View{Class: "flex-row " + outdent, Children: []core.Node{button("forward-choose", quiet, lucide.ListTree(), func() string {
					if choose.Get() {
						return "收起节点列表"
					}
					return "选择节点"
				}, func() { choose.Set(!choose.Get()) })}},
				when(choose.Get, func() core.Node {
					return core.Scroll{Class: pickerLook, Children: []core.Node{
						core.Each(func() []control.Peer { return m.state.Get().Peers }, func(p control.Peer) string { return p.Name }, func(_ *core.Scope, p func() control.Peer, _ func() int) core.Node {
							return core.View{TestID: "forward-peer-" + p().Name, Role: core.RoleButton, Class: pickerRow,
								LabelFunc: func() string { return strings.TrimSpace(p().Name + "  " + p().IP) },
								OnPress:   func(core.PressEvent) { peer.Set(p().Name); choose.Set(false) },
								Children: []core.Node{
									core.Text{ContentFunc: func() string { return p().Name }, Class: "flex-1 " + bodyText, MaxLines: 1, EllipsizeMode: core.EllipsizeMiddle},
									core.Text{ContentFunc: func() string { return p().IP }, Class: noteText, MaxLines: 1},
								}}
						}),
					}}
				}),
			}}
		}),
		legacy(field("host", "目标主机（从对端访问）", "127.0.0.1", host, 253)),
		field("port", "目标端口", "22", port, 5),
		core.View{Class: "flex-row gap-4", Children: []core.Node{
			segments("forward-protocol", "业务协议", proto, [2]string{"tcp", "TCP"}, [2]string{"udp", "UDP"}),
			legacy(segments("forward-via", "隧道协议", via, [2]string{"tcp", "TCP"}, [2]string{"quic", "QUIC"})),
		}},
		buttonRow(
			button("forward-save", primary, nil, label("保存规则"), save),
			button("forward-cancel", secondary, nil, label("取消"), func() { m.notice.Set(""); closeForm() }),
		),
	)
}

func forwardTone(state string) string {
	switch state {
	case "direct":
		return "bg-emerald-500"
	case "relay", "listening":
		return "bg-blue-500"
	case "unavailable":
		return "bg-rose-500"
	}
	return "bg-slate-400"
}

func canForward(s control.Status) bool { return !s.ReadOnly && s.ForwardRevision != "" && s.Configured }

func forwardScreen(cx *core.Scope, m *model, back func()) core.Node {
	var top core.Node
	if back != nil {
		top = core.View{Class: "flex-row " + outdent, Children: []core.Node{
			button("forward-back", quiet, lucide.ArrowLeft(), label("返回连接设置"), back),
		}}
	}
	return page(m, top, core.Show{When: func() bool { return canForward(m.state.Get()) }, Then: func(scope *core.Scope) core.Node { return forwardPanel(scope, m) }, Else: func(*core.Scope) core.Node {
		return card(text("请检查后台版本、配置和本机管理权限", bodyText))
	}})
}
