package main

import (
	"github.com/leeechsh/fastpeer/ui/internal/control"
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/icons/lucide"
)

// Windows, the status panel and the terminal share these parts. The sizes and
// colours they use are in style_desktop.go and style_tui.go.

func nodes(list ...core.Node) []core.Node {
	out := list[:0]
	for _, n := range list {
		if n != nil {
			out = append(out, n)
		}
	}
	return out
}

func text(content, class string) core.Node { return core.Text{Content: content, Class: class} }

func liveText(content func() string, class string) core.Node {
	return core.Text{ContentFunc: content, Class: class}
}

func when(cond func() bool, then func() core.Node) core.Node {
	return core.Show{When: cond, Then: func(*core.Scope) core.Node { return then() }}
}

func card(children ...core.Node) core.Node {
	return core.View{Class: cardLayout, Children: nodes(children...)}
}

func cardTitle(icon *core.SVG, title func() string, trailing ...core.Node) core.Node {
	return core.View{Class: "flex-row items-center gap-2", Children: nodes(append([]core.Node{
		glyph(icon, "size-4 text-slate-500 dark:text-slate-400"),
		liveText(title, "flex-1 "+titleText),
	}, trailing...)...)}
}

func buttonRow(children ...core.Node) core.Node {
	return core.View{Class: "flex-row flex-wrap items-center gap-x-2 " + stackTight, Children: children}
}

type buttonKind struct{ look, ink string }

var (
	primary   = buttonKind{primaryLook, primaryInk}
	secondary = buttonKind{secondaryLook, secondaryInk}
	danger    = buttonKind{dangerLook, dangerInk}
	quiet     = buttonKind{quietLook, quietInk}
)

func button(id string, kind buttonKind, icon *core.SVG, label func() string, fn func()) core.Node {
	var mark core.Node
	if icon != nil {
		mark = glyph(icon, "size-4 "+kind.ink)
	}
	return core.View{TestID: id, Role: core.RoleButton, LabelFunc: label, Class: buttonLayout + kind.look,
		OnPress:  func(core.PressEvent) { fn() },
		Children: nodes(mark, core.Text{ContentFunc: label, Class: buttonFont + kind.ink, MaxLines: 1})}
}

func label(s string) func() string { return func() string { return s } }

func badge(content func() string, tone string) core.Node {
	return core.View{Class: badgeLayout + tone, Children: []core.Node{
		core.Text{ContentFunc: content, Class: badgeFont + tone, MaxLines: 1},
	}}
}

const (
	toneBlue  = "bg-blue-100 dark:bg-blue-950 text-blue-700 dark:text-blue-300"
	toneSlate = "bg-slate-200 dark:bg-slate-800 text-slate-600 dark:text-slate-300"
)

// segments shows every choice with the current one raised.
func segments(id, title string, value *core.Signal[string], options ...[2]string) core.Node {
	var items []core.Node
	for _, o := range options {
		on := func() bool { return value.Get() == o[0] }
		items = append(items, core.View{TestID: id + "-" + o[0], Role: core.RoleButton, Label: title + " " + o[1], Pressed: on,
			ClassFunc: func() string {
				if on() {
					return segmentItem + segmentOn
				}
				return segmentItem + segmentOff
			},
			OnPress: func(core.PressEvent) { value.Set(o[0]) },
			Children: []core.Node{core.Text{Content: o[1], MaxLines: 1, ClassFunc: func() string {
				if on() {
					return buttonFont + "text-slate-900 dark:text-white"
				}
				return buttonFont + "text-slate-500 dark:text-slate-400"
			}}},
		})
	}
	return core.View{Class: stackField + " items-start", Children: []core.Node{
		text(title, noteText), core.View{Class: segmentGroup, Children: items},
	}}
}

func stateTone(s control.Status) string {
	switch s.State {
	case "online":
		return "bg-emerald-500"
	case "connecting", "reconnecting":
		return "bg-amber-500"
	case "failed", "unavailable":
		return "bg-rose-500"
	}
	return "bg-slate-400"
}

type routeStyle struct {
	icon      *core.SVG
	tile, ink string
}

func peerStyle(p control.Peer) routeStyle {
	switch {
	case p.Link == "direct":
		return routeStyle{lucide.ArrowRightLeft(), "bg-emerald-50 dark:bg-emerald-950", "text-emerald-700 dark:text-emerald-300"}
	case p.Link == "relay":
		return routeStyle{lucide.Cloud(), "bg-violet-50 dark:bg-violet-950", "text-violet-700 dark:text-violet-300"}
	case p.Link == "pending" && !peerOffline(p):
		return routeStyle{lucide.Clock3(), "bg-amber-50 dark:bg-amber-950", "text-amber-700 dark:text-amber-300"}
	case p.GatewayOnline != nil && *p.GatewayOnline: // at rest
		return routeStyle{lucide.Link2(), "bg-slate-100 dark:bg-slate-800", "text-slate-600 dark:text-slate-300"}
	}
	return routeStyle{lucide.Link2Off(), "bg-slate-100 dark:bg-slate-800", "text-slate-500 dark:text-slate-400"}
}

// messageBar stays below the scrolling page, so the answer to a button is
// visible wherever the page is scrolled to.
func messageBar(m *model) core.Node {
	failed := func() bool { s := m.state.Get(); return s.Error != "" && message(m) == s.Error }
	return when(func() bool { return message(m) != "" }, func() core.Node {
		return core.View{Class: barLayout, Children: []core.Node{
			statusDot(func() string {
				if failed() {
					return "bg-rose-500"
				}
				return "bg-blue-500"
			}),
			liveText(func() string { return message(m) }, "flex-1 "+bodyText),
		}}
	})
}

func page(m *model, children ...core.Node) core.Node {
	return core.View{Class: "flex-1 " + pageBack, Children: []core.Node{
		core.Scroll{Class: "flex-1", Children: []core.Node{core.View{Class: pageLayout, Children: nodes(children...)}}},
		messageBar(m),
	}}
}
