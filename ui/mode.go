package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/leeechsh/fastpeer/ui/internal/control"
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/icons/lucide"
)

// An absent mode identifies an older service. Do not send it mode changes.
func hasModes(s control.Status) bool { return s.Mode == "tun" || s.Mode == "no-tun" }

func modeText(s control.Status) string {
	if s.Mode == "tun" {
		return "接入模式 · TUN（系统网卡）"
	}
	if s.Mode != "no-tun" {
		return ""
	}
	if s.SocksPort == 0 {
		if !s.SocksListening {
			return "接入模式 · 无 TUN（未监听）"
		}
		return "接入模式 · 无 TUN"
	}
	return "接入模式 · 无 TUN · " + proxyText(s)
}

func proxyText(s control.Status) string {
	text := fmt.Sprintf("SOCKS5 127.0.0.1:%d", s.SocksPort)
	if !s.SocksListening {
		text += "（未监听）"
	}
	return text
}
func switchLabel(s control.Status) string {
	if s.Mode == "tun" {
		return "切换到无 TUN"
	}
	return "切回 TUN"
}
func switchRequest(s control.Status) control.Request {
	req := control.Request{Op: "setMode", Mode: "tun", Reconnect: s.Wanted}
	if s.Mode == "tun" {
		req.Mode = "no-tun"
		req.SocksPort = s.SocksPort
	}
	return req
}
func proxyPort(input string) (int, error) {
	v, err := strconv.ParseUint(strings.TrimSpace(input), 10, 16)
	if err != nil || v < 1024 {
		return 0, errors.New("SOCKS5 端口应为 1024–65535")
	}
	return int(v), nil
}

func modeSettings(cx *core.Scope, m *model) core.Node {
	port := core.NewSignal(cx, "")
	previous := 0
	cx.Effect(func() {
		p := m.state.Get().SocksPort
		if p > 0 && p != previous {
			previous = p
			port.Set(strconv.Itoa(p))
		}
	})
	reconnect := func(text string) string {
		if m.state.Get().Wanted {
			return text + " 并重连"
		}
		return text
	}
	apply := func() {
		p, err := proxyPort(port.Get())
		if err != nil {
			m.notice.Set(err.Error())
			return
		}
		s := m.state.Get()
		m.send(cx, control.Request{Op: "setMode", Mode: "no-tun", SocksPort: p, Reconnect: s.Wanted}, nil)
	}
	return card(
		cardTitle(lucide.Network(), label("接入模式"), badge(func() string {
			if m.state.Get().Mode == "tun" {
				return "TUN"
			}
			return "无 TUN"
		}, toneBlue)),
		text("无 TUN 模式下，本机所有用户均可免密使用 SOCKS5。Mesh 对端可 Ping 本机，并按网关授权访问本机服务。", noteText),
		core.View{Class: "flex-row gap-2 items-center", Children: []core.Node{
			text("SOCKS5 端口", "flex-1 "+bodyText),
			core.Input{TestID: "socks-port", Value: port.Get, OnChange: port.Set, MaxLength: 5, Class: "w-20 " + inputLook},
			button("no-tun", secondary, nil, func() string {
				if m.state.Get().Mode == "no-tun" {
					if m.state.Get().Wanted {
						return "保存端口并重连"
					}
					return "保存端口"
				}
				return reconnect("切换到无 TUN")
			}, apply),
		}},
		when(func() bool { return m.state.Get().Mode == "no-tun" }, func() core.Node {
			return buttonRow(button("tun", secondary, nil, func() string { return reconnect("切回 TUN") }, func() {
				m.send(cx, control.Request{Op: "setMode", Mode: "tun", Reconnect: m.state.Get().Wanted}, nil)
			}))
		}),
		when(func() bool { return m.state.Get().Wanted }, func() core.Node {
			return text("切换模式或修改端口会中断当前连接。", noteText)
		}),
	)
}

func modeCLI(ctx context.Context, c control.Client, args []string, out, errs io.Writer) (bool, int) {
	fail := func(e error) (bool, int) { fmt.Fprintln(errs, "FastPeer:", e); return true, 1 }
	req := control.Request{Op: "setMode"}
	if len(args) > 0 {
		req.Mode = args[0]
		f := flag.NewFlagSet("mode", flag.ContinueOnError)
		f.SetOutput(errs)
		f.BoolVar(&req.Reconnect, "reconnect", false, "允许断开并重连")
		if req.Mode == "no-tun" {
			f.Func("port", "本机 SOCKS5 端口", func(v string) error {
				p, err := proxyPort(v)
				req.SocksPort = p
				return err
			})
		}
		if (req.Mode != "tun" && req.Mode != "no-tun") || f.Parse(args[1:]) != nil || f.NArg() != 0 {
			fmt.Fprintln(errs, "用法："+cliName()+" mode [tun | no-tun [--port 1080]] [--reconnect]")
			return true, 2
		}
	}
	s, err := c.Get(ctx)
	if err != nil {
		return fail(err)
	}
	if !hasModes(s) {
		return fail(errors.New("请先升级后台服务以支持模式切换"))
	}
	if len(args) == 0 {
		fmt.Fprintln(out, modeText(s))
		return true, 0
	}
	if s.ReadOnly {
		return fail(errors.New(readOnlyNotice))
	}
	if err := c.Do(ctx, req); err != nil {
		return fail(err)
	}
	s, err = c.Get(ctx)
	if err != nil {
		return fail(err)
	}
	if s.Mode != req.Mode || (req.SocksPort != 0 && req.SocksPort != s.SocksPort) {
		return fail(errors.New("模式设置未生效，请检查后台服务状态"))
	}
	if s.Error != "" {
		return fail(errors.New(s.Error))
	}
	fmt.Fprintln(out, modeText(s))
	return true, 0
}
