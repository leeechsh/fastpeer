package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"

	"github.com/leeechsh/fastpeer/ui/internal/control"
)

const forwardHelp = `fastpeer forward list
fastpeer forward add 名称 --listen 本机端口 --peer 节点名 --port 目标端口 [选项]
fastpeer forward edit 名称 [选项]
fastpeer forward enable|disable|delete 名称

选项  --host 目标主机 (默认 127.0.0.1)    --bind 127.0.0.1|::1
      --protocol tcp|udp (默认 tcp)    --via mesh|tcp|quic (默认 tcp)
Mesh 仅在无 TUN 模式监听 127.0.0.1，目标为节点名或组网 IPv4，自动选路，无需 --host。
      --name 新名称    --listen 本机端口    --peer 节点名    --port 目标端口
编辑时未指定的字段保持不变。重名时可以使用列表中的编号，例如 '#2'。
修改目标、停用或删除会关闭该规则现有连接。其他规则继续运行。
`

func newForward() control.Forward {
	return control.Forward{Bind: "127.0.0.1", Host: "127.0.0.1", Protocol: "tcp", Via: "tcp"}
}

// The listener is local. Only report the mesh scheduler's preference, never
// infer reachability from a tunnel that might belong to a different app.
func meshPreference(target string, peers []control.Peer) string {
	for _, p := range peers {
		if target != p.Name && target != p.IP {
			continue
		}
		if peerOffline(p) {
			return " · 对端离线"
		}
		if p.Traffic != nil && p.Traffic.Preferred != "" {
			if p.Traffic.Preferred == "none" {
				return " · 暂无路径"
			}
			return " · 首选" + pathLabel(p.Traffic.Preferred)
		}
	}
	return ""
}

func forwardState(f control.Forward, peers []control.Peer) string {
	if f.Via == "mesh" {
		switch f.State {
		case "paused":
			return "已暂停，需无 TUN 模式"
		case "listening":
			return "监听中" + meshPreference(f.Peer, peers)
		case "unavailable":
			return "监听失败，请检查端口"
		}
	}
	return map[string]string{"stopped": "未监听", "listening": "监听中，等待隧道", "direct": "直连", "relay": "中继", "disabled": "已停用"}[f.State]
}

func forwardVia(f control.Forward) string {
	if f.Via == "mesh" {
		return "Mesh 自动选路"
	}
	return strings.ToUpper(f.Via)
}

func forwardLabel(f control.Forward, peers []control.Peer) string {
	return fmt.Sprintf("%s · %s · %s / %s", f.Name, forwardState(f, peers), strings.ToUpper(f.Protocol), forwardVia(f))
}

func forwardRoute(f control.Forward) string {
	if f.Via == "mesh" {
		return fmt.Sprintf("%s:%d → %s:%d", f.Bind, f.Listen, f.Peer, f.Port)
	}
	return fmt.Sprintf("%s → %s · %s", net.JoinHostPort(f.Bind, strconv.Itoa(f.Listen)), f.Peer, net.JoinHostPort(f.Host, strconv.Itoa(f.Port)))
}

func forwardIndex(rules []control.Forward, selector string) (int, error) {
	if strings.HasPrefix(selector, "#") {
		if id, err := strconv.Atoi(selector[1:]); err == nil && id > 0 && id <= len(rules) {
			return id, nil
		}
	}
	found := 0
	for i, rule := range rules {
		if rule.Name == selector {
			if found != 0 {
				return 0, errors.New("规则重名，请用列表中的编号选择")
			}
			found = i + 1
		}
	}
	if found == 0 {
		return 0, errors.New("未找到规则，请运行 forward list")
	}
	return found, nil
}

func forwardCLI(ctx context.Context, c control.Client, args []string, out, errs io.Writer) int {
	fail := func(e error) int { fmt.Fprintln(errs, "FastPeer:", e); return 1 }
	usage := func() int { fmt.Fprint(errs, forwardHelp); return 2 }
	action := "list"
	if len(args) > 0 {
		action, args = args[0], args[1:]
	}
	switch action {
	case "help", "--help", "-h":
		fmt.Fprint(out, forwardHelp)
		return 0
	case "list":
		if len(args) != 0 {
			return usage()
		}
	case "add", "edit":
		if len(args) < 2 {
			return usage()
		}
	case "enable", "disable", "delete":
		if len(args) != 1 {
			return usage()
		}
	default:
		return usage()
	}
	s, err := c.Get(ctx)
	if err != nil {
		return fail(err)
	}
	if s.ReadOnly {
		return fail(errors.New(readOnlyNotice))
	}
	if s.ForwardRevision == "" {
		return fail(errors.New("请先升级后台服务以支持端口转发管理"))
	}
	if action == "list" {
		if len(s.Forwards) == 0 {
			fmt.Fprintln(out, "暂无端口转发规则")
		}
		for i, f := range s.Forwards {
			fmt.Fprintf(out, "#%d  %s\n    %s\n", i+1, forwardLabel(f, s.Peers), forwardRoute(f))
		}
		return 0
	}
	req := control.Request{Op: "forward", Action: action, Revision: s.ForwardRevision}
	rule := newForward()
	if action == "add" {
		rule.Name = args[0]
	} else {
		req.Index, err = forwardIndex(s.Forwards, args[0])
		if err != nil {
			return fail(err)
		}
		rule = s.Forwards[req.Index-1]
	}
	if action == "add" || action == "edit" {
		fs := flag.NewFlagSet("forward", flag.ContinueOnError)
		fs.SetOutput(errs)
		fs.StringVar(&rule.Name, "name", rule.Name, "规则名称")
		fs.StringVar(&rule.Bind, "bind", rule.Bind, "回环地址")
		fs.IntVar(&rule.Listen, "listen", rule.Listen, "本机端口")
		fs.StringVar(&rule.Peer, "peer", rule.Peer, "目标节点")
		fs.StringVar(&rule.Host, "host", rule.Host, "目标主机")
		fs.IntVar(&rule.Port, "port", rule.Port, "目标端口")
		fs.StringVar(&rule.Protocol, "protocol", rule.Protocol, "业务协议")
		fs.StringVar(&rule.Via, "via", rule.Via, "隧道协议")
		if fs.Parse(args[1:]) != nil || fs.NArg() != 0 || fs.NFlag() == 0 {
			return usage()
		}
		if rule.Listen < 1024 || rule.Listen > 65535 || rule.Port < 1 || rule.Port > 65535 || rule.Peer == "" || rule.Name == "" {
			return usage()
		}
		if action == "edit" && (rule.Via == "mesh") != (s.Forwards[req.Index-1].Via == "mesh") {
			return fail(errors.New("请新建规则以变更 Mesh 或传统转发类型"))
		}
		if rule.Via == "mesh" {
			if !s.MeshForward {
				return fail(errors.New("后台不支持 Mesh 转发，请先升级"))
			}
			hostSet := false
			fs.Visit(func(f *flag.Flag) { hostSet = hostSet || f.Name == "host" })
			if hostSet || rule.Bind != "127.0.0.1" {
				return fail(errors.New("Mesh 仅监听 127.0.0.1，使用 --peer 指定节点，无需 --host"))
			}
			rule.Host = ""
		}
		rule.State = ""
		req.Rule = &rule
	}
	if err = c.Do(ctx, req); err != nil {
		return fail(err)
	}
	if rule.Via == "mesh" && s.Mode == "tun" && (action == "add" || action == "enable") {
		fmt.Fprintln(out, "Mesh 转发已暂停，切换至无 TUN 模式后生效。")
	}
	fmt.Fprintln(out, map[string]string{"add": "已添加", "edit": "已修改", "enable": "已启用", "disable": "已停用", "delete": "已删除"}[action], rule.Name)
	return 0
}
