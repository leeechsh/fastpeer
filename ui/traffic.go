package main

import (
	"fmt"
	"strings"

	"github.com/leeechsh/fastpeer/ui/internal/control"
)

func pathLabel(kind string) string {
	switch kind {
	case "site":
		return "私有站点"
	case "node":
		return "节点中继"
	case "relay":
		return "原生中继"
	case "direct":
		return "直连"
	default:
		return "暂无路径"
	}
}

// A verified path can survive loss of the peer's gateway connection.
func peerOffline(p control.Peer) bool {
	if p.GatewayOnline == nil || *p.GatewayOnline {
		return false
	}
	if p.Traffic != nil && p.Traffic.Preferred != "" {
		return p.Traffic.Preferred == "none"
	}
	return p.Link != "direct" && p.Link != "relay"
}

func withLabel(text, label string) string {
	if label == "" {
		return text
	}
	return text + " · " + label
}

// Keep the menu to one route. Link is the underlying tunnel and can be
// direct while the next packet still uses a relay.
func linkText(p control.Peer) string {
	return strings.TrimSpace(p.Name+"  "+p.IP) + "  ·  " + peerPathText(p)
}

func peerRoute(p control.Peer) string {
	if t := p.Traffic; t != nil && t.Preferred != "" {
		return t.Preferred
	}
	return p.Link
}

func peerPathText(p control.Peer) string {
	return withLabel(peerPathParts(p))
}

// Share route precedence between the native menu and the panel. Keep
// potentially long provider names independent from the path label.
func peerPathParts(p control.Peer) (string, string) {
	if peerOffline(p) {
		return "离线", ""
	}
	switch peerRoute(p) {
	case "direct":
		if p.Link == "direct" {
			return tunnelPathParts(p)
		}
		return "直连", ""
	case "site":
		return "站点中继", p.SiteHost
	case "node":
		return "节点中继", p.NodeName
	case "relay":
		if p.Traffic == nil || p.Traffic.Preferred == "" {
			return "中继", ""
		}
		return "原生中继", ""
	}
	if peerConnecting(p) {
		return "连接中", ""
	}
	if p.GatewayOnline == nil {
		return "状态未知", ""
	}
	return "暂不可达", ""
}

func peerConnecting(p control.Peer) bool {
	t := p.Traffic
	return p.Link == "pending" || (t != nil && (t.SiteState == "enrolling" ||
		t.SiteState == "connecting" || t.SiteState == "verifying" ||
		t.NodeState == "connecting" || t.NodeState == "pairing" || t.NodeState == "verifying"))
}

func byteText(n uint64) string {
	if n < 1024 {
		return fmt.Sprintf("%d B", n)
	}
	unit := uint64(1024)
	for _, u := range []string{"KiB", "MiB", "GiB", "TiB", "PiB", "EiB"} {
		if n/unit < 1024 {
			return fmt.Sprintf("%.1f %s", float64(n)/float64(unit), u)
		}
		unit *= 1024
	}
	return fmt.Sprintf("%d B", n)
}

func elapsedText(ms uint64) string {
	if ms < 1000 {
		return fmt.Sprintf("%d ms", ms)
	}
	if ms < 60000 {
		return fmt.Sprintf("%.1f 秒", float64(ms)/1000)
	}
	return fmt.Sprintf("%d 分 %d 秒", ms/60000, (ms/1000)%60)
}

func providerText(p *control.NodeProvider) string {
	if p == nil {
		return ""
	}
	return fmt.Sprintf("本机节点中继 · 等待配对 %d · 已配对 %d\n累计转发 %d 个业务包（%s） · 验证包 %d", p.Waiting, p.Paired, p.Packets, byteText(p.Bytes), p.Probes)
}

func siteHint(p control.Peer) string {
	state := p.Traffic.SiteState
	if state == "waiting" && p.Traffic.Preferred != "none" {
		return "暂无中继授权"
	}
	if state == "waiting" && p.GatewayOnline == nil {
		return "等待对端状态"
	}
	return map[string]string{
		"policy":   "策略已停用中继",
		"disabled": "未启用中继", "enrolling": "中继身份登记中", "denied": "中继准入失败",
		"connecting": "连接私有站点中", "waiting": "等待对端中继授权", "verifying": "站点中继验证中",
	}[state]
}

// detail is one fact about a peer. A fact without a value is a sentence.
// Volume marks traffic counters, which the window lists separately.
type detail struct {
	Key, Value string
	Volume     bool
	line       string // replaces "Key · Value" in text output
}

func (d detail) String() string {
	if d.line != "" {
		return d.line
	}
	return withLabel(d.Key, d.Value)
}

func trafficDetails(p control.Peer) string {
	var rows []string
	for _, d := range peerDetails(p) {
		rows = append(rows, d.String())
	}
	return strings.Join(rows, "\n")
}

func peerDetails(p control.Peer) []detail {
	t := p.Traffic
	if t == nil {
		return nil
	}
	var rows []detail
	add := func(key, value string) { rows = append(rows, detail{Key: key, Value: value}) }
	if !peerOffline(p) {
		if p.GatewayOnline != nil && !*p.GatewayOnline {
			add("对端已断开网关连接，数据路径仍可用", "")
		}
		protocol := map[string]string{"quic": "QUIC / UDP", "tcp": "TCP"}[p.DirectProtocol]
		if p.Link == "direct" && t.Preferred == "direct" && protocol != "" {
			add("直连协议", protocol)
		} else if (t.Preferred == "node" || t.Preferred == "site") && t.SiteState != "" {
			switch p.Link {
			case "pending":
				rows = append(rows, detail{Key: "直连", Value: "尝试中", line: "直连尝试中"})
			case "direct":
				rows = append(rows, detail{Key: "直连", Value: withLabel("验证中", protocol), line: withLabel("直连验证中", protocol)})
			}
		}
		if label := map[string]string{
			"idle": "空闲，按需配对", "waiting": "等待节点隧道", "invalid": "不可用", "connecting": "建链中", "pairing": "等待配对",
			"verifying": "等待双向验证", "preferred": "当前首选", "standby": "已验证待命",
		}[t.NodeState]; label != "" {
			transport := map[string]string{"shared": "复用 QUIC", "dedicated": "专用通道", "selecting": "选择通道中"}[t.NodeTransport]
			value := withLabel(label, transport)
			if p.NodeName != "" {
				value = p.NodeName + " · " + value
			}
			add("节点中继", value)
		}
		switch t.SiteState {
		case "preferred", "standby":
			label := "已验证待命"
			if t.SiteState == "preferred" {
				label = "当前首选"
			}
			line := label
			if p.SiteHost != "" {
				line = p.SiteHost + " · " + label
			}
			if p.SiteRTTMs != 0 {
				line += fmt.Sprintf(" · %d ms", p.SiteRTTMs)
			}
			add("私有站点", line)
		default:
			if hint := siteHint(p); hint != "" {
				add("私有站点", hint)
			}
		}
	}
	if t.LastTx != "" {
		last := pathLabel(t.LastTx)
		if t.IdleMs >= 1000 {
			last += " · " + elapsedText(t.IdleMs) + "前"
		}
		add("最近发送", last)
		if t.Switches > 0 {
			why := map[string]string{
				"direct_expired": "直连验证过期", "direct_not_selected": "直连未选中",
				"direct_verified": "直连验证通过", "native_ready": "原生隧道就绪",
				"node_verified": "节点中继验证通过", "site_selected": "站点可用",
				"relay_selected": "原生中继可用",
			}[t.Reason]
			change := pathLabel(t.Previous) + " → " + pathLabel(t.LastTx)
			if why != "" {
				change += " · " + why
			}
			add(fmt.Sprintf("切换 %d 次", t.Switches), change)
		}
		if t.FallbackMs != nil {
			rows = append(rows, detail{Key: "离开直连", Value: "已 " + elapsedText(*t.FallbackMs), line: "已离开直连 " + elapsedText(*t.FallbackMs)})
		}
		if t.ReturnMs != nil {
			rows = append(rows, detail{Key: "恢复直连", Value: "上次用时 " + elapsedText(*t.ReturnMs), line: "上次回退至再次直连发送 " + elapsedText(*t.ReturnMs)})
		}
	}
	var total control.TrafficBytes
	var paths []detail
	for _, v := range []struct {
		kind string
		data control.TrafficBytes
	}{
		{"direct", t.Direct}, {"node", t.Node}, {"site", t.Site}, {"relay", t.Relay},
	} {
		if v.data.Tx == 0 && v.data.Rx == 0 {
			continue
		}
		total.Tx += v.data.Tx
		total.Rx += v.data.Rx
		paths = append(paths, detail{Key: pathLabel(v.kind), Value: "发 " + byteText(v.data.Tx) + " · 收 " + byteText(v.data.Rx), Volume: true})
	}
	if len(paths) > 0 {
		sent, received := byteText(total.Tx), byteText(total.Rx)
		rows = append(rows, detail{Key: "累计流量", Value: "发 " + sent + " · 收 " + received, Volume: true, line: "累计发送 " + sent + " · 累计接收 " + received})
		rows = append(rows, paths...)
	}
	return rows
}
