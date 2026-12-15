package main

import (
	"fmt"
	"github.com/leeechsh/fastpeer/ui/internal/control"
	"strings"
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

func linkText(p control.Peer) string {
	t := p.Traffic
	if t == nil || t.Preferred == "" {
		return tunnelText(p)
	}
	label := pathLabel(t.Preferred)
	switch t.Preferred {
	case "none":
		if hint := siteHint(t.SiteState); hint != "" {
			label = hint
		} else if p.Link == "pending" {
			label = "建链中"
		}
	case "site":
		if t.SiteState == "preferred" {
			label = "私有站点中继"
		}
	}
	text := strings.TrimSpace(p.Name+"  "+p.IP) + "  ·  " + label
	if t.Preferred == "direct" && p.Link == "direct" {
		text = tunnelText(p)
	}
	// A direct tunnel may be present while traffic still uses the relay.
	// Never attach the native tunnel RTT to a relay path.
	if t.Preferred == "direct" || t.Preferred == "node" {
		if t.NodeState == "standby" && t.Preferred == "direct" {
			text += " · 节点中继待命"
		}
		if t.SiteState == "standby" {
			text += " · 站点待命"
		}
	}
	if (t.Preferred == "site" || t.Preferred == "node") && t.SiteState != "" {
		switch p.Link {
		case "pending":
			text += " · 直连尝试中"
		case "direct":
			text += " · 直连验证中"
		}
	}
	return text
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

func siteHint(state string) string {
	return map[string]string{
		"policy":   "策略已停用中继",
		"disabled": "未启用中继", "enrolling": "中继身份登记中", "denied": "中继准入失败",
		"connecting": "连接私有站点中", "waiting": "等待对端中继授权", "verifying": "站点中继验证中",
	}[state]
}

func trafficDetails(t *control.Traffic) string {
	if t == nil {
		return ""
	}
	var rows []string
	switch t.SiteState {
	case "preferred":
		rows = append(rows, "私有站点 · 当前首选")
	case "standby":
		rows = append(rows, "私有站点 · 已验证待命")
	default:
		if hint := siteHint(t.SiteState); hint != "" {
			rows = append(rows, hint)
		}
	}
	if label := map[string]string{
		"idle": "空闲，按需配对", "waiting": "等待节点隧道", "invalid": "不可用", "connecting": "建链中", "pairing": "等待配对",
		"verifying": "等待双向验证", "preferred": "当前首选", "standby": "已验证待命",
	}[t.NodeState]; label != "" {
		rows = append(rows, "节点中继 · "+label)
	}
	if t.LastTx != "" {
		last := "最近发送 · " + pathLabel(t.LastTx)
		if t.IdleMs >= 1000 {
			last += " · " + elapsedText(t.IdleMs) + "前"
		}
		rows = append(rows, last)
		if t.Switches > 0 {
			why := map[string]string{
				"direct_expired": "直连验证过期", "direct_not_selected": "直连未选中",
				"direct_verified": "直连验证通过", "native_ready": "原生隧道就绪",
				"node_verified": "节点中继验证通过", "site_selected": "站点可用",
				"relay_selected": "原生中继可用",
			}[t.Reason]
			change := fmt.Sprintf("切换 %d 次 · %s → %s", t.Switches, pathLabel(t.Previous), pathLabel(t.LastTx))
			if why != "" {
				change += " · " + why
			}
			rows = append(rows, change)
		}
		if t.FallbackMs != nil {
			rows = append(rows, "已离开直连 "+elapsedText(*t.FallbackMs))
		}
		if t.ReturnMs != nil {
			rows = append(rows, "上次回退至再次直连发送 "+elapsedText(*t.ReturnMs))
		}
	}
	for _, v := range []struct {
		kind string
		data control.TrafficBytes
	}{
		{"direct", t.Direct}, {"node", t.Node}, {"site", t.Site}, {"relay", t.Relay},
	} {
		if v.data.Tx == 0 && v.data.Rx == 0 {
			continue
		}
		rows = append(rows, fmt.Sprintf("%s · 发 %s · 收 %s", pathLabel(v.kind), byteText(v.data.Tx), byteText(v.data.Rx)))
	}
	return strings.Join(rows, "\n")
}
