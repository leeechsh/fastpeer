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
	if t.Preferred == "direct" && p.Link == "direct" {
		return tunnelText(p)
	}
	label := pathLabel(t.Preferred)
	if t.Preferred == "none" && p.Link == "pending" {
		label = "建链中"
	}
	return strings.TrimSpace(p.Name+"  "+p.IP) + "  ·  " + label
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

func trafficDetails(t *control.Traffic) string {
	if t == nil {
		return ""
	}
	var rows []string
	if label := map[string]string{
		"waiting": "等待节点隧道", "invalid": "不可用", "connecting": "建链中", "pairing": "等待配对",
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
