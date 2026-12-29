package main

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/leeechsh/fastpeer/ui/internal/control"
)

func pathLabel(kind string) string {
	switch kind {
	case "site":
		return "中继站点"
	case "direct":
		return "直连"
	default:
		return "暂无路径"
	}
}

func connected(p control.Peer) bool { return p.Link == "direct" || p.Link == "relay" }

// A connection can outlive the peer's own one to the gateway.
func peerOffline(p control.Peer) bool {
	return p.GatewayOnline != nil && !*p.GatewayOnline && !connected(p)
}

// Engines before 2026-12-28 cannot connect to this one.
func tooOld(p control.Peer) bool { return !connected(p) && !peerOffline(p) && p.Failure == "version" }

// pingable: members of the mesh are connected to for the test.
func pingable(s control.Status, p control.Peer) bool {
	return s.CanPing && p.Traffic != nil && !peerOffline(p)
}

func withLabel(text, label string) string {
	if label == "" {
		return text
	}
	return text + " · " + label
}

func linkText(p control.Peer) string {
	return strings.TrimSpace(p.Name+"  "+p.IP) + "  ·  " + peerPathText(p)
}

func peerPathText(p control.Peer) string {
	return withLabel(peerPathParts(p))
}

// The native menu, the panel and the command line say the same.
func peerPathParts(p control.Peer) (string, string) {
	delay := ""
	if p.TimedOut {
		delay = "超时"
	} else if p.RTTUs > 0 {
		delay = strconv.FormatFloat(float64(p.RTTUs)/1000, 'f', 2, 64) + " ms"
	}
	switch {
	case p.Link == "direct":
		return "直连", delay
	case p.Link == "relay" && delay != "":
		return "站点中继", withLabel(delay, p.SiteHost)
	case p.Link == "relay":
		return "站点中继", p.SiteHost
	case peerOffline(p):
		return "离线", ""
	case tooOld(p):
		return "对方需要更新", ""
	case p.Link == "pending":
		return "连接中", ""
	case p.TimedOut:
		return "未连通", ""
	case p.Kept && p.GatewayOnline != nil:
		return "连接中", "" // between two attempts
	case p.GatewayOnline == nil && p.Traffic != nil:
		return "状态未知", ""
	}
	return "待用", ""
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
	if p.GatewayOnline != nil && !*p.GatewayOnline && connected(p) {
		add("对端已断开网关连接，数据路径仍可用", "")
	}
	switch p.Link {
	case "direct":
		if protocol := map[string]string{"quic": "QUIC / UDP", "tcp": "TCP"}[p.DirectProtocol]; protocol != "" {
			add("直连协议", protocol)
		}
	case "relay":
		if p.SiteHost != "" {
			add("中继站点", p.SiteHost)
		}
		rows = append(rows, detail{Key: "直连", Value: "定期尝试", line: "定期尝试直连"})
	case "none":
		if p.GatewayOnline != nil && *p.GatewayOnline && !p.Kept {
			add("有流量时自动连接", "")
		}
	}
	if tooOld(p) {
		add("对方的 FastPeer 版本太旧，更新后才能连接", "")
	}
	if t.SiteState == "disabled" && !peerOffline(p) {
		add("中继", "未启用")
	}
	if t.LastTx != "" {
		last := pathLabel(t.LastTx)
		if t.IdleMs >= 1000 {
			last += " · " + elapsedText(t.IdleMs) + "前"
		}
		add("最近发送", last)
		if t.Switches > 0 {
			change := pathLabel(t.Previous) + " → " + pathLabel(t.LastTx)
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
		{"direct", t.Direct}, {"site", t.Site},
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
