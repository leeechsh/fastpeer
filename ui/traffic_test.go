package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/leeechsh/fastpeer/ui/internal/control"
)

func TestTrafficAndTunnelAreIndependent(t *testing.T) {
	var p control.Peer
	err := json.Unmarshal([]byte(`{"name":"example","link":"direct","rttUs":4600,"traffic":{"preferred":"site","lastTx":"node","previous":"direct","reason":"direct_expired","switches":2,"fallbackMs":975,"idleMs":5000,"direct":{"tx":4294967296,"rx":0},"node":{"tx":1280,"rx":80},"site":{"rx":2048}}}`), &p)
	if err != nil {
		t.Fatal(err)
	}
	if linkText(p) != "example  ·  站点中继" || !strings.Contains(tunnelText(p), "直连 · 4.60 ms") {
		t.Fatal(linkText(p), tunnelText(p))
	}
	var w bytes.Buffer
	printStatus(&w, control.Status{ReadOnly: true, State: "online", Peers: []control.Peer{p}})
	for _, want := range []string{"最近发送 · 节点中继", "5.0 秒前", "直连 → 节点中继", "直连验证过期", "975 ms", "4.0 GiB", "收 80 B", "收 2.0 KiB"} {
		if !strings.Contains(w.String(), want) {
			t.Fatalf("missing %q in %s", want, w.String())
		}
	}
	if strings.Contains(w.String(), "4.60 ms") {
		t.Fatal("standby RTT shown for site")
	}
}

func TestTrafficCompatibility(t *testing.T) {
	p := control.Peer{Name: "sample", Link: "direct", RTTUs: 2500}
	if linkText(p) != "sample  ·  直连 · 2.50 ms" || trafficDetails(p) != "" {
		t.Fatal(linkText(p))
	}
	zero := uint64(0)
	p.Traffic = &control.Traffic{Preferred: "node"}
	if linkText(p) != "sample  ·  节点中继" || trafficDetails(p) != "" {
		t.Fatal("fabricated traffic")
	}
	p.Traffic.LastTx = "direct"
	p.Traffic.ReturnMs = &zero
	if !strings.Contains(trafficDetails(p), "0 ms") {
		t.Fatal("lost zero-duration sample")
	}
}

func TestNodeStandbyAndForwarding(t *testing.T) {
	var s control.Status
	if err := json.Unmarshal([]byte(`{"nodeProvider":{"waiting":1,"paired":2,"packets":0,"bytes":0,"probes":42},"peers":[{"traffic":{"preferred":"direct","nodeState":"standby"}}]}`), &s); err != nil {
		t.Fatal(err)
	}
	var w bytes.Buffer
	printStatus(&w, s)
	for _, want := range []string{"等待配对 1", "已配对 2", "0 个业务包", "验证包 42", "已验证待命"} {
		if !strings.Contains(w.String(), want) {
			t.Fatal(w.String())
		}
	}
	if strings.Contains(w.String(), "最近发送") || providerText(nil) != "" {
		t.Fatal("invented traffic")
	}
}

func TestIdleNode(t *testing.T) {
	if !strings.Contains(trafficDetails(control.Peer{Traffic: &control.Traffic{Preferred: "direct", NodeState: "idle"}}), "空闲，按需配对") {
		t.Fatal("an idle candidate is not a failed connection")
	}
}

func TestTrayRelayPhases(t *testing.T) {
	online := true
	for _, tc := range []struct{ route, link, site, node, want, detail string }{
		{"none", "none", "enrolling", "", "连接中", "中继身份登记中"},
		{"none", "none", "denied", "", "暂不可达", "中继准入失败"},
		{"none", "pending", "waiting", "", "连接中", "等待对端中继授权"},
		{"none", "none", "verifying", "", "连接中", "站点中继验证中"},
		{"site", "pending", "preferred", "", "站点中继", "直连尝试中"},
		{"site", "direct", "preferred", "pairing", "站点中继", "直连验证中"},
		{"node", "none", "standby", "preferred", "节点中继", "私有站点 · 已验证待命"},
		{"direct", "direct", "standby", "standby", "直连 · 3.00 ms", "节点中继 · 已验证待命"},
	} {
		p := control.Peer{Name: "peer", GatewayOnline: &online, Link: tc.link, RTTUs: 3000, Traffic: &control.Traffic{Preferred: tc.route, SiteState: tc.site, NodeState: tc.node}}
		if got := linkText(p); got != "peer  ·  "+tc.want {
			t.Errorf("got %q want %q", got, tc.want)
		}
		if detail := trafficDetails(p); !strings.Contains(detail, tc.detail) || strings.Contains(detail, "最近发送") {
			t.Errorf("unexpected details %q for %+v", detail, tc)
		}
	}
}

func TestSelectedPathAndDetails(t *testing.T) {
	var p control.Peer
	if err := json.Unmarshal([]byte(`{"name":"NUC","ip":"10.10.10.3","link":"direct","directProtocol":"quic","rttUs":7450,"nodeName":"H200","siteHost":"relay.example:27443","siteRttMs":42,"traffic":{"preferred":"direct","nodeState":"standby","nodeTransport":"shared","siteState":"standby","direct":{"tx":500,"rx":100},"site":{"tx":524,"rx":10},"node":{"rx":20}}}`), &p); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"直连协议 · QUIC / UDP", "节点中继 · H200 · 已验证待命 · 复用 QUIC", "私有站点 · relay.example:27443 · 已验证待命 · 42 ms", "累计发送 1.0 KiB · 累计接收 130 B"} {
		if got := trafficDetails(p); !strings.Contains(got, want) {
			t.Errorf("missing %q in %q", want, got)
		}
	}
	for route, want := range map[string]string{"direct": "直连 · 7.45 ms", "node": "节点中继 · H200", "site": "站点中继 · relay.example:27443"} {
		p.Traffic.Preferred = route
		if got := linkText(p); got != "NUC  10.10.10.3  ·  "+want {
			t.Errorf("unexpected menu %q", got)
		}
	}
}

func TestPeerPresence(t *testing.T) {
	for _, tc := range []struct{ online, link, preferred, want string }{
		{"false", "none", "none", "离线"},
		{"false", "pending", "none", "离线"},
		{"true", "pending", "none", "连接中"},
		{"null", "none", "none", "状态未知"},
		{"false", "direct", "direct", "直连 · 7.45 ms"},
		{"false", "pending", "site", "站点中继"},
		{"false", "none", "node", "节点中继"},
	} {
		var p control.Peer
		if err := json.Unmarshal([]byte(`{"name":"FastRemote","ip":"10.10.10.11","gatewayOnline":`+tc.online+`,"link":"`+tc.link+`","rttUs":7450,"traffic":{"preferred":"`+tc.preferred+`","siteState":"waiting","nodeState":"waiting","lastTx":"direct","direct":{"rx":80}}}`), &p); err != nil {
			t.Fatal(err)
		}
		if got := linkText(p); got != "FastRemote  10.10.10.11  ·  "+tc.want {
			t.Errorf("%+v: %q", tc, got)
		}
		if tc.want == "离线" {
			var w bytes.Buffer
			printStatus(&w, control.Status{State: "online", Peers: []control.Peer{p}})
			if strings.Contains(w.String(), "等待") || !strings.Contains(w.String(), "离线") || !strings.Contains(w.String(), "收 80 B") {
				t.Error(w.String())
			}
		}
	}
}
