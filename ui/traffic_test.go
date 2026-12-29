package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/leeechsh/fastpeer/ui/internal/control"
)

func TestTrafficDetails(t *testing.T) {
	var p control.Peer
	err := json.Unmarshal([]byte(`{"name":"example","link":"relay","rttUs":42000,"siteHost":"relay.example:27443","traffic":{"lastTx":"site","previous":"direct","switches":2,"fallbackMs":975,"idleMs":5000,"direct":{"tx":4294967296,"rx":80},"site":{"rx":2048}}}`), &p)
	if err != nil {
		t.Fatal(err)
	}
	if got := linkText(p); got != "example  ·  站点中继 · 42.00 ms · relay.example:27443" {
		t.Fatal(got)
	}
	var w bytes.Buffer
	printStatus(&w, control.Status{ReadOnly: true, State: "online", Peers: []control.Peer{p}})
	for _, want := range []string{"中继站点 · relay.example:27443", "定期尝试直连", "最近发送 · 中继站点", "5.0 秒前", "直连 → 中继站点", "975 ms", "4.0 GiB", "收 80 B", "收 2.0 KiB"} {
		if !strings.Contains(w.String(), want) {
			t.Fatalf("missing %q in %s", want, w.String())
		}
	}
}

func TestNoInventedTraffic(t *testing.T) {
	p := control.Peer{Name: "sample", Link: "direct", RTTUs: 2500}
	if linkText(p) != "sample  ·  直连 · 2.50 ms" || trafficDetails(p) != "" {
		t.Fatal(linkText(p))
	}
	zero := uint64(0)
	p.Traffic = &control.Traffic{}
	if trafficDetails(p) != "" {
		t.Fatal("fabricated traffic")
	}
	p.Traffic.LastTx = "direct"
	p.Traffic.ReturnMs = &zero
	if !strings.Contains(trafficDetails(p), "0 ms") {
		t.Fatal("lost zero-duration sample")
	}
}

func TestPeerStates(t *testing.T) {
	for _, tc := range []struct{ online, link, extra, want, detail string }{
		{"false", "none", "", "离线", ""},
		{"false", "pending", "", "离线", ""},
		{"true", "none", "", "待用", "有流量时自动连接"},
		{"true", "none", `"siteState":"disabled",`, "待用", "中继 · 未启用"},
		{"true", "pending", "", "连接中", ""},
		{"null", "none", "", "状态未知", ""},
		{"false", "direct", "", "直连 · 7.45 ms", "数据路径仍可用"},
		{"true", "relay", "", "站点中继 · 7.45 ms", "定期尝试直连"},
	} {
		var p control.Peer
		if err := json.Unmarshal([]byte(`{"name":"FastRemote","ip":"10.10.10.11","gatewayOnline":`+tc.online+`,"link":"`+tc.link+`","rttUs":7450,"traffic":{`+tc.extra+`"lastTx":"direct","direct":{"rx":80}}}`), &p); err != nil {
			t.Fatal(err)
		}
		if got := linkText(p); got != "FastRemote  10.10.10.11  ·  "+tc.want {
			t.Errorf("%+v: %q", tc, got)
		}
		if got := trafficDetails(p); !strings.Contains(got, tc.detail) || !strings.Contains(got, "收 80 B") {
			t.Errorf("%+v: %s", tc, got)
		}
		if pingable(control.Status{CanPing: true}, p) == (tc.want == "离线") {
			t.Errorf("%+v: wrong peers to test", tc)
		}
	}
	// A peer of a forward alone is not a member of the mesh.
	if p := (control.Peer{Name: "other", Link: "none"}); linkText(p) != "other  ·  待用" || pingable(control.Status{CanPing: true}, p) {
		t.Error(linkText(p))
	}
}

func TestKeptAndTooOld(t *testing.T) {
	yes, no := true, false
	for _, tc := range []struct {
		p            control.Peer
		want, detail string
	}{
		{control.Peer{Link: "none", GatewayOnline: &yes, Kept: true}, "连接中", ""},
		{control.Peer{Link: "none", GatewayOnline: &yes, Kept: true, Failure: "offline"}, "连接中", ""},
		{control.Peer{Link: "none", GatewayOnline: &yes, Kept: true, Failure: "version"}, "对方需要更新", "版本太旧"},
		{control.Peer{Link: "pending", GatewayOnline: &yes, Failure: "version"}, "对方需要更新", "版本太旧"},
		{control.Peer{Link: "none", GatewayOnline: &no, Kept: true, Failure: "version"}, "离线", ""},
	} {
		tc.p.Traffic = &control.Traffic{}
		if got := peerPathText(tc.p); got != tc.want {
			t.Errorf("%+v: %q", tc.p, got)
		}
		if got := trafficDetails(tc.p); !strings.Contains(got, tc.detail) || strings.Contains(got, "有流量时") {
			t.Errorf("%+v: %q", tc.p, got)
		}
	}
}
