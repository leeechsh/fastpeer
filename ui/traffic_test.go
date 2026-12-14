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
	if linkText(p) != "example  ·  私有站点" || !strings.Contains(tunnelText(p), "直连 · 4.60 ms") {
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
	if linkText(p) != "sample  ·  直连 · 2.50 ms" || trafficDetails(p.Traffic) != "" {
		t.Fatal(linkText(p))
	}
	zero := uint64(0)
	p.Traffic = &control.Traffic{Preferred: "node"}
	if linkText(p) != "sample  ·  节点中继" || trafficDetails(p.Traffic) != "" {
		t.Fatal("fabricated traffic")
	}
	p.Traffic.LastTx = "direct"
	p.Traffic.ReturnMs = &zero
	if !strings.Contains(trafficDetails(p.Traffic), "0 ms") {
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
