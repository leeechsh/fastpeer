package main

import (
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
	"testing"
	"time"
)

const connected = `{"session":2,"routeEpoch":3,"running":true,"gatewayOnline":1,"admitted":1,"vpn":true,"ipReady":1,"localIP":"10.8.0.1","peers":[{"name":"mobilePeer","ip":"10.8.0.2","link":"direct","rttUs":4100}]}`

func TestState(t *testing.T) {
	s, ok := decode(connected, status{})
	if !ok || !s.ready() || s.Peers[0].path() != "直连 · 4.1 ms" {
		t.Fatal(s)
	}
	for _, bad := range []string{"invalid", `{"session":1}`, `{"session":2,"running":true,"routeEpoch":1}`} {
		if _, ok := decode(bad, s); ok {
			t.Fatal("accepted stale snapshot")
		}
	}
	if x, ok := decode(`{"session":2,"running":true,"routeEpoch":4,"gatewayOnline":1,"peers":[{"name":"stale"}]}`, s); !ok || x.ready() || len(x.Peers) > 0 {
		t.Fatal(x)
	}
}
func TestBridge(t *testing.T) {
	h := core.NewHost()
	h.Handle("status", func(c *core.HostCall) { c.Resolve(connected) })
	events := make(chan any, 3)
	for _, cmd := range []string{"copy", "probe", "disconnect"} {
		h.Handle(cmd, func(c *core.HostCall) { events <- c.Data })
	}
	app := nsgotest.Start(t, screen, nsgotest.Host(h))
	app.WaitFor("text:mobilePeer", 2*time.Second)
	app.Press("id:copy-mobilePeer")
	app.Press("id:probe-mobilePeer")
	app.Press("id:toggle")
	app.WaitUntil(time.Second, func() bool { return len(events) == 3 })
	if <-events != "10.8.0.2" || (<-events).(map[string]any)["peer"] != "mobilePeer" {
		t.Fatal("bridge")
	}
	h.Send("status", `{"session":2,"running":false}`)
	app.WaitFor("text:未连接", time.Second)
}
