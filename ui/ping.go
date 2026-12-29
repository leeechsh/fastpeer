package main

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/leeechsh/fastpeer/ui/internal/control"
)

// Long enough to connect to a peer first.
const pingTime = 10 * time.Second

func canPingAll(s control.Status) bool {
	for _, p := range s.Peers {
		if pingable(s, p) {
			return true
		}
	}
	return false
}

// An empty target selects every member that is online. Keep the initial set,
// so that a disconnect during the test cannot silently remove a failed result.
func pingPeers(ctx context.Context, c control.Client, target string) ([]control.Peer, error) {
	s, err := c.Get(ctx)
	if err != nil {
		return nil, err
	}
	if !s.CanPing {
		return nil, errors.New("请先更新本机后台服务以支持延迟测试")
	}
	var peers []control.Peer
	for _, p := range s.Peers {
		if target == "" && pingable(s, p) || target != "" && (target == p.Name || target == p.IP) {
			peers = append(peers, p)
		}
	}
	if len(peers) == 0 {
		return nil, errors.New("未找到可测试的节点")
	}
	req := control.Request{Op: "ping", All: target == ""}
	if !req.All {
		if len(peers) != 1 {
			return nil, errors.New("匹配到多个节点，请指定唯一的节点名")
		}
		if !pingable(s, peers[0]) {
			return nil, errors.New("节点不在线，或不在组网中")
		}
		req.Peer = peers[0].Name
	}
	if err := c.Do(ctx, req); err != nil {
		return nil, err
	}
	_, err = waitFor(ctx, c, pingTime, func(current control.Status) bool {
		byName := make(map[string]control.Peer, len(current.Peers))
		for _, p := range current.Peers {
			byName[p.Name] = p
		}
		done := true
		for i, old := range peers {
			p, ok := byName[old.Name]
			if !ok {
				p = control.Peer{Name: old.Name, IP: old.IP, Link: "none"}
			}
			peers[i] = p
			done = done && connected(p) && p.RTTUs > 0
		}
		return done
	})
	if err != nil {
		return nil, err
	}
	for i, p := range peers {
		peers[i].TimedOut = !connected(p) || p.RTTUs == 0
	}
	return peers, nil
}

func (m *model) ping(target string) {
	if m.busy.Get() {
		return
	}
	m.busy.Set(true)
	m.notice.Set("正在测试延迟…")
	ctx := m.owner.Context()
	go func() {
		results, err := pingPeers(ctx, m.client, target)
		m.owner.Post(func() {
			m.busy.Set(false)
			if err != nil {
				m.notice.Set(err.Error())
				return
			}
			if len(results) == 1 {
				m.notice.Set("上次测速 · " + linkText(results[0]))
				return
			}
			ok := 0
			for _, p := range results {
				if !p.TimedOut {
					ok++
				}
			}
			m.notice.Set(fmt.Sprintf("延迟测试完成，%d/%d 个节点响应", ok, len(results)))
		})
	}()
}
