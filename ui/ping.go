package main

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/leeechsh/fastpeer/ui/internal/control"
)

func canPingAll(s control.Status) bool {
	for _, p := range s.Peers {
		if s.CanPing && p.Link == "direct" {
			return true
		}
	}
	return false
}

// An empty target selects all currently direct peers. Keep the initial set
// so a disconnect during the test cannot silently remove a failed result.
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
		if target == "" && p.Link != "direct" {
			continue
		}
		if target != "" && target != p.Name && target != p.IP {
			continue
		}
		peers = append(peers, p)
	}
	if len(peers) == 0 {
		return nil, errors.New("未找到可测试的直连节点")
	}
	req := control.Request{Op: "ping", All: target == ""}
	if !req.All {
		if len(peers) != 1 {
			return nil, errors.New("匹配到多个节点，请指定唯一的节点名")
		}
		if peers[0].Link != "direct" {
			return nil, errors.New("仅支持已直连的节点")
		}
		req.Peer = peers[0].Name
	}
	if err := c.Do(ctx, req); err != nil {
		return nil, err
	}
	_, err = waitFor(ctx, c, 3*time.Second, func(current control.Status) bool {
		byName := make(map[string]control.Peer, len(current.Peers))
		for _, p := range current.Peers {
			byName[p.Name] = p
		}
		pending := false
		for i, old := range peers {
			p, ok := byName[old.Name]
			if !ok {
				p = control.Peer{Name: old.Name, IP: old.IP, Link: "none"}
			}
			peers[i] = p
			pending = pending || p.Testing
		}
		return !pending
	})
	if err != nil {
		return nil, err
	}
	for i, p := range peers {
		if p.Testing || (p.Link == "direct" && p.RTTUs == 0) {
			peers[i].Testing = false
			peers[i].TimedOut = true
		}
	}
	return peers, nil
}

func (m *model) ping(target string) {
	if m.busy.Get() {
		return
	}
	m.busy.Set(true)
	m.notice.Set("正在测试直连延迟…")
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
				m.notice.Set("上次测速 · " + tunnelText(results[0]))
				return
			}
			ok := 0
			for _, p := range results {
				if p.RTTUs > 0 {
					ok++
				}
			}
			m.notice.Set(fmt.Sprintf("延迟测试完成，%d/%d 个节点响应", ok, len(results)))
		})
	}()
}
