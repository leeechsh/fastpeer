package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/leeechsh/fastpeer/ui/internal/service"
	"github.com/leeechsh/fastpeer/ui/internal/updater"
)

var (
	latestRelease  = updater.Latest
	currentRelease = updater.Current
	installRelease = updater.Apply
)

func handleWorker() {
	if handled, err := userEntry(os.Args[1:]); handled {
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	if handled, code := updater.Worker(os.Args[1:]); handled {
		os.Exit(code)
	}
}
func checkUpdate(ctx context.Context) (string, string, error) {
	r, err := latestRelease(ctx)
	if err != nil {
		return "", "", err
	}
	installed := currentRelease()
	ui := "fastpeer-v" + strings.TrimSpace(versionFile)
	text := fmt.Sprintf("%s · 后台 %s · GitHub 正式版 %s", productLabel, service.ShortTag(installed), service.ShortTag(r.Tag))
	available, err := r.Available(installed, ui)
	if err != nil {
		return "", text, err
	}
	if !available {
		return "", text + " · 已是最新版", nil
	}
	return r.Tag, text, nil
}

const updateComplete = "核心和界面已替换，本机服务已就绪。托盘会自动重启以加载新版本，终端界面请重新打开。"

func updateCLI(args []string, in io.Reader, out, stderr io.Writer) int {
	f := flag.NewFlagSet("update", flag.ContinueOnError)
	f.SetOutput(stderr)
	check := f.Bool("check", false, "只检查 GitHub 最新正式版")
	yes := f.Bool("yes", false, "跳过确认")
	back := f.Bool("rollback", false, "恢复上一版核心和界面")
	err := f.Parse(args)
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	if err != nil || f.NArg() != 0 || *check && (*back || *yes) {
		fmt.Fprintln(stderr, "用法 fastpeer update [--check | [--rollback] [--yes]]")
		return 2
	}
	target := "rollback"
	action := "回退到上一版"
	if !*back {
		tag, text, err := checkUpdate(context.Background())
		if text != "" {
			fmt.Fprintln(out, text)
		}
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		if *check || tag == "" {
			return 0
		}
		target = tag
		action = "更新至 " + service.ShortTag(tag)
	}
	if !*yes {
		fmt.Fprintf(stderr, "%s，替换核心和界面并重启服务，隧道将短暂断开。继续？[y/N] ", action)
		answer, err := bufio.NewReader(in).ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return 1
		}
		if s := strings.ToLower(strings.TrimSpace(answer)); s != "y" && s != "yes" {
			fmt.Fprintln(out, "已取消")
			return 0
		}
	}
	if err := installRelease(target); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	fmt.Fprintln(out, updateComplete)
	return 0
}

func (m *model) checkUpdate() {
	if m.busy.Get() {
		return
	}
	m.busy.Set(true)
	m.updateTag.Set("")
	m.notice.Set("正在检查 GitHub 正式版…")
	ctx := m.owner.Context()
	go func() {
		tag, msg, err := checkUpdate(ctx)
		m.owner.Post(func() {
			m.busy.Set(false)
			if err != nil {
				m.notice.Set(err.Error())
				return
			}
			m.notice.Set(msg)
			m.updateTag.Set(tag)
		})
	}()
}
func (m *model) installUpdate() {
	tag := m.updateTag.Get()
	if m.busy.Get() || m.state.Get().ReadOnly || tag == "" {
		return
	}
	m.busy.Set(true)
	m.updateTag.Set("")
	m.notice.Set("正在更新，服务重启后将检查连接…")
	go func() {
		err := installRelease(tag)
		m.owner.Post(func() {
			m.busy.Set(false)
			m.refresh()
			if err != nil {
				m.notice.Set(err.Error())
				return
			}
			m.notice.Set(updateComplete)
		})
	}()
}
