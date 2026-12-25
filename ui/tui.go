//go:build nsgotui

package main

import (
	"fmt"
	"os"
	"syscall"

	"github.com/nsgo-dev/nsgo"
	"github.com/nsgo-dev/nsgo/core"
)

// noticeEnv carries one line to the interface that opens again after a login.
const noticeEnv = "FASTPEER_TUI_NOTICE"

func main() {
	handleWorker()
	if handled, code := runCLI(os.Args[1:], os.Stdin, os.Stdout, os.Stderr); handled {
		os.Exit(code)
	}
	notice := os.Getenv(noticeEnv)
	os.Unsetenv(noticeEnv)
	nsgo.Run(func(cx *core.Scope) core.Node {
		m := newModel(cx)
		m.notice.Set(notice)
		return screen(cx, m)
	})
	if afterQuit == nil {
		return
	}
	// A new process has the terminal to itself, whatever still reads it here.
	line := afterQuit()
	self, err := os.Executable()
	if err == nil {
		err = syscall.Exec(self, os.Args, append(os.Environ(), noticeEnv+"="+line))
	}
	fmt.Fprintln(os.Stderr, line)
	fmt.Fprintln(os.Stderr, "FastPeer:", err)
	os.Exit(1)
}
