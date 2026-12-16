package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"time"

	"github.com/leeechsh/fastpeer/ui/internal/service"
	"github.com/leeechsh/fastpeer/ui/internal/userdaemon"
)

func changeService(ctx context.Context, action string) error {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	if action == "restart" && userdaemon.Dir() != "" {
		return userdaemon.Exclusive(func() error {
			if err := userdaemon.Stop(); err != nil {
				return err
			}
			return userdaemon.Start()
		})
	}
	if action != "start" {
		if err := runService(ctx, service.Stop); err != nil {
			return err
		}
	}
	if action != "stop" {
		return runService(ctx, service.Start)
	}
	return nil
}

func logFile() string {
	if dir := userdaemon.Dir(); dir != "" {
		return filepath.Join(dir, "fastp2p.log")
	}
	if runtime.GOOS == "windows" {
		return filepath.Join(os.Getenv("SystemRoot"), "Temp", "fastpeer", "fastp2p.log")
	}
	return "/tmp/fastpeer/fastp2p.log"
}

// Follow the name across rotations. Only read a bounded tail initially.
func showLogs(ctx context.Context, out io.Writer, follow bool) error {
	ctx, cancel := signal.NotifyContext(ctx, os.Interrupt)
	defer cancel()
	name := logFile()
	if name == "/tmp/fastpeer/fastp2p.log" {
		if _, e := os.Lstat(name); os.IsNotExist(e) {
			name = "/var/log/fastpeer/fastp2p.log"
		}
	}
	var last os.FileInfo
	var pos int64
	for {
		st, err := os.Lstat(name)
		if err == nil {
			if !st.Mode().IsRegular() {
				return errors.New("日志路径不是普通文件")
			}
			f, e := os.Open(name)
			if e != nil {
				return e
			}
			if last == nil || !os.SameFile(st, last) || st.Size() < pos {
				pos = 0
			}
			if last == nil {
				pos = max(0, st.Size()-128*1024)
			}
			data, e := io.ReadAll(io.NewSectionReader(f, pos, min(st.Size()-pos, 256*1024)))
			f.Close()
			if e != nil {
				return e
			}
			pos += int64(len(data))
			if last == nil {
				lines := bytes.SplitAfter(data, []byte{'\n'})
				if len(lines) > 101 {
					data = bytes.Join(lines[len(lines)-101:], nil)
				}
			}
			if _, e = out.Write(data); e != nil {
				return e
			}
			last = st
		} else if !os.IsNotExist(err) || !follow {
			return err
		}
		if !follow {
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(300 * time.Millisecond):
		}
	}
}

func userEntry(args []string) (bool, error) {
	if err := userdaemon.Init(); err != nil {
		return true, err
	}
	if len(args) == 1 && args[0] == "--user-abi" {
		fmt.Println("1")
		return true, nil
	}
	if userdaemon.Dir() == "" {
		return false, nil
	}
	if len(args) == 1 && args[0] == "--user-supervise" {
		return true, userdaemon.Supervise()
	}
	if len(args) == 3 && args[0] == "--user-setup" {
		return true, userdaemon.Setup(args[1], args[2] == "1")
	}
	return false, nil
}
