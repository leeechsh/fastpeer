//go:build linux || darwin

// Package userdaemon manages one private installation without a system
// manager. Only the supervisor ever signals a process, and only its own child.
package userdaemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"github.com/leeechsh/fastpeer/ui/internal/control"
	"golang.org/x/sys/unix"
)

var dir string

func Dir() string { return dir }

func path(name string) string { return filepath.Join(dir, name) }

func Trusted(path string) error {
	st, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if (!st.Mode().IsRegular() && !st.IsDir()) || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) || st.Mode().Perm()&0022 != 0 {
		return errors.New("用户安装路径的所有者或权限不正确")
	}
	return nil
}

// Select by the resolved executable, never by a live socket or HOME alone.
// A missing or unsafe marker must not redirect a user command to the host.
func Init() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if real, e := filepath.EvalSymlinks(exe); e == nil {
		exe = real
	}
	base := filepath.Dir(exe)
	if filepath.Base(base) != "standalone" || filepath.Base(filepath.Dir(base)) != "fastpeer" {
		return nil
	}
	if err := Trusted(base); err != nil {
		return err
	}
	st, err := os.Lstat(base)
	if err != nil || !st.IsDir() || st.Mode().Perm()&0077 != 0 {
		return errors.New("用户安装目录必须为 0700")
	}
	dir = base
	if err := Trusted(path(".installed")); err != nil {
		return err
	}
	if len(path("control.sock")) >= len(unix.RawSockaddrUnix{}.Path) {
		return errors.New("用户目录过长，无法建立本地控制接口")
	}
	return os.Setenv("FASTP2P_UI_SOCKET", path("control.sock"))
}

func lock(name string) (*os.File, error) {
	f, err := os.OpenFile(path(name), os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	if err = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// Serialize updates with start/stop/restart. The supervisor holds a separate
// lifetime lock so concurrent callers never launch two copies of the core.
func Exclusive(fn func() error) error {
	if dir == "" {
		return errors.New("未选择用户安装")
	}
	f, err := lock("operation.lock")
	if errors.Is(err, unix.EWOULDBLOCK) {
		return errors.New("用户后台正在执行其他管理操作")
	}
	if err != nil {
		return err
	}
	defer f.Close()
	return fn()
}

func running() (bool, error) {
	f, err := lock("daemon.lock")
	if errors.Is(err, unix.EWOULDBLOCK) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	f.Close()
	return false, nil
}

func Stopped() bool {
	on, err := running()
	return err == nil && !on
}

// Setup is called only by the installer, while stopped. Keep the user's
// selected proxy port and connection intent when reinstalling.
func Setup(mode string, connect bool) error {
	return Exclusive(func() error {
		if !Stopped() {
			return errors.New("请先停止用户后台")
		}
		var s struct {
			Connect      bool            `json:"connect"`
			Mode         string          `json:"mode"`
			Port         int             `json:"socksPort"`
			MeshForwards json.RawMessage `json:"meshForwards,omitempty"`
		}
		s.Connect = true
		s.Port = 1080
		file := path("user.json.ui-state")
		data, err := os.ReadFile(file)
		if err == nil {
			if err = json.Unmarshal(data, &s); err != nil {
				return err
			}
		} else if !os.IsNotExist(err) {
			return err
		}
		if mode != "keep" {
			s.Mode = mode
		} else if s.Mode == "" {
			s.Mode = "tun"
		}
		if s.Mode != "tun" && s.Mode != "no-tun" {
			return errors.New("无效的接入模式")
		}
		if !connect {
			s.Connect = false
		}
		data, err = json.Marshal(s)
		if err != nil {
			return err
		}
		tmp, err := os.CreateTemp(dir, ".intent-")
		if err != nil {
			return err
		}
		defer os.Remove(tmp.Name())
		_, err = tmp.Write(data)
		if err = errors.Join(err, tmp.Close()); err != nil {
			return err
		}
		return os.Rename(tmp.Name(), file)
	})
}

// Start and Stop require Exclusive. The supervisor inherits the already
// locked descriptor; no PID files, process name lookup or shell is involved.
func Start() error {
	if err := Trusted(path("fastp2p")); err != nil {
		return err
	}
	if _, err := os.Lstat(path("user.json.ui-state")); err != nil {
		return err
	}
	f, err := lock("daemon.lock")
	started := err == nil
	if started {
		if e := os.Remove(path("stop.request")); e != nil && !os.IsNotExist(e) {
			f.Close()
			return e
		}
		cmd := exec.Command(path("fastpeer"), "--user-supervise")
		cmd.Dir = dir
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		cmd.ExtraFiles = []*os.File{f}
		err = cmd.Start()
		f.Close()
		if err != nil {
			return err
		}
		_ = cmd.Process.Release()
	} else if !errors.Is(err, unix.EWOULDBLOCK) {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	for ctx.Err() == nil {
		if Stopped() {
			break
		}
		if _, e := (control.Client{Path: path("control.sock")}).Get(ctx); e == nil {
			return nil
		}
		time.Sleep(80 * time.Millisecond)
	}
	if started {
		_ = Stop()
	}
	return errors.New("用户后台控制接口未就绪，请查看 fastpeer logs")
}

func Stop() error {
	on, err := running()
	if err != nil || !on {
		return err
	}
	f, err := os.OpenFile(path("stop.request"), os.O_CREATE|os.O_WRONLY|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	f.Close()
	for end := time.Now().Add(12 * time.Second); time.Now().Before(end); {
		if Stopped() {
			return nil
		}
		time.Sleep(60 * time.Millisecond)
	}
	return errors.New("等待用户后台退出超时，未替换程序")
}

func Supervise() error {
	if dir == "" {
		return errors.New("缺少用户安装")
	}
	held := os.NewFile(3, "daemon.lock")
	if held == nil {
		return errors.New("缺少管理锁")
	}
	defer held.Close()
	actual, err := held.Stat()
	if err != nil {
		return err
	}
	expected, err := os.Lstat(path("daemon.lock"))
	if err != nil || !os.SameFile(actual, expected) || unix.Flock(3, unix.LOCK_EX|unix.LOCK_NB) != nil {
		return errors.New("无效的管理锁")
	}
	unix.CloseOnExec(3)
	unix.Umask(0077)
	runtime.LockOSThread() // Linux parent-death signal tracks the creating thread.
	defer runtime.UnlockOSThread()
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer cancel()
	signal.Ignore(syscall.SIGHUP)
	log := &journal{}
	defer log.close()
	stopping := func() bool {
		_, e := os.Lstat(path("stop.request"))
		return ctx.Err() != nil || !os.IsNotExist(e)
	}
	defer os.Remove(path("stop.request"))
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	delay := time.Second
	for !stopping() {
		started := time.Now()
		cmd := exec.Command(path("fastp2p"), "control", "--config", path("user.json"), "--socket", path("control.sock"))
		cmd.Env = append(os.Environ(), "FASTPEER_USER_MANAGED=1")
		cmd.Dir = dir
		cmd.SysProcAttr = childAttributes()
		cmd.Stdout, cmd.Stderr = log, log
		cmd.WaitDelay = 2 * time.Second
		log.event("正在启动用户核心", nil)
		if err := cmd.Start(); err != nil {
			log.event("核心启动失败", err)
			return err
		}
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
	wait:
		for {
			select {
			case err := <-done:
				log.event("核心退出", err)
				break wait
			case <-ctx.Done():
			case <-tick.C:
			}
			if stopping() {
				_ = cmd.Process.Signal(syscall.SIGTERM)
				select {
				case <-done:
				case <-time.After(7 * time.Second):
					_ = cmd.Process.Kill()
					<-done
				}
				log.event("用户后台已停止", nil)
				return nil
			}
		}
		if time.Since(started) > time.Minute {
			delay = time.Second
		}
		log.event(fmt.Sprintf("%s 后重启核心", delay), nil)
		for end := time.Now().Add(delay); time.Now().Before(end) && !stopping(); {
			<-tick.C
		}
		delay = min(30*time.Second, delay*2)
	}
	return nil
}

func DetachUpdate(tag, id string) error {
	if dir == "" {
		return errors.New("未选择用户安装")
	}
	cmd := exec.Command(path("fastpeer"), "--user-supervise-update", tag, id)
	cmd.Dir = dir
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}
