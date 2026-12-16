package updater

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"time"

	"github.com/leeechsh/fastpeer/ui/internal/userdaemon"
)

var (
	errMetadata = errors.New("无法核实目标仍为 GitHub 最新正式版，请重新检查")
	errDownload = errors.New("下载发行包失败")
	errBusy     = errors.New("另一个更新正在进行")
)

func code(err error) int {
	switch {
	case err == nil:
		return 42
	case errors.Is(err, errMetadata):
		return 43
	case errors.Is(err, errVerify):
		return 45
	case errors.Is(err, errDownload):
		return 44
	case errors.Is(err, errBusy):
		return 47
	default:
		return 46
	}
}

func (l layout) init() error {
	if !l.personal && !privileged() {
		return errors.New("更新需要管理员权限")
	}
	if !filepath.IsAbs(l.dir) {
		return errVerify
	}
	if err := l.check(l.dir); err != nil {
		return err
	}
	if err := os.Mkdir(l.state(""), 0700); err != nil && !os.IsExist(err) {
		return err
	}
	return l.check(l.state(""))
}
func (l layout) run(target string, ready func() error) error {
	if err := l.init(); err != nil {
		return err
	}
	lock, err := acquire(l.state("lock"))
	if err != nil {
		return err
	}
	defer lock.Close()
	if l.personal {
		return userdaemon.Exclusive(func() error { return l.apply(target, ready) })
	}
	return l.apply(target, ready)
}

// An independent process must outlive the service that received the order.
// Its private acknowledgement lets the C client report verification errors
// before going offline, without waiting for its own restart.
func (l layout) launch(tag string) int {
	if !validTag(tag) || l.init() != nil {
		return 46
	}
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 46
	}
	id := hex.EncodeToString(b[:])
	file := l.state(id)
	var err error
	if l.personal {
		err = userdaemon.DetachUpdate(tag, id)
	} else {
		err = detach(l.path(l.helper), tag, id)
	}
	if err != nil {
		return 46
	}
	until := time.Now().Add(450 * time.Second)
	for time.Now().Before(until) {
		data, err := os.ReadFile(file)
		if err == nil {
			n, e := strconv.Atoi(string(data))
			if e == nil && n >= 42 && n <= 47 {
				if os.Remove(file) != nil {
					return 46
				}
				return n
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	return 46
}
func (l layout) supervise(tag, id string) error {
	raw, err := hex.DecodeString(id)
	if err != nil || len(raw) != 16 || !validTag(tag) || l.init() != nil {
		return errVerify
	}
	file := l.state(id)
	notified := false
	err = l.run(tag, func() error {
		if err := os.WriteFile(file, []byte("42"), 0600); err != nil {
			return err
		}
		notified = true
		for i := 0; i < 100; i++ {
			if _, e := os.Lstat(file); os.IsNotExist(e) {
				time.Sleep(850 * time.Millisecond)
				return nil
			}
			time.Sleep(100 * time.Millisecond)
		}
		_ = os.Remove(file)
		return errors.New("更新请求已失效")
	})
	if !notified {
		_ = os.WriteFile(file, []byte(strconv.Itoa(code(err))), 0600)
	}
	return err
}

// Internal entry points never elevate themselves and never accept a URL,
// executable, service name or path. The rollback switch is local only.
func Worker(args []string) (bool, int) {
	if len(args) == 0 {
		return false, 0
	}
	if userdaemon.Dir() != "" {
		switch args[0] {
		case "--user-gateway-update":
			if len(args) != 2 {
				return true, 46
			}
			return true, localLayout().launch(args[1])
		case "--user-supervise-update":
			if len(args) != 3 || localLayout().supervise(args[1], args[2]) != nil {
				return true, 46
			}
			return true, 0
		case "--gateway-update", "--supervise-update", "--apply-release":
			return true, 46
		}
		return false, 0
	}
	l := installed()
	var err error
	switch args[0] {
	case "--gateway-update":
		if len(args) != 2 {
			return true, 46
		}
		return true, l.launch(args[1])
	case "--supervise-update":
		if len(args) != 3 {
			return true, 46
		}
		err = l.supervise(args[1], args[2])
	case "--apply-release":
		if len(args) != 2 || !validTag(args[1]) && args[1] != "rollback" {
			return true, 2
		}
		err = l.run(args[1], nil)
	default:
		return false, 0
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return true, 1
	}
	return true, 0
}

func Apply(tag string) error {
	if tag != "rollback" && !validTag(tag) {
		return errVerify
	}
	l := localLayout()
	if l.personal {
		return l.run(tag, nil)
	}
	if !filepath.IsAbs(l.dir) || trusted(l.dir) != nil || trusted(l.path(l.helper)) != nil {
		return errors.New("找不到受保护的更新程序，请先运行完整安装脚本")
	}
	if privileged() {
		return l.run(tag, nil)
	}
	return elevate(l.path(l.helper), tag)
}
func command(path string, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	quiet(cmd)
	return cmd.Run()
}
