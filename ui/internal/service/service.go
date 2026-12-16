// Package service installs, updates and removes the FastP2P system service.
// Creating the virtual network adapter needs administrator rights, so the C core
// runs as a system service; only these operations ask for them, through the
// system's own prompt. Connecting, disconnecting and configuring do not.
package service

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/leeechsh/fastpeer/ui/internal/userdaemon"
)

type Action int

const (
	Install   Action = iota // install, update or repair; keeps the profile
	Uninstall               // keeps the profile and node identity
	Purge                   // also removes the profile and node identity
	Start
	Stop
)

func (a Action) args() []string {
	switch a {
	case Install:
		return []string{"setup-service"}
	case Uninstall:
		return []string{"uninstall", "--keep-config"}
	case Purge:
		return []string{"uninstall"}
	default:
		return nil
	}
}

// State is what the interface can see without administrator rights.
type State struct {
	Stopped          bool   // the service manager positively reports a stopped service
	Checked          bool   // false until the first inspection finishes
	InstalledVersion string // release tag of the installed executable, when available
	Installed        bool   // the system service is registered
	Core             string // core program shipped with the interface, "" if absent
	Outdated         bool   // the shipped program is newer than the installed one
}

// ErrCanceled means the user dismissed the administrator prompt.
var ErrCanceled = errors.New("已取消")

// ManualError carries a command to run in a terminal where the interface
// cannot show an administrator prompt itself.
type ManualError struct{ Command string }

func (e ManualError) Error() string {
	return "需要管理员权限，请在终端运行：" + e.Command
}

// Bundled finds the core program shipped next to the interface.
func Bundled() string {
	if p := os.Getenv("FASTP2P_UI_CORE"); p != "" {
		return regular(p)
	}
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	return regular(filepath.Join(filepath.Dir(exe), coreName))
}

func regular(p string) string {
	if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() {
		if abs, err := filepath.Abs(p); err == nil {
			return abs
		}
	}
	return ""
}

func Inspect() State {
	if d := userdaemon.Dir(); d != "" {
		core := filepath.Join(d, "fastp2p")
		return State{Checked: true, Installed: true, Stopped: userdaemon.Stopped(), Core: core, InstalledVersion: ShortTag(releaseTag(core))}
	}
	s := State{Checked: true, Installed: installed(), Core: Bundled()}
	if s.Installed {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		s.Stopped = activity(ctx) == inactive
		cancel()
		tag := releaseTag(installedBinary())
		s.InstalledVersion = ShortTag(tag)
		if s.Core != "" {
			s.Outdated = outdatedWithInstalledTag(s.Core, installedBinary(), tag)
		}
	}
	return s
}

// The gateway can update the installed program on its own, so it may be newer
// than the one shipped with the interface: compare release tags, never offer a
// downgrade. Development builds have no tag and fall back to the file digest.
func outdated(shipped, current string) bool {
	return outdatedWithInstalledTag(shipped, current, releaseTag(current))
}

func outdatedWithInstalledTag(shipped, current, tag string) bool {
	if a, b := ParseTag(releaseTag(shipped)), ParseTag(tag); a != nil && b != nil {
		return Newer(a, b)
	}
	a, errA := digest(shipped)
	b, errB := digest(current)
	// An unreadable installed program is reported as current: reinstalling
	// stays available in the menu.
	return errA == nil && errB == nil && !bytes.Equal(a, b)
}

// windowsService is the Windows service the core registers (SERVICE_TITLE
// in src/service.c). Its registry key tells the tray the service exists.
const windowsService = "fastpeer"

// Two tag formats order releases: fastp2p-client-vA.B.C-cslee.N names the
// upstream core and our release number, and every fastpeer-vX.Y.Z comes after
// all of those.
var (
	oldTagRE  = regexp.MustCompile(`^fastp2p-client-v(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})-cslee\.([1-9]\d{0,8})$`)
	peerTagRE = regexp.MustCompile(`^fastpeer-v(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})$`)
)

// ParseTag returns five numbers that order stable release tags, the format
// first, or nil.
func ParseTag(tag string) []int {
	tag = strings.TrimSpace(tag)
	format, m := 0, oldTagRE.FindStringSubmatch(tag)
	if m == nil {
		format, m = 1, peerTagRE.FindStringSubmatch(tag)
	}
	if m == nil {
		return nil
	}
	v := []int{format, 0, 0, 0, 0}
	for i := 1; i < len(m); i++ {
		v[i], _ = strconv.Atoi(m[i])
	}
	return v
}

// ShortTag is how the interface names a release: 0.1.1 for FastPeer, and the
// release number for the older ones.
func ShortTag(tag string) string {
	if m := peerTagRE.FindStringSubmatch(tag); m != nil {
		return strings.TrimPrefix(tag, "fastpeer-v")
	}
	if m := oldTagRE.FindStringSubmatch(tag); m != nil {
		return "旧版 cslee." + m[4]
	}
	return tag
}

// Newer reports whether release a comes after release b.
func Newer(a, b []int) bool {
	for i := range a {
		if a[i] != b[i] {
			return a[i] > b[i]
		}
	}
	return false
}

func releaseTag(program string) string {
	if program == "" {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, program, "--release-tag")
	quiet(cmd)
	out, err := cmd.Output()
	tag := strings.TrimSpace(string(out))
	if err != nil || (ParseTag(tag) == nil && tag != "development") {
		return ""
	}
	return tag
}

func digest(p string) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return nil, err
	}
	return h.Sum(nil), nil
}

// Run performs a with administrator rights. Removal uses the shipped program
// when there is one, so it never runs a file it is about to delete.
func Run(ctx context.Context, a Action) error {
	if userdaemon.Dir() != "" {
		switch a {
		case Start:
			return userdaemon.Exclusive(userdaemon.Start)
		case Stop:
			return userdaemon.Exclusive(userdaemon.Stop)
		default:
			return errors.New("用户安装请使用安装脚本的 --user 选项")
		}
	}
	if a == Start || a == Stop {
		if !installed() {
			return errors.New("后台服务未安装")
		}
		return changeActivity(ctx, a)
	}
	if a.args() == nil {
		return errors.New("未知的后台服务操作")
	}
	program := Bundled()
	if program == "" && a != Install {
		program = regular(installedBinary())
	}
	if program == "" {
		return errors.New("找不到随界面附带的 FastP2P 核心程序，请重新下载完整的安装包")
	}
	return elevate(ctx, program, a.args(), a)
}

type activityState int

const (
	unknown activityState = iota
	active
	inactive
	transitioning
)

// The manager can acknowledge a request before the service finishes stopping.
func waitActivity(ctx context.Context, want activityState) error {
	ctx, cancel := context.WithTimeout(ctx, 35*time.Second)
	defer cancel()
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	for {
		if activity(ctx) == want {
			return nil
		}
		select {
		case <-ctx.Done():
			return errors.New("等待后台服务切换状态超时，请检查系统服务状态")
		case <-tick.C:
		}
	}
}

// sudoCommand formats the fixed service arguments for manual use in a terminal.
func sudoCommand(program string, arguments []string) string {
	parts := []string{"sudo", quote(program)}
	return strings.Join(append(parts, arguments...), " ")
}

func quote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// failure turns the last line a privileged command printed into an error.
func failure(output []byte, fallback string) error {
	lines := strings.FieldsFunc(strings.TrimSpace(string(output)), func(r rune) bool { return r == '\n' || r == '\r' })
	if len(lines) == 0 {
		lines = []string{""}
	}
	last := strings.TrimSpace(lines[len(lines)-1])
	if last == "" {
		last = fallback
	}
	return errors.New("后台服务操作失败：" + last)
}
