package updater

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/leeechsh/fastpeer/ui/internal/control"
	"github.com/leeechsh/fastpeer/ui/internal/manifest"
	"github.com/leeechsh/fastpeer/ui/internal/service"
	"github.com/leeechsh/fastpeer/ui/internal/userdaemon"
)

// The backup never contains settings, keys, sockets or service definitions.
type layout struct {
	dir, app, profile, core, ui, helper string
	personal                            bool
}

// The user CLI performs its own transaction. Never pass a user directory
// to the privileged worker or invoke a system manager for this layout.
func localLayout() layout {
	if dir := userdaemon.Dir(); dir != "" {
		return layout{dir: dir, profile: filepath.Join(dir, "user.json"), core: "fastp2p", ui: "fastpeer", helper: "fastpeer", personal: true}
	}
	return installed()
}

func (l layout) check(path string) error {
	if l.personal {
		return userdaemon.Trusted(path)
	}
	return trusted(path)
}

func (l layout) path(name string) string  { return filepath.Join(l.dir, name) }
func (l layout) state(name string) string { return l.path(filepath.Join(".fastpeer-state", name)) }
func (l layout) files() []string {
	ui := l.path(l.ui)
	if l.personal {
		return []string{ui, l.path(l.core)}
	}
	if l.app != "" {
		ui = l.app
	}
	return []string{ui, l.path(l.helper), l.path(l.core)}
}
func (l layout) uiPath(dir string) string {
	if l.app != "" {
		return filepath.Join(dir, macBins, l.ui)
	}
	return filepath.Join(dir, l.ui)
}
func (l layout) client() control.Client {
	if l.personal {
		return control.Client{Path: l.path("control.sock")}
	}
	switch runtime.GOOS {
	case "darwin":
		return control.Client{Path: "/private/var/fastpeer/control.sock"}
	case "windows":
		return control.Client{Path: l.path("control.sock")}
	default:
		return control.Client{Path: "/var/run/fastpeer-control.sock"}
	}
}
func copyProgram(src, dst string) error {
	f, err := os.Open(src)
	if err != nil {
		return err
	}
	defer f.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0755)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, f)
	return errors.Join(err, out.Close(), os.Chmod(dst, 0755))
}

func probe(file string, args ...string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, file, args...)
	quiet(cmd)
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}
func Current() string {
	l := localLayout()
	if !filepath.IsAbs(l.dir) {
		return ""
	}
	return probe(l.path(l.core), "--release-tag")
}

func (l layout) prepare(stage string) error {
	if l.personal {
		for _, file := range []string{l.core, l.ui} {
			if err := os.Chmod(filepath.Join(stage, file), 0700); err != nil {
				return err
			}
		}
		return nil
	}
	if l.app != "" {
		if err := copyProgram(filepath.Join(stage, macBins, l.core), filepath.Join(stage, l.core)); err != nil {
			return err
		}
		// The private stage may have inherited a restrictive service umask.
		for _, sub := range []string{"FastPeer.app", "FastPeer.app/Contents", macBins, "FastPeer.app/Contents/_CodeSignature"} {
			if err := os.Chmod(filepath.Join(stage, sub), 0755); err != nil {
				return err
			}
		}
		if err := os.Chmod(filepath.Join(stage, filepath.Dir(macIcon)), 0755); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return copyProgram(l.uiPath(stage), filepath.Join(stage, l.helper))
}

// In particular, do not execute an old app as root just because it used
// to live in /Applications. Bind its UI to the protected worker copy.
func sameFileContent(a, b string) bool {
	var digests [2][32]byte
	for i, path := range []string{a, b} {
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > limit {
			return false
		}
		f, err := os.Open(path)
		if err != nil {
			return false
		}
		h := sha256.New()
		n, err := io.Copy(h, io.LimitReader(f, limit+1))
		f.Close()
		if err != nil || n != info.Size() {
			return false
		}
		copy(digests[i][:], h.Sum(nil))
	}
	return digests[0] == digests[1]
}

func (l layout) validate(dir, tag string) error {
	binary := filepath.Join(dir, l.core)
	if !validTag(tag) || probe(binary, "--release-tag") != tag || probe(binary, "--control-abi") != "1" {
		return errVerify
	}
	if _, err := os.Stat(l.profile); err == nil {
		if probe(binary, "--check-update-profile", l.profile) != tag {
			return errors.New("候选版本无法读取当前配置")
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	if l.app != "" {
		if err := exec.Command("/usr/bin/codesign", "--verify", "--strict", "--deep", filepath.Join(dir, "FastPeer.app")).Run(); err != nil {
			return errVerify
		}
	}
	expected := "FastPeer " + service.ShortTag(tag)
	if l.personal && probe(l.uiPath(dir), "--user-abi") != "1" {
		return errors.New("候选版本不支持用户后台，未替换程序")
	}
	if (!l.personal && !sameFileContent(l.uiPath(dir), filepath.Join(dir, l.helper))) || probe(filepath.Join(dir, l.helper), "--version") != expected {
		return errVerify
	}
	return nil
}

type lifecycle struct {
	stop, start func() error
	ready       func(string, bool) error
}

func ready(s control.Status, tag string, wanted, requireLogin bool) bool {
	if s.ReleaseTag != tag || s.Wanted != wanted || s.Error != "" {
		return false
	}
	if !wanted {
		return s.State == "stopped"
	}
	return s.State == "online" || (!requireLogin && (s.State == "connecting" || s.State == "reconnecting"))
}

func (l layout) healthy(tag string, wanted, requireLogin bool) error {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	var since time.Time
	for ctx.Err() == nil {
		s, err := l.client().Get(ctx)
		if err == nil && ready(s, tag, wanted, requireLogin) {
			if since.IsZero() {
				since = time.Now()
			}
			if time.Since(since) >= 5*time.Second {
				return nil
			}
		} else {
			since = time.Time{}
		}
		time.Sleep(500 * time.Millisecond)
	}
	return errors.New("新服务未在 90 秒内稳定就绪")
}

// Commit by renaming a small file. On Windows the previous tray and helper
// may still be executing, so moving their entire parent directory is unsafe.
func (l layout) snapshot(key string) (string, error) {
	b, err := os.ReadFile(l.state(key))
	if err != nil {
		return "", err
	}
	name := string(b)
	if !strings.HasPrefix(name, "saved-") || filepath.Base(name) != name || strings.Trim(name[len("saved-"):], "0123456789") != "" {
		return "", errVerify
	}
	return l.state(name), nil
}

// A fixed journal identifies an incomplete swap even if the updater itself
// exits. Each saved member exists iff its old path has already been moved.
func (l layout) restore(s lifecycle) error {
	backup, err := l.snapshot("pending")
	if err != nil {
		return err
	}
	if err := s.stop(); err != nil {
		return err
	}
	var failures []error
	for i, dst := range l.files() {
		old := filepath.Join(backup, filepath.Base(dst))
		if _, err := os.Lstat(old); os.IsNotExist(err) {
			continue
		} else if err != nil {
			return err
		}
		if _, err := os.Lstat(dst); err == nil {
			// Never recursively delete a live app directory. Stash the failed version.
			if err = l.rename(dst, l.state(fmt.Sprintf("rejected-%d-%d", time.Now().UnixNano(), i))); err != nil {
				failures = append(failures, err)
				continue
			}
		} else if !os.IsNotExist(err) {
			return err
		}
		if err := l.rename(old, dst); err != nil {
			failures = append(failures, err)
		}
	}
	if err := errors.Join(failures...); err != nil {
		return err
	}
	if err := s.start(); err != nil {
		return err
	}
	return os.Remove(l.state("pending"))
}
func (l layout) swap(s lifecycle, stage, tag string, wanted bool) (err error) {
	// Once the service is stopped, an interrupted terminal must not strand it.
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(signals)
	backup, err := os.MkdirTemp(l.state(""), "saved-")
	if err != nil {
		return err
	}
	if err = os.WriteFile(l.state("next"), []byte(filepath.Base(backup)), 0600); err != nil {
		return err
	}
	if err = l.rename(l.state("next"), l.state("pending")); err != nil {
		return err
	}
	if err = s.stop(); err != nil {
		_ = os.Remove(l.state("pending"))
		return errors.Join(err, s.start())
	}
	defer func() {
		if err == nil {
			return
		}
		if rollback := l.restore(s); rollback != nil {
			err = fmt.Errorf("%w，恢复失败，备份保留在 %s：%v", err, l.state("pending"), rollback)
		} else {
			err = fmt.Errorf("%w，已恢复上一版并重新启动服务", err)
		}
	}()
	for _, dst := range l.files() {
		member := filepath.Base(dst)
		if err = l.rename(dst, filepath.Join(backup, member)); err != nil {
			return err
		}
		if err = l.rename(filepath.Join(stage, member), dst); err != nil {
			return err
		}
	}
	if err = s.start(); err != nil {
		return err
	}
	if err = s.ready(tag, wanted); err != nil {
		return err
	}
	return l.rename(l.state("pending"), l.state("previous"))
}

func (l layout) cleanup() {
	if _, err := os.Lstat(l.state("pending")); !os.IsNotExist(err) {
		return
	}
	previous, err := l.snapshot("previous")
	if err != nil && !os.IsNotExist(err) {
		return
	}
	entries, _ := os.ReadDir(l.state(""))
	for _, e := range entries {
		if (strings.HasPrefix(e.Name(), "saved-") && l.state(e.Name()) != previous) || strings.HasPrefix(e.Name(), "rejected-") || strings.HasPrefix(e.Name(), "stage-") {
			_ = os.RemoveAll(l.state(e.Name()))
		}
	}
}

// Caller holds the per-installation OS lock across download, activation,
// readiness and recovery. Only local administrators may select "rollback".
func (l layout) apply(target string, notify func() error) error {
	// A gateway order is acknowledged over its control connection. Manual
	// updates use local service readiness even during a gateway outage.
	requireLogin := notify != nil
	ready := func(tag string, wanted bool) error { return l.healthy(tag, wanted, requireLogin) }
	life := lifecycle{start: userdaemon.Start, stop: userdaemon.Stop, ready: ready}
	if !l.personal {
		life = l.lifecycle(ready)
	}
	if _, e := os.Lstat(l.state("pending")); e == nil {
		if err := l.restore(life); err != nil {
			return fmt.Errorf("恢复中断的更新失败：%w", err)
		}
		return errors.New("已恢复中断的更新，请重新检查版本")
	} else if !os.IsNotExist(e) {
		return e
	}
	l.cleanup()
	for _, file := range l.files() {
		if err := l.check(file); err != nil {
			return err
		}
	}
	status, err := l.client().Get(context.Background())
	if err != nil {
		return errors.New("无法确认服务状态，未修改安装")
	}
	return l.install(target, status, life, func() error {
		// A download can outlast a user disconnect or another installer.
		now, e := l.client().Get(context.Background())
		if e != nil || now.Wanted != status.Wanted || now.ReleaseTag != status.ReleaseTag || probe(l.path(l.core), "--release-tag") != now.ReleaseTag {
			return errors.New("下载期间服务或连接状态已变化，请重新检查")
		}
		if notify != nil {
			return notify()
		}
		return nil
	}, func(ctx context.Context) (Release, error) {
		return latestFor(ctx, platform(), manifest.PublicKey, target)
	})
}

func (l layout) install(target string, status control.Status, life lifecycle, notify func() error, lookup func(context.Context) (Release, error)) error {
	var err error
	current := probe(l.path(l.core), "--release-tag")
	if !validTag(current) || status.ReleaseTag != current {
		return errors.New("运行中的核心与磁盘版本不一致或未支持整包升级，请先用安装脚本更新")
	}
	var stage string
	if target == "rollback" {
		stage, err = l.snapshot("previous")
		if err != nil {
			return errors.New("没有可用的上一版备份")
		}
		target = probe(filepath.Join(stage, l.core), "--release-tag")
		if !validTag(target) {
			return errors.New("没有可用的上一版备份")
		}
	} else {
		r, err := lookup(context.Background())
		if err != nil {
			return errors.Join(errMetadata, err)
		}
		if r.Tag != target {
			return errMetadata
		}
		ui := prefix + strings.TrimPrefix(probe(l.path(l.helper), "--version"), "FastPeer ")
		available, err := r.Available(current, ui)
		if err != nil {
			return err
		}
		if !available {
			return errors.New("当前已是最新版")
		}
		stage, err = os.MkdirTemp(l.state(""), "stage-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(stage)
		if err = r.download(context.Background(), stage); err != nil {
			return fmt.Errorf("%w: %w", errDownload, err)
		}
		if err = l.prepare(stage); err != nil {
			return err
		}
	}
	if err = l.validate(stage, target); err != nil {
		return err
	}
	if notify != nil {
		if err = notify(); err != nil {
			return err
		}
	}
	err = l.swap(life, stage, target, status.Wanted)
	l.cleanup()
	return err
}
