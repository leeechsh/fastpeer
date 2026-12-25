package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/leeechsh/fastpeer/ui/internal/control"
	"github.com/leeechsh/fastpeer/ui/internal/login"
)

// The account service: the login site, and the gateway that takes the tokens
// it issues. The site is a test deployment; it has to change to the public
// domain before release. Its gateway is the built-in one, whose certificate
// authority the core already trusts.
const (
	defaultLoginSite    = "https://fastremote.cslee.cc"
	defaultLoginGateway = "fastpeer.cslee.cc:27183"
)

func loginSite() string {
	if v := os.Getenv("FASTPEER_LOGIN_URL"); v != "" {
		return v
	}
	return defaultLoginSite
}

// loginGateway is on the site's own host for a site that somebody else runs.
func loginGateway(site, override string) (string, int, error) {
	if override == "" {
		override = os.Getenv("FASTPEER_LOGIN_GATEWAY")
	}
	if override == "" && site == defaultLoginSite {
		override = defaultLoginGateway
	}
	if override != "" {
		return splitServer(override)
	}
	u, err := url.Parse(site)
	if err != nil || u.Hostname() == "" {
		return "", 0, errors.New("登录网站地址无效")
	}
	return u.Hostname(), 27183, nil
}

// needsCode is true where a browser started here would not come up in front of
// the person, or could not reach this program: no desktop, a remote shell, or
// root on Linux, which must not run a browser.
var needsCode = func() bool { // replaced in tests
	return codeNeeded(runtime.GOOS, os.Geteuid(), os.Getenv)
}

func codeNeeded(system string, uid int, env func(string) string) bool {
	if env("SSH_CONNECTION") != "" || env("SSH_TTY") != "" {
		return true
	}
	return system == "linux" && (uid == 0 || env("DISPLAY") == "" && env("WAYLAND_DISPLAY") == "")
}

// pasteCode asks for the code in the terminal until it gets a whole one.
func pasteCode(stdin io.Reader, stderr io.Writer) func(context.Context) (string, error) {
	return func(ctx context.Context) (string, error) {
		type answer struct {
			code string
			err  error
		}
		got := make(chan answer, 1)
		go func() { // a read of the terminal cannot be interrupted
			in := bufio.NewReader(io.LimitReader(stdin, 64<<10))
			for {
				fmt.Fprint(stderr, "粘贴网页上的代码，按回车：")
				line, err := in.ReadString('\n')
				if code := strings.TrimSpace(line); login.ValidCode(code) {
					got <- answer{code: code}
					return
				}
				if err != nil {
					fmt.Fprintln(stderr)
					got <- answer{err: errors.New("没有读到代码，登录已取消")}
					return
				}
				fmt.Fprintln(stderr, "代码不完整，请复制网页上的整段代码。")
			}
		}()
		select {
		case a := <-got:
			return a.code, a.err
		case <-ctx.Done():
			fmt.Fprintln(stderr)
			return "", ctx.Err()
		}
	}
}

// terminalLogin signs in with the code of another device and returns the line
// to show in the interface.
func terminalLogin(provider string) string {
	fmt.Fprint(os.Stderr, "\n登录 FastPeer（按 Ctrl+C 取消）\n\n")
	res, err := signIn(context.Background(), control.Default(), loginRequest{provider: provider, site: loginSite(),
		paste: pasteCode(os.Stdin, os.Stderr), open: func(address string) error {
			showAddress(os.Stderr, address)
			return nil
		}})
	if err != nil {
		return err.Error()
	}
	return signedInText(res)
}

func showAddress(w io.Writer, address string) {
	fmt.Fprintln(w, "在手机或其他电脑的浏览器中打开这个网址并登录：")
	fmt.Fprintln(w, address)
}

func signedInText(r login.Result) string {
	if r.Account.Label != "" {
		return "已登录 " + r.Account.Label + "，正在连接"
	}
	return "已登录，正在连接"
}

// For files where login names something else.
const defaultProvider = login.DefaultProvider

type loginRequest struct {
	provider, site, gateway string
	open                    func(string) error
	paste                   func(context.Context) (string, error) // see login.Options
}

// signIn signs this device in with the browser, then points the service at the
// account gateway with the token it got, and connects.
func signIn(ctx context.Context, c control.Client, q loginRequest) (login.Result, error) {
	site, err := login.Site(q.site)
	if err != nil {
		return login.Result{}, err
	}
	host, port, err := loginGateway(site, q.gateway)
	if err != nil {
		return login.Result{}, err
	}
	s, err := c.Get(ctx)
	if err != nil {
		return login.Result{}, err
	}
	if s.ReadOnly {
		return login.Result{}, errors.New("只读模式，当前账户不能登录")
	}
	computer, _ := os.Hostname()
	node := s.Node
	if !login.ValidNode(node) {
		node = login.NodeName(computer)
	}
	res, err := login.Run(ctx, login.Options{
		Site: site, Provider: q.provider, App: "fastpeer",
		Device: login.DeviceName(computer), Node: node,
		Sign: c.LoginSign, Open: q.open, Paste: q.paste,
	})
	if err != nil {
		return login.Result{}, err
	}
	err = whileDisconnected(ctx, c, control.Request{Op: "configure", Host: host, Port: port, Token: res.Token, Node: res.Node,
		Account: &control.Account{Site: site, Provider: res.Account.Provider, Label: res.Account.Label}})
	if err != nil {
		return res, err
	}
	return res, c.Do(ctx, control.Request{Op: "connect"})
}

// signOut takes this device out of its account. The site comes first: if it
// cannot be reached, the device stays signed in and connected, instead of
// being left in the account with nobody to remove it.
func signOut(ctx context.Context, c control.Client) error {
	s, err := c.Get(ctx)
	switch {
	case err != nil:
		return err
	case s.ReadOnly:
		return errors.New("只读模式，当前账户不能退出登录")
	case s.Account == nil:
		return errors.New("本机没有登录账号")
	}
	if err := login.Out(ctx, s.Account.Site, c.LoginSign, nil); err != nil {
		return fmt.Errorf("没有退出登录：%w", err)
	}
	return whileDisconnected(ctx, c, control.Request{Op: "signOut"})
}

// whileDisconnected makes a change that the service only takes while it is
// disconnected. If the change fails, the old connection comes back.
func whileDisconnected(ctx context.Context, c control.Client, req control.Request) error {
	s, err := c.Get(ctx)
	if err != nil {
		return err
	}
	if s.Wanted {
		if err := c.Do(ctx, control.Request{Op: "disconnect"}); err != nil {
			return err
		}
	}
	deadline := time.Now().Add(15 * time.Second)
	for {
		err = c.Do(ctx, req)
		if err == nil {
			return nil
		}
		if err.Error() != "请先断开连接，再修改配置" || time.Now().After(deadline) || ctx.Err() != nil {
			break
		}
		select {
		case <-ctx.Done():
		case <-time.After(300 * time.Millisecond):
		}
	}
	if s.Wanted {
		// Also when ctx has ended, or this computer would stay offline.
		_ = c.Do(context.WithoutCancel(ctx), control.Request{Op: "connect"})
	}
	return err
}

func accountName(a control.Account) string {
	name := providerLabels[a.Provider]
	switch {
	case a.Label == "":
		return name
	case name == "":
		return a.Label
	}
	return a.Label + "（" + name + "）"
}

// accountNote warns those who joined another network with a token that signing
// in takes this computer out of it. The gateway may well be the same.
func accountNote(s control.Status) string {
	if s.Account != nil {
		return "已登录 " + accountName(*s.Account) + "。同一账号下的 FastPeer 设备会自动组网。"
	}
	const plain = "登录后，本机加入你账号下的设备网络，不需要 Token。"
	if s.SignedOut {
		return "本机尚未登录，没有连接网关。" + plain
	}
	if !s.Configured {
		return plain
	}
	return plain + "本机现在用 Token 加入了其他网络，登录后会离开那个网络。"
}

var providerLabels = map[string]string{"microsoft": "Microsoft", "google": "Google", "github": "GitHub"}
