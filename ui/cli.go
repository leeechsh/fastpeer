package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/leeechsh/fastpeer/ui/internal/control"
	"github.com/leeechsh/fastpeer/ui/internal/login"
	"github.com/leeechsh/fastpeer/ui/internal/userdaemon"
	"golang.org/x/term"
)

var cliCommands = [][2]string{
	{"--version", "显示 FastPeer 版本"},
	{"start | stop | restart", "启动、停止或重启后台进程，保留配置和连接意愿"},
	{"logs [-f]", "查看最近的后台日志，-f 持续跟踪"},
	{"status", "查看后台服务状态"},
	{"forward [list | add | edit | enable | disable | delete]", "管理本机端口转发，运行 forward --help 查看参数"},
	{"ping <节点名 | 组网 IP | --all>", "测试单个或全部直连节点的隧道延迟"},
	{"update [--check | [--rollback] [--yes]]", "检查或更新核心和界面，或恢复上一版"},
	{"login [--provider microsoft | google | github | choose] [--site 网址] [--server 主机[:端口]] [--code] [--no-browser]", "用 Microsoft 账号登录（默认）并连接。没有桌面或通过 SSH 使用时，在其他设备上打开显示的网址，再把网页给出的代码粘贴回来，--code 强制使用这种方式。--provider choose 在网站上选择平台；--no-browser 只显示网址，由你在本机的浏览器中打开"},
	{"logout", "退出账号，本机离开账号下的设备网络，配置的端口转发保留"},
	{"configure --server 主机[:端口] [--token-stdin]", "设置自建网关和 Token（内置网关用 login 登录账号）。默认端口 27183；Token 从标准输入读取，或在终端中输入（不回显）；同一服务器可留空，沿用已保存的 Token"},
	{"mode [tun | no-tun [--port 1080]] [--reconnect]", "查看或切换接入模式。在线切换需附加 --reconnect，现有连接会中断。无 TUN 开启本机免密 SOCKS5，响应 Mesh Ping 并按网关授权接收入站连接"},
	{"connect [--wait 秒]", "连接并等待登录网关，默认最多 30 秒"},
	{"disconnect", "断开，后台服务继续运行"},
}

func cliUsage() string {
	var b strings.Builder
	b.WriteString("用法：\n")
	if runtime.GOOS == "linux" {
		b.WriteString("  fastpeer\n      打开终端界面\n")
	}
	for _, c := range cliCommands {
		b.WriteString("  " + cliName() + " " + c[0] + "\n      " + c[1] + "\n")
	}
	return b.String()
}

// runCLI handles the non-interactive commands. It reports whether args named one.
func runCLI(args []string, stdin io.Reader, stdout, stderr io.Writer) (bool, int) {
	if len(args) == 0 {
		return false, 0
	}
	c := control.Default()
	ctx := context.Background()
	fail := func(err error) (bool, int) {
		fmt.Fprintln(stderr, "FastPeer:", err)
		return true, 1
	}
	switch args[0] {
	case "--version", "version":
		fmt.Fprintln(stdout, productLabel)
		return true, 0
	case "help", "-h", "--help":
		fmt.Fprint(stdout, cliUsage())
		return true, 0
	case "update":
		return true, updateCLI(args[1:], stdin, stdout, stderr)
	case "ping":
		if len(args) != 2 || args[1] == "" {
			fmt.Fprintln(stderr, "用法："+cliName()+" ping <节点名 | 组网 IP | --all>")
			return true, 2
		}
		target := args[1]
		if target == "--all" {
			target = ""
		}
		results, err := pingPeers(ctx, c, target)
		if err != nil {
			return fail(err)
		}
		code := 0
		for _, p := range results {
			fmt.Fprintln(stdout, linkText(p))
			if p.TimedOut {
				code = 1
			}
		}
		return true, code
	case "start", "stop", "restart":
		if len(args) != 1 {
			return true, 2
		}
		if err := changeService(ctx, args[0]); err != nil {
			return fail(err)
		}
		fmt.Fprintln(stdout, map[string]string{"start": "后台已启动", "stop": "后台已停止", "restart": "后台已重启"}[args[0]])
		return true, 0
	case "logs":
		if len(args) > 2 || (len(args) == 2 && args[1] != "-f") {
			return true, 2
		}
		if err := showLogs(ctx, stdout, len(args) == 2); err != nil {
			return fail(err)
		}
		return true, 0
	case "status":
		if userdaemon.Dir() != "" && userdaemon.Stopped() {
			fmt.Fprintln(stdout, "用户后台已停止，运行 fastpeer start 启动")
			return true, 0
		}
		s, err := c.Get(ctx)
		if err != nil {
			return fail(err)
		}
		printStatus(stdout, s)
		return true, 0
	case "mode":
		return modeCLI(ctx, c, args[1:], stdout, stderr)
	case "forward":
		return true, forwardCLI(ctx, c, args[1:], stdout, stderr)
	case "configure":
		f := flag.NewFlagSet("configure", flag.ContinueOnError)
		f.SetOutput(stderr)
		server := f.String("server", "", "gateway host[:port]")
		fromStdin := f.Bool("token-stdin", false, "read the token from standard input")
		if f.Parse(args[1:]) != nil || f.NArg() != 0 {
			return true, 2
		}
		host, port, err := splitServer(*server)
		if err != nil {
			return fail(err)
		}
		if builtinGateway(host, port) {
			return fail(fmt.Errorf("%s：运行 %s 用 Microsoft 账号登录", accountOnly, loginCommand()))
		}
		// Do not even prompt for a secret when the caller is a viewer.
		s, err := c.Get(ctx)
		if err != nil {
			return fail(err)
		}
		if s.ReadOnly {
			return fail(errors.New(readOnlyNotice))
		}
		token, err := readToken(stdin, stderr, *fromStdin)
		if err != nil {
			return fail(err)
		}
		if err := c.Do(ctx, control.Request{Op: "configure", Host: host, Port: port, Token: token}); err != nil {
			return fail(err)
		}
		fmt.Fprintf(stdout, "已保存：%s。运行 %s connect 连接。\n", net.JoinHostPort(host, strconv.Itoa(port)), cliName())
		return true, 0
	case "connect":
		f := flag.NewFlagSet("connect", flag.ContinueOnError)
		f.SetOutput(stderr)
		wait := f.Int("wait", 30, "seconds to wait for the gateway login")
		if f.Parse(args[1:]) != nil || f.NArg() != 0 {
			return true, 2
		}
		if err := c.Do(ctx, control.Request{Op: "connect"}); err != nil {
			return fail(err)
		}
		s, err := waitFor(ctx, c, time.Duration(*wait)*time.Second, func(s control.Status) bool {
			return s.State == "online" || s.State == "failed" || (s.Error != "" && s.State != "connecting")
		})
		if err != nil {
			return fail(err)
		}
		printStatus(stdout, s)
		if s.State != "online" {
			fmt.Fprintf(stderr, "FastPeer: 还没有登录网关，后台会继续重试。用 %s status 查看\n", cliName())
			return true, 1
		}
		return true, 0
	case "login":
		return true, loginCLI(ctx, c, args[1:], stdin, stdout, stderr)
	case "logout":
		if len(args) != 1 {
			return true, 2
		}
		if err := signOut(ctx, c); err != nil {
			return fail(err)
		}
		fmt.Fprintln(stdout, "已退出账号，连接已断开")
		return true, 0
	case "disconnect":
		if err := c.Do(ctx, control.Request{Op: "disconnect"}); err != nil {
			return fail(err)
		}
		fmt.Fprintln(stdout, "已断开，后台服务继续运行")
		return true, 0
	}
	fmt.Fprint(stderr, cliUsage())
	return true, 2
}

// cliName is how users start this program from a shell.
func cliName() string {
	if runtime.GOOS == "darwin" {
		return "/Applications/FastPeer.app/Contents/MacOS/fastpeer"
	}
	return "fastpeer"
}

// loginCommand is what to type here to sign in. Only the machine service of
// Linux wants root for it.
func loginCommand() string {
	if runtime.GOOS == "linux" && userdaemon.Dir() == "" && os.Geteuid() != 0 {
		return "sudo " + cliName() + " login"
	}
	return cliName() + " login"
}

// cliCommand reports whether arg names one of the commands above. Finder may
// pass other arguments when it opens the app.
func cliCommand(arg string) bool {
	switch arg {
	case "version", "--version", "help", "-h", "--help", "update", "start", "stop", "restart", "logs", "status", "ping", "mode", "forward", "login", "logout", "configure", "connect", "disconnect":
		return true
	}
	return false
}

// Replaced in tests.
var openBrowser = login.Browser

func loginCLI(ctx context.Context, c control.Client, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	f := flag.NewFlagSet("login", flag.ContinueOnError)
	f.SetOutput(stderr)
	provider := f.String("provider", login.DefaultProvider, "microsoft, google, github, or choose on the site")
	site := f.String("site", loginSite(), "address of the login site")
	server := f.String("server", "", "gateway of the account service (default: the one of the built-in site, else the site's host, port 27183)")
	noBrowser := f.Bool("no-browser", false, "only print the address, to open on this computer")
	code := f.Bool("code", needsCode(), "sign in on another device and paste the code it shows")
	wait := f.Int("wait", 30, "seconds to wait for the gateway login")
	if f.Parse(args) != nil || f.NArg() != 0 {
		return 2
	}
	if *provider == "choose" {
		*provider = ""
	}
	q := loginRequest{provider: *provider, site: *site, gateway: *server}
	byCode := *code && !*noBrowser
	if byCode {
		q.paste = pasteCode(stdin, stderr)
	}
	q.open = func(address string) error {
		if byCode {
			showAddress(stderr, address)
			return nil
		}
		fmt.Fprintln(stderr, "在浏览器中完成登录：")
		fmt.Fprintln(stderr, address)
		if *noBrowser {
			return nil
		}
		return openBrowser(address)
	}
	res, err := signIn(ctx, c, q)
	if err != nil {
		fmt.Fprintln(stderr, "FastPeer:", err)
		return 1
	}
	who := accountName(control.Account{Provider: res.Account.Provider, Label: res.Account.Label})
	fmt.Fprintf(stdout, "已登录 %s，本机节点名 %s\n", who, res.Node)
	s, err := waitFor(ctx, c, time.Duration(*wait)*time.Second, func(s control.Status) bool {
		return s.State == "online" || s.State == "failed" || (s.Error != "" && s.State != "connecting")
	})
	if err != nil {
		fmt.Fprintln(stderr, "FastPeer:", err)
		return 1
	}
	printStatus(stdout, s)
	if s.State != "online" {
		fmt.Fprintf(stderr, "FastPeer: 还没有登录网关，后台会继续重试。用 %s status 查看\n", cliName())
		return 1
	}
	return 0
}

func splitServer(v string) (string, int, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return "", 0, errors.New("请用 --server 指定网关，例如 vpn.example.com 或 vpn.example.com:27183")
	}
	host, port := v, 27183
	if h, p, err := net.SplitHostPort(v); err == nil {
		n, e := strconv.Atoi(p)
		if e != nil || n < 1 || n > 65535 {
			return "", 0, errors.New("端口无效")
		}
		host, port = h, n
	} else if strings.Count(v, ":") > 1 && !strings.HasPrefix(v, "[") {
		host = v // a bare IPv6 address
	}
	host = strings.Trim(host, "[]")
	if host == "" {
		return "", 0, errors.New("网关主机无效")
	}
	return host, port, nil
}

func readToken(stdin io.Reader, stderr io.Writer, fromStdin bool) (string, error) {
	var token string
	if f, ok := stdin.(*os.File); !fromStdin && ok && term.IsTerminal(int(f.Fd())) {
		fmt.Fprint(stderr, "Token（16 位数字，同一服务器可留空）：")
		b, err := term.ReadPassword(int(f.Fd()))
		fmt.Fprintln(stderr)
		if err != nil {
			return "", errors.New("无法读取 Token")
		}
		token = string(b)
	} else if fromStdin {
		line, err := bufio.NewReader(io.LimitReader(stdin, 64)).ReadString('\n')
		if err != nil && err != io.EOF {
			return "", errors.New("无法读取 Token")
		}
		token = line
	}
	token = strings.TrimSpace(token)
	if token != "" && (len(token) != 16 || token[0] == '0' || strings.Trim(token, "0123456789") != "") {
		return "", errors.New("Token 需要 16 位十进制数字，首位不能为零")
	}
	return token, nil
}

func waitFor(ctx context.Context, c control.Client, limit time.Duration, done func(control.Status) bool) (control.Status, error) {
	deadline := time.Now().Add(limit)
	for {
		s, err := c.Get(ctx)
		if err != nil {
			return s, err
		}
		if done(s) || !time.Now().Before(deadline) {
			return s, nil
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func printStatus(w io.Writer, s control.Status) {
	fmt.Fprintln(w, "状态："+stateText(s, inspect()))
	if hasModes(s) {
		fmt.Fprintln(w, modeText(s))
	}
	if s.LocalIP != "" {
		fmt.Fprintln(w, localIPText(s))
	}
	if s.ReadOnly {
		fmt.Fprintln(w, readOnlyNotice)
	} else if s.Host != "" {
		fmt.Fprintln(w, "网关："+net.JoinHostPort(s.Host, strconv.Itoa(s.Port)))
	}
	if !s.ReadOnly && s.Account != nil {
		fmt.Fprintln(w, "账号："+accountName(*s.Account))
	}
	if !s.ReadOnly && s.State != "unavailable" && !s.Configured {
		fmt.Fprintf(w, "配置：尚未登录，运行 %s，用 Microsoft 账号登录。自建网关用 configure --server 主机[:端口]\n", loginCommand())
	} else if s.ReadOnly && s.SignedOut {
		fmt.Fprintf(w, "运行 %s，用 Microsoft 账号登录\n", loginCommand())
	}
	if s.Error != "" {
		fmt.Fprintln(w, "错误："+s.Error)
	}
	for _, p := range s.Peers {
		fmt.Fprintln(w, "节点："+linkText(p))
		if text := trafficDetails(p); text != "" {
			fmt.Fprintln(w, "  "+strings.ReplaceAll(text, "\n", "\n  "))
		}
	}
}
