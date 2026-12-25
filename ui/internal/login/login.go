// Package login signs this device in to an account on the login site. The
// browser does the platform's sign-in; the site sends a one-time code back to a
// port on this computer, and the device trades the code for its gateway token
// with a signature of its own key. See cmd/fastp2p-login in the gateway.
package login

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// DefaultProvider is where FastPeer signs in unless told otherwise.
const DefaultProvider = "microsoft"

// Providers the site may offer, in the order people are shown them.
var Providers = []string{"microsoft", "google", "github"}

// ErrCancelled means the person declined on the site.
var ErrCancelled = errors.New("登录已取消")

var errTimeout = errors.New("登录超时，请重试")

// Signer signs a login message with the device key that the gateway checks.
// It returns that key and the signature, both in hex. A nil message only asks
// for the key.
type Signer func(ctx context.Context, message []byte) (key, signature string, err error)

type Options struct {
	Site     string // the site's address as it knows itself, e.g. https://login.example.com
	Provider string // one of Providers; empty lets the person choose on the site
	App      string // "fastpeer"
	Device   string // the computer's name as people see it
	Node     string // the name this device would like at the gateway
	Sign     Signer
	// Open shows the person the address, normally in the browser. An error
	// does not end the login: the address can still be opened by hand.
	Open func(address string) error
	// Paste reads the code that the site shows the person. Set it if the
	// browser is on another computer, which cannot reach a port of this one.
	Paste   func(ctx context.Context) (string, error)
	Timeout time.Duration // for the person to finish; 5 minutes if zero
	HTTP    *http.Client  // for the site's API; a short-lived default if nil
}

// Result is the device's credential at the gateway.
type Result struct {
	Space   string `json:"space"`
	App     string `json:"app"`
	Node    string `json:"node"` // may differ from the name asked for
	Token   string `json:"token"`
	Account struct {
		Provider string `json:"provider"`
		Label    string `json:"label"`
	} `json:"account"`
}

// Site checks a login site address and puts it the way the site signs it.
func Site(raw string) (string, error) {
	u, err := url.Parse(strings.TrimRight(strings.TrimSpace(raw), "/"))
	local := u != nil && (u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1")
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" ||
		!(u.Scheme == "https" || u.Scheme == "http" && local) {
		return "", errors.New("登录网站地址无效，需要 https://主机")
	}
	return u.String(), nil
}

// NodeName makes a gateway node name from a computer name: 8 to 31 letters,
// digits, '-' or '_'.
func NodeName(computer string) string {
	var b strings.Builder
	for _, r := range computer {
		switch {
		case r < utf8.RuneSelf && (unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' || r == '_'):
			b.WriteRune(r)
		case r == '.' || r == ' ':
			b.WriteByte('-')
		}
	}
	name := strings.Trim(b.String(), "-_")
	if len(name) > 31 {
		name = strings.TrimRight(name[:31], "-_")
	}
	switch {
	case name == "":
		return "fastpeer-device"
	case len(name) < 8:
		return name + "-fastpeer"
	}
	return name
}

// DeviceName keeps a computer name within what the site shows.
func DeviceName(computer string) string {
	name := strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return -1
	}, computer)
	name = strings.TrimSpace(name)
	if r := []rune(name); len(r) > 64 {
		name = strings.TrimSpace(string(r[:64]))
	}
	if name == "" {
		return "FastPeer"
	}
	return name
}

func random(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand does not fail on supported systems
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// Address is where the browser starts: straight at the provider's sign-in, or
// at the site's choice of providers. Port 0 has the site show the code.
func Address(o Options, port int, state, challenge string) string {
	path := "/login"
	if o.Provider != "" {
		path += "/" + url.PathEscape(o.Provider)
	}
	q := url.Values{"app": {o.App}, "port": {strconv.Itoa(port)}, "challenge": {challenge}, "state": {state}, "device": {o.Device}}
	return o.Site + path + "?" + q.Encode()
}

type reply struct {
	code string
	err  error
}

// Run signs the device in. It returns once the site has issued the token, the
// person cancelled, or the time ran out.
func Run(ctx context.Context, o Options) (Result, error) {
	site, err := Site(o.Site)
	if err != nil {
		return Result{}, err
	}
	o.Site = site
	if o.Provider != "" && !known(o.Provider) {
		return Result{}, fmt.Errorf("不支持的登录方式：%s", o.Provider)
	}
	if o.Sign == nil || o.App == "" {
		return Result{}, errors.New("登录参数不完整")
	}
	if o.Timeout == 0 {
		o.Timeout = 5 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()

	state, verifier := random(24), random(32)
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	if o.Paste != nil {
		if o.Open != nil {
			_ = o.Open(Address(o, 0, state, challenge))
		}
		code, err := o.Paste(ctx)
		if ctx.Err() != nil {
			return Result{}, errTimeout
		}
		if err != nil {
			return Result{}, err
		}
		return redeem(ctx, o, code, verifier)
	}

	// Only this computer can complete the login: the site always sends the
	// browser to 127.0.0.1.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return Result{}, errors.New("无法在本机等待登录结果")
	}
	defer ln.Close()

	got := make(chan reply, 1)
	srv := &http.Server{Handler: callback(state, got), ReadHeaderTimeout: 10 * time.Second}
	go srv.Serve(ln)
	defer func() {
		// Let the browser get its page before the port closes.
		stop, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		srv.Shutdown(stop)
	}()

	address := Address(o, ln.Addr().(*net.TCPAddr).Port, state, challenge)
	if o.Open != nil {
		_ = o.Open(address)
	}
	var r reply
	select {
	case r = <-got:
	case <-ctx.Done():
		return Result{}, errTimeout
	}
	if r.err != nil {
		return Result{}, r.err
	}
	return redeem(ctx, o, r.code, verifier)
}

func known(p string) bool {
	for _, k := range Providers {
		if p == k {
			return true
		}
	}
	return false
}

// callback takes the first answer that carries this login's state. Browsers
// may send it twice; later ones only see the page again.
func callback(state string, got chan<- reply) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /callback", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("state") != state {
			page(w, http.StatusBadRequest, "这个登录链接不属于本机正在进行的登录。")
			return
		}
		var a reply
		switch e := q.Get("error"); {
		case e == "access_denied":
			a.err = ErrCancelled
		case e != "":
			a.err = errors.New("登录网站返回错误：" + clip(e))
		case q.Get("code") == "":
			a.err = errors.New("登录网站没有返回授权码")
		default:
			a.code = q.Get("code")
		}
		if a.err != nil {
			page(w, http.StatusOK, "没有登录。可以关闭此页面，回到 FastPeer 重试。")
		} else {
			page(w, http.StatusOK, "登录完成。可以关闭此页面，回到 FastPeer。")
		}
		select {
		case got <- a:
		default:
		}
	})
	return mux
}

func page(w http.ResponseWriter, status int, text string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	fmt.Fprintf(w, `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>FastPeer</title>`+
		`<body style="font:16px system-ui,sans-serif;margin:3em auto;max-width:32em;padding:0 1em"><p>%s</p>`, html.EscapeString(text))
}

func clip(s string) string {
	if r := []rune(s); len(r) > 80 {
		return string(r[:80])
	}
	return s
}

// TokenMessage is what the device signs; it must match the site's.
func TokenMessage(site, code, key, node, name string) []byte {
	return []byte("FastP2P login v1\n" + site + "\n" + code + "\n" + key + "\n" + node + "\n" + name)
}

var reasons = map[string]string{
	"invalid_grant":    "授权码已失效，请重新登录",
	"invalid_request":  "登录网站拒绝了请求，请更新 FastPeer 后重试",
	"signed_out":       "账号已退出登录，请重新登录",
	"too_many_devices": "这个账号的设备已达上限，请先在其他设备上退出登录",
	"account_off":      "这个账号已被停用",
	"wrong_time":       "本机时间不准，请校准后重试",
	"slow_down":        "请求太频繁，请稍后重试",
	"server_error":     "登录网站出错，请稍后重试",
}

func redeem(ctx context.Context, o Options, code, verifier string) (Result, error) {
	// The site keeps the code for a minute only.
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	// Ask for the key first: it is part of what gets signed.
	key, _, err := o.Sign(ctx, nil)
	if err != nil {
		return Result{}, err
	}
	signer, sig, err := o.Sign(ctx, TokenMessage(o.Site, code, key, o.Node, o.Device))
	if err != nil {
		return Result{}, err
	}
	if signer != key {
		return Result{}, errors.New("本机设备密钥在登录过程中变了，请重试")
	}
	var out Result
	err = post(ctx, o.HTTP, o.Site+"/api/token", map[string]string{
		"code": code, "verifier": verifier, "key": key, "node": o.Node, "name": o.Device, "signature": sig,
	}, &out)
	if err != nil {
		return Result{}, err
	}
	if !validToken(out.Token) || !ValidNode(out.Node) || out.App != o.App {
		return Result{}, errors.New("无法读取登录网站的响应")
	}
	return out, nil
}

// refusal is an error the site named.
type refusal struct {
	Reason string `json:"error"`
	Time   int64  `json:"time"` // the site's clock, with wrong_time
	status int
}

func (r *refusal) Error() string {
	if why, ok := reasons[r.Reason]; ok {
		return why
	}
	return fmt.Sprintf("登录网站拒绝了请求（HTTP %d）", r.status)
}

func post(ctx context.Context, client *http.Client, address string, body, out any) error {
	data, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, address, bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return errors.New("无法连接登录网站")
	}
	defer resp.Body.Close()
	data, _ = io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode != http.StatusOK {
		r := &refusal{status: resp.StatusCode}
		_ = json.Unmarshal(data, r)
		return r
	}
	if json.Unmarshal(data, out) != nil {
		return errors.New("无法读取登录网站的响应")
	}
	return nil
}

// LogoutMessage is what the device signs to leave; it must match the site's.
func LogoutMessage(site, key string, at int64) []byte {
	return []byte("FastP2P logout v1\n" + site + "\n" + key + "\n" + strconv.FormatInt(at, 10))
}

// Out signs the device out. The site then takes its token back at the gateway.
func Out(ctx context.Context, site string, sign Signer, client *http.Client) error {
	site, err := Site(site)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	key, _, err := sign(ctx, nil)
	if err != nil {
		return err
	}
	at := time.Now().Unix()
	for retry := true; ; retry = false {
		_, sig, err := sign(ctx, LogoutMessage(site, key, at))
		if err != nil {
			return err
		}
		err = post(ctx, client, site+"/api/logout", map[string]any{"key": key, "time": at, "signature": sig}, &struct{}{})
		var no *refusal
		if retry && errors.As(err, &no) && no.Reason == "wrong_time" && no.Time > 0 {
			at = no.Time // this computer's clock is off
			continue
		}
		return err
	}
}

// ValidCode tells a code of the site from what people paste by mistake.
func ValidCode(code string) bool {
	return len(code) == 43 && strings.Trim(code, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-") == ""
}

// ValidNode is the gateway's rule for node names.
func ValidNode(n string) bool {
	return len(n) >= 8 && len(n) <= 31 && strings.Trim(n, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-") == ""
}

func validToken(t string) bool {
	return len(t) == 16 && t[0] != '0' && strings.Trim(t, "0123456789") == ""
}
