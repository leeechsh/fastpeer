// Package control speaks the local FastP2P service protocol. The endpoint is
// provisioned by the service; there is deliberately no TCP fallback.
package control

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"time"
)

type TrafficBytes struct{ Tx, Rx uint64 }

// Traffic is optional for older daemons and non-mesh peers. Link still
// describes the native tunnel used by the manual latency probe.
type Traffic struct {
	NodeTransport                       string `json:"nodeTransport,omitempty"`
	SiteState                           string `json:"siteState,omitempty"`
	NodeState                           string `json:"nodeState,omitempty"`
	Preferred, LastTx, Previous, Reason string
	Switches, IdleMs                    uint64
	FallbackMs, ReturnMs                *uint64
	Site, Node, Direct, Relay           TrafficBytes
}

type Peer struct {
	DirectProtocol    string   `json:"directProtocol,omitempty"`
	NodeName          string   `json:"nodeName,omitempty"`
	SiteHost          string   `json:"siteHost,omitempty"`
	SiteRTTMs         uint64   `json:"siteRttMs,omitempty"`
	GatewayOnline     *bool    `json:"gatewayOnline,omitempty"` // nil for older cores or unknown presence
	Traffic           *Traffic `json:"traffic,omitempty"`
	Name, IP, Link    string
	RTTUs             int64 `json:"rttUs,omitempty"`
	Testing, TimedOut bool
}

// NodeProvider reports live sessions and process-wide forwarding totals.
type NodeProvider struct {
	Waiting, Paired, Packets, Bytes, Probes uint64
}

type Forward struct {
	Name     string `json:"name"`
	Bind     string `json:"bind"`
	Listen   int    `json:"listen"`
	Protocol string `json:"protocol"`
	Peer     string `json:"peer"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Via      string `json:"via"`
	State    string `json:"state,omitempty"`
}

type Status struct {
	MeshForward                          bool          `json:"meshForward,omitempty"`
	ForwardRevision                      string        `json:"forwardRevision,omitempty"`
	Forwards                             []Forward     `json:"forwards,omitempty"`
	Mode                                 string        `json:"mode,omitempty"`
	SocksPort                            int           `json:"socksPort,omitempty"`
	SocksListening                       bool          `json:"socksListening,omitempty"`
	NodeProvider                         *NodeProvider `json:"nodeProvider,omitempty"`
	LocalIP                              string        `json:"localIP,omitempty"`
	CanPing                              bool
	State, Host, Node, Error, ReleaseTag string
	Port                                 int
	Configured, Wanted                   bool
	SignedOut                            bool     // nothing to connect with yet; viewers see it too. Absent on older services
	Account                              *Account `json:"account,omitempty"`  // operators only
	ReadOnly                             bool     `json:"readOnly,omitempty"` // absent on older, operator-only services
	// Claimable: a Windows service with no owner yet. The first desktop
	// account to claim it may operate it from then on.
	Claimable bool `json:"claimable,omitempty"`
	Peers     []Peer
}

// Account is who signed this device in, and where.
type Account struct {
	Site     string `json:"site"`
	Provider string `json:"provider"`
	Label    string `json:"label"`
}
type Request struct {
	Action    string   `json:"action,omitempty"`
	Revision  string   `json:"revision,omitempty"`
	Index     int      `json:"index,omitempty"`
	Rule      *Forward `json:"rule,omitempty"`
	Mode      string   `json:"mode,omitempty"`
	SocksPort int      `json:"socksPort,omitempty"`
	Reconnect bool     `json:"reconnect,omitempty"`
	Peer      string   `json:"peer,omitempty"`
	All       bool     `json:"all,omitempty"`
	Op        string   `json:"op"`
	Host      string   `json:"host,omitempty"`
	Port      int      `json:"port,omitempty"`
	Token     string   `json:"token,omitempty"`
	Node      string   `json:"node,omitempty"`    // configure: the name an account login settled
	Account   *Account `json:"account,omitempty"` // configure: with Node
	Message   string   `json:"message,omitempty"` // loginSign
}
type Client struct {
	Path       string
	statusPath string // Windows machine service only, never a private override.
}

func Default() Client {
	p := os.Getenv("FASTP2P_UI_SOCKET")
	if p == "" {
		if runtime.GOOS == "windows" {
			dir := filepath.Join(os.Getenv("ProgramFiles"), "fastpeer")
			return Client{Path: filepath.Join(dir, "control.sock"), statusPath: filepath.Join(dir, "status.sock")}
		} else if runtime.GOOS == "darwin" {
			p = "/private/var/fastpeer/control.sock"
		} else {
			p = "/var/run/fastpeer-control.sock"
		}
	}
	return Client{Path: p}
}

func dialError(err error, platform string) error {
	// Winsock uses its own error range. Go's os.ErrPermission does not
	// include WSAEACCES (10013), nor is WSAECONNREFUSED a POSIX errno.
	const (
		wsaAccess  = syscall.Errno(10013)
		wsaRefused = syscall.Errno(10061)
	)
	switch {
	case platform == "windows" && (errors.Is(err, os.ErrPermission) || errors.Is(err, wsaAccess)):
		return errors.New("当前账户无权访问 control.sock，请确认后台支持只读查看，或检查 FastPeer Operators 组权限")
	case errors.Is(err, os.ErrPermission):
		return errors.New("没有本机控制接口的访问权限，请检查后台版本或重新登录以刷新用户组")
	case errors.Is(err, os.ErrNotExist):
		return errors.New("未找到本机控制接口，请检查后台服务是否启动并支持本地控制")
	case errors.Is(err, syscall.ECONNREFUSED) || (platform == "windows" && errors.Is(err, wsaRefused)):
		return errors.New("本机控制接口拒绝连接，请检查后台服务是否运行")
	}
	return errors.New("无法连接本机服务，请检查服务版本和运行状态")
}

func (c Client) stream(ctx context.Context, req Request, consume func(Status) bool) error {
	var dial net.Dialer
	conn, err := dial.DialContext(ctx, "unix", c.Path)
	view := false
	if err != nil && c.statusPath != "" && (req.Op == "status" || req.Op == "watch" || req.Op == "ping") {
		// Preserve the primary diagnostic for older services without status.sock.
		if viewer, fallbackErr := dial.DialContext(ctx, "unix", c.statusPath); fallbackErr == nil {
			conn, err, view = viewer, nil, true
			if req.Op == "ping" {
				req = Request{Op: "ping", Peer: req.Peer, All: req.All}
			} else {
				req = Request{Op: req.Op}
			}
		}
	}
	if err != nil {
		return dialError(err, runtime.GOOS)
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
	if err = json.NewEncoder(conn).Encode(req); err != nil {
		return errors.New("本机请求发送失败")
	}
	lines := bufio.NewScanner(conn)
	lines.Buffer(nil, 1<<20) // Full mesh snapshots may exceed the default 64 KiB.
	for lines.Scan() {
		var msg struct {
			OK     bool
			Error  string
			Status Status
		}
		if json.Unmarshal(lines.Bytes(), &msg) != nil {
			return errors.New("无法读取本机服务响应")
		}
		if !msg.OK {
			return errors.New(msg.Error)
		}
		if view || msg.Status.ReadOnly {
			msg.Status.Forwards, msg.Status.ForwardRevision, msg.Status.MeshForward = nil, "", false
			for i := range msg.Status.Peers {
				msg.Status.Peers[i].SiteHost = ""
				msg.Status.Peers[i].SiteRTTMs = 0
			}
			msg.Status.ReadOnly = true
			msg.Status.Host, msg.Status.Port, msg.Status.Configured, msg.Status.SocksPort = "", 0, false, 0
			msg.Status.Account = nil
		}
		if !consume(msg.Status) {
			return nil
		}
	}
	return errors.New("本机服务连接已关闭")
}

// claim asks a Windows service without an owner to make this account its
// owner. It only goes to the status socket, the one every account can open.
func (c Client) claim(ctx context.Context) error {
	if c.statusPath == "" {
		return errors.New("不支持")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return Client{Path: c.statusPath}.stream(ctx, Request{Op: "claim"}, func(Status) bool { return false })
}

func (c Client) Do(ctx context.Context, req Request) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return c.stream(ctx, req, func(Status) bool { return false })
}

// LoginSign has the service sign a login site message with the device key
// that the gateway checks. It goes only to the operator endpoint. A nil
// message returns the key alone.
func (c Client) LoginSign(ctx context.Context, message []byte) (key, signature string, err error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var dial net.Dialer
	conn, err := dial.DialContext(ctx, "unix", c.Path)
	if err != nil {
		return "", "", dialError(err, runtime.GOOS)
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
	if err = json.NewEncoder(conn).Encode(Request{Op: "loginSign", Message: string(message)}); err != nil {
		return "", "", errors.New("本机请求发送失败")
	}
	lines := bufio.NewScanner(conn)
	if !lines.Scan() {
		return "", "", errors.New("本机服务连接已关闭")
	}
	var msg struct {
		OK             bool
		Error          string
		Key, Signature string
	}
	switch {
	case json.Unmarshal(lines.Bytes(), &msg) != nil:
		return "", "", errors.New("无法读取本机服务响应")
	case !msg.OK && msg.Error == "不支持的本机命令":
		return "", "", errors.New("后台服务版本太旧，不支持账号登录，请先更新")
	case !msg.OK:
		return "", "", errors.New(msg.Error)
	case len(msg.Key) != 64 || (message != nil && len(msg.Signature) != 128):
		return "", "", errors.New("无法读取本机服务响应")
	}
	return msg.Key, msg.Signature, nil
}

// Get returns the current status once.
func (c Client) Get(ctx context.Context) (Status, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var got Status
	err := c.stream(ctx, Request{Op: "status"}, func(s Status) bool { got = s; return false })
	return got, err
}
func (c Client) Watch(ctx context.Context, update func(Status)) {
	delay := time.Second
	readOnly, claimed := false, false
	for ctx.Err() == nil {
		reconnect := false
		err := c.stream(ctx, Request{Op: "watch"}, func(s Status) bool {
			delay = time.Second
			readOnly = s.ReadOnly
			// Like Tailscale: the first desktop account to open FastPeer
			// becomes the owner, then reconnects with control rights. Try
			// once per run; a refusal leaves this account a viewer.
			if s.ReadOnly && s.Claimable && !claimed {
				claimed = true
				if c.claim(ctx) == nil {
					reconnect = true
					return false
				}
			}
			update(s)
			return true
		})
		if ctx.Err() != nil {
			return
		}
		if reconnect {
			continue
		}
		update(Status{State: "unavailable", Error: err.Error(), ReadOnly: readOnly})
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
		if delay < 8*time.Second {
			delay *= 2
		}
	}
}
