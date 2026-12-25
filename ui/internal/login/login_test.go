package login

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
)

// site plays the login site's side of the contract in cmd/fastp2p-login.
type site struct {
	t        *testing.T
	srv      *httptest.Server
	provider string
	deny     bool
	refuse   string // error for /api/token
	node     string // what the site hands back
	codes    map[string]string
	key      string // device key it saw
}

var challengeRule = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

func newSite(t *testing.T) *site {
	s := &site{t: t, codes: map[string]string{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /login/{provider}", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		s.provider = r.PathValue("provider")
		if q.Get("app") != "fastpeer" || !challengeRule.MatchString(q.Get("challenge")) || q.Get("device") == "" || len(q.Get("state")) < 16 {
			http.Error(w, "bad link", 400)
			return
		}
		back := url.Values{"state": {q.Get("state")}}
		if s.deny {
			back.Set("error", "access_denied")
		} else {
			code := base64.RawURLEncoding.EncodeToString([]byte(q.Get("state")))
			s.codes[code] = q.Get("challenge")
			back.Set("code", code)
		}
		http.Redirect(w, r, "http://127.0.0.1:"+q.Get("port")+"/callback?"+back.Encode(), http.StatusSeeOther)
	})
	mux.HandleFunc("POST /api/token", func(w http.ResponseWriter, r *http.Request) {
		var q struct{ Code, Verifier, Key, Node, Name, Signature string }
		if r.Header.Get("Content-Type") != "application/json" || json.NewDecoder(r.Body).Decode(&q) != nil {
			http.Error(w, `{"error":"invalid_request"}`, 400)
			return
		}
		k, _ := hex.DecodeString(q.Key)
		sig, _ := hex.DecodeString(q.Signature)
		if len(k) != ed25519.PublicKeySize || !ed25519.Verify(k, TokenMessage(s.srv.URL, q.Code, q.Key, q.Node, q.Name), sig) {
			w.WriteHeader(400)
			w.Write([]byte(`{"error":"invalid_request"}`))
			return
		}
		sum := sha256.Sum256([]byte(q.Verifier))
		if c, ok := s.codes[q.Code]; !ok || c != base64.RawURLEncoding.EncodeToString(sum[:]) {
			w.WriteHeader(400)
			w.Write([]byte(`{"error":"invalid_grant"}`))
			return
		}
		delete(s.codes, q.Code)
		if s.refuse != "" {
			w.WriteHeader(403)
			json.NewEncoder(w).Encode(map[string]string{"error": s.refuse})
			return
		}
		s.key = q.Key
		node := q.Node
		if s.node != "" {
			node = s.node
		}
		json.NewEncoder(w).Encode(map[string]any{"space": "0123456789abcdef", "app": "fastpeer", "node": node,
			"token": "4815162342108000", "account": map[string]string{"provider": "microsoft", "label": "Ada"}})
	})
	s.srv = httptest.NewServer(mux)
	t.Cleanup(s.srv.Close)
	return s
}

// device signs as the service would.
func device(t *testing.T) (Signer, string, *int) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, signed := hex.EncodeToString(pub), 0
	return func(_ context.Context, m []byte) (string, string, error) {
		if m == nil {
			return key, "", nil
		}
		if !strings.HasPrefix(string(m), "FastP2P login v1\n") {
			return "", "", errors.New("refused")
		}
		signed++
		return key, hex.EncodeToString(ed25519.Sign(priv, m)), nil
	}, key, &signed
}

// browser follows the site's redirect back to this computer.
func browser(t *testing.T) (func(string) error, *string) {
	var seen string
	return func(address string) error {
		seen = address
		go func() {
			resp, err := http.Get(address)
			if err != nil {
				t.Error(err)
				return
			}
			resp.Body.Close()
		}()
		return nil
	}, &seen
}

func options(s *site, sign Signer, open func(string) error) Options {
	return Options{Site: s.srv.URL + "/", Provider: DefaultProvider, App: "fastpeer", Device: "Ada's MacBook",
		Node: "adas-macbook", Sign: sign, Open: open, Timeout: 10 * time.Second}
}

func TestMicrosoftByDefault(t *testing.T) {
	s := newSite(t)
	sign, key, signed := device(t)
	open, seen := browser(t)
	res, err := Run(context.Background(), options(s, sign, open))
	if err != nil {
		t.Fatal(err)
	}
	if s.provider != "microsoft" || !strings.HasPrefix(*seen, s.srv.URL+"/login/microsoft?") {
		t.Fatalf("not sent to Microsoft: %s", *seen)
	}
	if res.Token != "4815162342108000" || res.Node != "adas-macbook" || res.App != "fastpeer" || res.Account.Label != "Ada" {
		t.Fatalf("result %+v", res)
	}
	if s.key != key || *signed != 1 {
		t.Fatal("the site did not get the device key, signed once")
	}
}

func TestSiteChooses(t *testing.T) {
	s := newSite(t)
	o := options(s, nil, nil)
	o.Site, o.Provider = s.srv.URL, ""
	if a := Address(o, 4000, "s", "c"); !strings.HasPrefix(a, s.srv.URL+"/"+"login?") {
		t.Fatal(a)
	}
	o.Provider = "elsewhere"
	if _, err := Run(context.Background(), o); err == nil {
		t.Fatal("unknown provider accepted")
	}
}

func TestRenamedNode(t *testing.T) {
	s := newSite(t)
	s.node = "adas-macbook-2"
	sign, _, _ := device(t)
	open, _ := browser(t)
	res, err := Run(context.Background(), options(s, sign, open))
	if err != nil || res.Node != "adas-macbook-2" {
		t.Fatal(res, err)
	}
}

func TestCancelled(t *testing.T) {
	s := newSite(t)
	s.deny = true
	sign, _, signed := device(t)
	open, _ := browser(t)
	if _, err := Run(context.Background(), options(s, sign, open)); !errors.Is(err, ErrCancelled) || *signed != 0 {
		t.Fatal(err)
	}
}

func TestRefused(t *testing.T) {
	s := newSite(t)
	s.refuse = "too_many_devices"
	sign, _, _ := device(t)
	open, _ := browser(t)
	if _, err := Run(context.Background(), options(s, sign, open)); err == nil || !strings.Contains(err.Error(), "上限") {
		t.Fatal(err)
	}
}

// Another page cannot finish the login: it does not know the state.
func TestForeignCallback(t *testing.T) {
	s := newSite(t)
	sign, _, _ := device(t)
	done := make(chan error, 1)
	o := options(s, sign, func(address string) error {
		u, _ := url.Parse(address)
		port := u.Query().Get("port")
		go func() {
			resp, err := http.Get("http://127.0.0.1:" + port + "/callback?state=someone-elses-state&code=x")
			if err == nil {
				resp.Body.Close()
				if resp.StatusCode != 400 {
					t.Error("foreign state accepted")
				}
			}
			resp, err = http.Get(address)
			if err == nil {
				resp.Body.Close()
				// The browser may go back a second time. The login may be over by
				// then, and the port closed.
				if again, e := http.Get(address); e == nil {
					again.Body.Close()
				}
			}
			done <- err
		}()
		return nil
	})
	if _, err := Run(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestTimeout(t *testing.T) {
	s := newSite(t)
	sign, _, _ := device(t)
	o := options(s, sign, func(string) error { return errors.New("no browser") })
	o.Timeout = 200 * time.Millisecond
	if _, err := Run(context.Background(), o); err == nil || !strings.Contains(err.Error(), "超时") {
		t.Fatal(err)
	}
}

func TestSiteAddress(t *testing.T) {
	for in, want := range map[string]string{
		"https://login.example.com/":  "https://login.example.com",
		" https://login.example.com ": "https://login.example.com",
		"http://localhost:8788":       "http://localhost:8788",
		"http://login.example.com":    "",
		"https://login.example.com/x": "",
		"https://u@login.example.com": "",
		"login.example.com":           "",
	} {
		got, err := Site(in)
		if got != want || (err == nil) != (want != "") {
			t.Errorf("Site(%q) = %q, %v", in, got, err)
		}
	}
}

func TestNames(t *testing.T) {
	for in, want := range map[string]string{
		"Ada's MacBook Pro.local": "Adas-MacBook-Pro-local",
		"pc":                      "pc-fastpeer",
		"电脑":                      "fastpeer-device",
		"pc.lan":                  "pc-lan-fastpeer",
		"a-very-long-host-name-that-goes-on-and-on": "a-very-long-host-name-that-goes",
	} {
		if got := NodeName(in); got != want || !ValidNode(got) {
			t.Errorf("NodeName(%q) = %q", in, got)
		}
	}
	if DeviceName(" \t") != "FastPeer" || DeviceName("Ada\u202eMac") != "AdaMac" {
		t.Error("DeviceName")
	}
}
