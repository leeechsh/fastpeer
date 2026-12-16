//go:build linux || darwin

package userdaemon

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func temporary(t *testing.T) {
	t.Helper()
	old := dir
	dir = t.TempDir()
	t.Cleanup(func() { dir = old })
}

func TestLifecycleLocksAndSettings(t *testing.T) {
	temporary(t)
	if err := Exclusive(func() error {
		if Exclusive(func() error { return nil }) == nil {
			t.Fatal("concurrent update took lock")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	runningLock, err := lock("daemon.lock")
	if err != nil {
		t.Fatal(err)
	}
	if Stopped() || Setup("no-tun", true) == nil {
		t.Fatal("reconfigured running instance")
	}
	runningLock.Close()
	if !Stopped() {
		t.Fatal("lock left after exit")
	}
	file := path("user.json.ui-state")
	if err := os.WriteFile(file, []byte(`{"mode":"no-tun","socksPort":1199,"connect":false,"meshForwards":[{"AppName":"test"}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := Setup("keep", true); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(file)
	var got struct {
		Connect   bool
		Mode      string
		SocksPort int
	}
	if err != nil || json.Unmarshal(data, &got) != nil || got.Connect || got.Mode != "no-tun" || got.SocksPort != 1199 || !bytes.Contains(data, []byte(`"meshForwards":[{"AppName":"test"}]`)) {
		t.Fatal("lost preferences")
	}
}

func TestLogBoundaries(t *testing.T) {
	temporary(t)
	var j journal
	j.Write([]byte("ok\nTo"))
	j.Write([]byte("ken=hidden\nhttps:/"))
	j.Write([]byte("/hidden\n" + strings.Repeat("z", 17000) + "hidden\n"))
	j.Write([]byte("complete\n"))
	j.close()
	data, err := os.ReadFile(path("fastp2p.log"))
	if err != nil || bytes.Contains(data, []byte("hidden")) || !bytes.Contains(data, []byte("complete")) {
		t.Fatal("log filtering")
	}
	j.size = logLimit
	j.event("rotated", nil)
	j.close()
	prev, err := os.ReadFile(path("fastp2p.log.1"))
	if err != nil || !bytes.Equal(data, prev) {
		t.Fatal("log rotation")
	}
}
