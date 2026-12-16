//go:build !windows

package updater

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"

	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/leeechsh/fastpeer/ui/internal/control"
)

// No service manager, credential, root access, or external network. Execute
// real probe subprocesses and install into a disposable filesystem only.
func TestUpdateFlow(t *testing.T) {
	const old = "fastpeer-v1.0.0"
	const next = "fastpeer-v1.0.1"
	before := client
	t.Cleanup(func() { client = before })
	for _, source := range []string{"manual", "gateway", "changed-latest", "offline", "gateway-unreachable", "invalid-profile", "login-timeout", "user", "user-old-cli", "user-timeout", "user-gateway"} {
		t.Run(source, func(t *testing.T) {
			l := layout{dir: t.TempDir(), core: "fastp2p", ui: "fastpeer", helper: "fastpeer-update"}
			l.profile = l.path("config.conf")
			if strings.HasPrefix(source, "user") {
				l.personal, l.helper, l.profile = true, l.ui, l.path("user.json")
			}
			put(t, l.profile, "saved")
			if err := os.Mkdir(l.state(""), 0700); err != nil {
				t.Fatal(err)
			}
			script := func(tag string) string {
				return "#!/bin/sh\ncase \"$1\" in\n--control-abi) echo 1;;\n--check-update-profile) test -f \"$2\" || exit 1; echo " + tag + ";;\n--release-tag) echo " + tag + ";;\n*) exit 2;;\nesac\n"
			}
			ui := func(version string) string {
				abi := ""
				if l.personal && (version == "1.0.0" || source != "user-old-cli") {
					abi = "if [ \"$1\" = --user-abi ]; then echo 1; exit 0; fi\n"
				}
				return "#!/bin/sh\n" + abi + "test \"$1\" = --version && echo 'FastPeer " + version + "'\n"
			}
			put(t, l.path(l.core), script(old))
			put(t, l.path(l.ui), ui("1.0.0"))
			if !l.personal {
				put(t, l.path(l.helper), ui("1.0.0"))
			}
			core := script(next)
			if source == "invalid-profile" {
				core = strings.Replace(core, "test -f", "exit 1; test -f", 1)
			}
			archive, binary := names(next, "linux-x86_64")
			// Exercise the real Linux tar reader, and native macOS archives separately.

			var buf bytes.Buffer
			zipper := gzip.NewWriter(&buf)
			tw := tar.NewWriter(zipper)
			for name, content := range map[string]string{l.core: core, l.ui: ui("1.0.1")} {
				if err := tw.WriteHeader(&tar.Header{Name: strings.TrimSuffix(archive, ".tar.gz") + "/" + name, Typeflag: tar.TypeReg, Mode: 0755, Size: int64(len(content))}); err != nil {
					t.Fatal(err)
				}
				if _, err := tw.Write([]byte(content)); err != nil {
					t.Fatal(err)
				}
			}
			if err := tw.Close(); err != nil {
				t.Fatal(err)
			}
			if err := zipper.Close(); err != nil {
				t.Fatal(err)
			}
			meta, pub := signTest(t, testIndex(next, assetOf(archive, buf.Bytes()), assetOf(binary, []byte(core))))
			requests := 0
			client = &http.Client{Transport: transport(func(q *http.Request) (*http.Response, error) {
				requests++
				data := meta
				if !strings.HasSuffix(q.URL.Path, "/update.json") {
					data = buf.Bytes()
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(data))}, nil
			})}
			online := source != "offline"
			status := control.Status{ReleaseTag: old, Wanted: online}
			stops, starts := 0, 0
			notified := false
			var notify func() error
			if source == "gateway" || source == "user-gateway" {
				notify = func() error {
					if stops != 0 || requests != 2 {
						t.Fatal("early acknowledgement")
					}
					notified = true
					return nil
				}
			}
			life := lifecycle{
				stop: func() error {
					if (source == "gateway" || source == "user-gateway") && !notified {
						t.Fatal("missing acknowledgement")
					}
					stops++
					return nil
				},
				start: func() error { starts++; return nil },
				ready: func(tag string, wanted bool) error {
					if online != wanted || probe(l.path(l.core), "--release-tag") != tag {
						t.Fatal("wrong activation")
					}
					if source == "gateway-unreachable" && !ready(control.Status{State: "reconnecting", ReleaseTag: tag, Wanted: true}, tag, wanted, false) {
						t.Fatal("offline gateway blocked activation")
					}
					if source == "login-timeout" || source == "user-timeout" {
						return errors.New("timeout")
					}
					return nil
				},
			}
			target := next
			if source == "changed-latest" {
				target = "fastpeer-v1.1.1"
			}
			lookup := func(ctx context.Context) (Release, error) { return latestFor(ctx, "linux-x86_64", pub, target) }
			err := l.install(target, status, life, notify, lookup)
			if source == "invalid-profile" || source == "changed-latest" || source == "login-timeout" || source == "user-timeout" || source == "user-old-cli" {
				if err == nil || probe(l.path(l.core), "--release-tag") != old || probe(l.path(l.ui), "--version") != "FastPeer 1.0.0" {
					t.Fatal("did not retain original release")
				}
				if source != "login-timeout" && source != "user-timeout" && stops != 0 {
					t.Fatal("verification interrupted service")
				}
				return
			}
			if err != nil || starts != 1 || stops != 1 || requests != 2 || probe(l.path(l.ui), "--version") != "FastPeer 1.0.1" {
				t.Fatal(err, starts, stops, requests)
			}
			status.ReleaseTag = next
			if err = l.install("rollback", status, life, nil, nil); err != nil {
				t.Fatal(err)
			}
			if requests != 2 || probe(l.path(l.ui), "--version") != "FastPeer 1.0.0" {
				t.Fatal("rollback not local")
			}
		})
	}
}

func TestNativePackage(t *testing.T) {
	dir := os.Getenv("FASTPEER_TEST_RELEASE")
	if dir == "" {
		t.Skip("local release not provided")
	}
	l := installed()
	l.dir = t.TempDir()
	l.profile = l.path("missing")
	a, b := names("fastpeer-v0.1.2", platform())
	raw, err := os.ReadFile(filepath.Join(dir, b))
	if err != nil {
		t.Fatal(err)
	}
	r := Release{Tag: "fastpeer-v0.1.2", platform: platform(), archive: asset{Name: a}, core: assetOf(b, raw)}
	stage := t.TempDir()
	if err = r.unpack(filepath.Join(dir, a), stage); err != nil {
		t.Fatal(err)
	}
	if err = l.prepare(stage); err != nil {
		t.Fatal(err)
	}
	if err = l.validate(stage, r.Tag); err != nil {
		t.Fatal(err)
	}
}
