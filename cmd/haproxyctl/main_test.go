package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func ctl(args ...string) (int, string, string) {
	var out, errOut bytes.Buffer
	code := run(context.Background(), args, &out, &errOut)
	return code, out.String(), errOut.String()
}

const model = `{
  "global": {"user": "www", "group": "www", "runtime_socket": "/var/run/haproxy.sock"},
  "defaults": {"client": "1m"},
  "frontends": [{"name": "web", "mode": "http", "binds": [{"address": "127.0.0.1:8080"}],
    "routes": [{"id": "a", "hosts": ["a.test"], "backend": "a"}]}],
  "backends": [{"name": "a", "mode": "http", "servers": [{"name": "a1", "address": "127.0.0.11:8081"}],
    "health": {"type": "http", "path": "/health", "interval": "500ms"}}]
}`

func TestRender(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "m.json")
	os.WriteFile(p, []byte(model), 0o644)
	code, out, errOut := ctl("render", "--file", p)
	if code != 0 || !strings.Contains(out, "use_backend a if { var(txn.host) -m str a.test }") ||
		!strings.Contains(out, "timeout client 60000ms") || !strings.Contains(out, "inter 500ms") {
		t.Errorf("render: %d %s %s", code, out, errOut)
	}

	os.WriteFile(p, []byte(strings.Replace(model, `"a.test"`, `"A test"`, 1)), 0o644)
	if code, _, errOut := ctl("render", "--file", p); code != 1 || !strings.Contains(errOut, "hosts[0]") {
		t.Errorf("invalid model: %d %s", code, errOut)
	}
	os.WriteFile(p, []byte(strings.Replace(model, `"global"`, `"globl"`, 1)), 0o644)
	if code, _, errOut := ctl("render", "--file", p); code != 1 || !strings.Contains(errOut, "unknown field") {
		t.Errorf("unknown field: %d %s", code, errOut)
	}
}

func TestUsage(t *testing.T) {
	for _, args := range [][]string{
		nil,
		{"frobnicate"},
		{"render"},
		{"restore"},
		{"server", "a/a1"},
		{"server", "a", "drain"},
		{"status", "--nope"},
		{"cert", "/x.pem"},
		{"cert", "--file", "x.pem"},
	} {
		if code, _, _ := ctl(args...); code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
	}
}

func TestUnavailable(t *testing.T) {
	if code, _, errOut := ctl("status", "--runtime", "/tmp/hpx-none.sock"); code != 1 || !strings.Contains(errOut, "unavailable") {
		t.Errorf("status without HAProxy: %d %s", code, errOut)
	}
}
