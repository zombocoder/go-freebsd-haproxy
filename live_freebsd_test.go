//go:build freebsd

package haproxy

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// TestLive drives the installed HAProxy package against the backends of
// scripts/vnet-test.sh, inside a disposable VNET jail. It needs
// HAPROXY_LIVE=1 and HAPROXY_LAB (certificates and backend control
// files); it starts its own HAProxy and stops it.
func TestLive(t *testing.T) {
	if os.Getenv("HAPROXY_LIVE") != "1" {
		t.Skip("HAPROXY_LIVE=1 runs it, in a disposable VNET jail only (scripts/vnet-test.sh)")
	}
	lab := os.Getenv("HAPROXY_LAB")
	ctx := context.Background()
	var checks []string
	ok := func(s string) { checks = append(checks, s); t.Log("ok: " + s) }

	caps, err := DefaultBinary.Capabilities(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !caps.Version.AtLeast(MinVersion) || !caps.Has("OPENSSL") {
		t.Fatalf("capabilities %+v", caps)
	}
	ok("capabilities: " + caps.Release + ", " + caps.SSLRunning)

	dir := os.Getenv("HAPROXY_RUN")
	if dir == "" {
		t.Fatal("HAPROXY_RUN names a directory of its own for sockets and files")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := dir + "/haproxy.conf"
	pidFile := dir + "/haproxy.pid"
	rt := Runtime{Socket: dir + "/runtime.sock"}
	d := &Deployer{Binary: DefaultBinary, ConfigPath: cfgPath, Master: Master{Socket: dir + "/master.sock"}, Runtime: rt}

	// Syslog over UDP, as Global.Log of the sample sends it.
	logConn, err := net.ListenPacket("udp", "127.0.0.1:5514")
	if err != nil {
		t.Fatal(err)
	}
	defer logConn.Close()
	var logMu sync.Mutex
	var logLines []string
	go func() {
		buf := make([]byte, 65536)
		for {
			n, _, err := logConn.ReadFrom(buf)
			if err != nil {
				return
			}
			logMu.Lock()
			logLines = append(logLines, string(buf[:n]))
			logMu.Unlock()
		}
	}()
	defer func() {
		if b, err := os.ReadFile(pidFile); err == nil {
			if pid, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil {
				syscall.Kill(pid, syscall.SIGTERM)
			}
		}
	}()

	cfg := liveConfig(lab, dir)
	r, err := Render(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, r.Text, 0o640); err != nil {
		t.Fatal(err)
	}
	if rep, err := DefaultBinary.Start(ctx, StartOptions{ConfigPath: cfgPath, MasterSocket: d.Master.Socket, PIDFile: pidFile}); err != nil {
		t.Fatalf("start: %v %+v", err, rep)
	}
	waitFor(t, "servers up", func() bool { return serverStatus(t, rt, "a", "a1") == "UP" && serverStatus(t, rt, "b", "b1") == "UP" })
	if a, err := d.Activate(ctx, r); err != nil || a.Outcome != OutcomeUnchanged {
		t.Fatalf("activate the running config: %+v %v", a, err)
	}
	ok("started from the rendered model; activating it again changes nothing")

	// Per-proxy timeouts: the backend's server timeout, not the default.
	if got := get(t, "http://127.0.0.1:8096/delay?for=2s", "t.test", nil); !strings.HasPrefix(got, "504") {
		t.Errorf("server timeout 1s, answer after 2s: %q", firstLine(got))
	}
	if got := get(t, "http://127.0.0.1:8096/delay?for=100ms", "t.test", nil); !strings.Contains(got, "backend=a ") {
		t.Errorf("answer within the timeout: %q", firstLine(got))
	}
	ok("per-proxy timeouts: 504 after the backend's 1s server timeout")

	// Routing: host without port and case, exact before prefix, refusal.
	for _, c := range []struct{ host, path, want string }{
		{"a.test", "/whoami", "backend=a "},
		{"A.TEST:8080", "/whoami", "backend=a "},
		{"b.test", "/api/x", "backend=b "},
		{"b.test", "/api/health", "backend=a "},
		{"b.test", "/other", "404"},
		{"evil.test", "/whoami", "404"},
	} {
		if got := get(t, "http://127.0.0.1:8080"+c.path, c.host, nil); !strings.Contains(got, c.want) {
			t.Errorf("Host %s %s: %q, want %q", c.host, c.path, firstLine(got), c.want)
		}
	}
	ok("routes: host case-insensitive without port, exact path before prefix, unmatched refused with 404")

	if got := raw(t, "127.0.0.1:8080", "GET /whoami HTTP/1.1\r\nHost: a.test\r\nHost: b.test\r\nConnection: close\r\n\r\n"); !strings.HasPrefix(got, "HTTP/1.1 400") {
		t.Errorf("two Host headers: %q", firstLine(got))
	}
	ok("two Host headers refused with 400")

	got := get(t, "http://127.0.0.1:8080/whoami", "a.test", map[string]string{"X-Forwarded-For": "6.6.6.6", "X-Real-IP": "6.6.6.6", "Forwarded": "for=6.6.6.6",
		"X-Forwarded-Host": "6.6.6.6", "True-Client-IP": "6.6.6.6", "X-Original-URL": "/6.6.6.6", "X-Forwarded-Proto": "6.6.6.6"})
	if strings.Contains(got, "6.6.6.6") || !strings.Contains(got, "h X-Forwarded-For: 127.0.0.1\n") || !strings.Contains(got, "h X-Forwarded-Proto: http\n") {
		t.Errorf("forwarding headers: %q", got)
	}
	ok("client forwarding headers removed, X-Forwarded-For and -Proto set")

	// TLS termination: HTTP/1.1 only, TLS 1.1 refused.
	pool := x509.NewCertPool()
	pem, _ := os.ReadFile(lab + "/lab-ca.pem")
	pool.AppendCertsFromPEM(pem)
	tc := &tls.Config{ServerName: "a.test", RootCAs: pool, NextProtos: []string{"h2", "http/1.1"}}
	conn, err := tls.Dial("tcp", "127.0.0.1:8443", tc)
	if err != nil {
		t.Fatalf("TLS: %v", err)
	}
	if p := conn.ConnectionState().NegotiatedProtocol; p != "http/1.1" {
		t.Errorf("ALPN %q, want http/1.1", p)
	}
	fmt.Fprintf(conn, "GET /whoami HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n")
	b, _ := io.ReadAll(conn)
	conn.Close()
	if !strings.Contains(string(b), "backend=a ") || !strings.Contains(string(b), "h X-Forwarded-Proto: https") {
		t.Errorf("over TLS: %q", b)
	}
	if c, err := tls.Dial("tcp", "127.0.0.1:8443", &tls.Config{ServerName: "a.test", RootCAs: pool, MaxVersion: tls.VersionTLS11}); err == nil {
		c.Close()
		t.Error("TLS 1.1 accepted")
	}
	ok("TLS termination: verified chain, ALPN http/1.1 only, TLS 1.1 refused")

	// Verified TLS to servers.
	if got := get(t, "http://127.0.0.1:8091/whoami", "backend.test", nil); !strings.Contains(got, "backend=tlsok ") {
		t.Errorf("valid server certificate: %q", firstLine(got))
	}
	for _, port := range []string{"8092", "8093"} {
		if got := get(t, "http://127.0.0.1:"+port+"/whoami", "backend.test", nil); !strings.Contains(got, "503") {
			t.Errorf("port %s (wrong name or unknown CA): %q", port, firstLine(got))
		}
	}
	ok("TLS to servers: wrong name and unknown CA refused (503)")

	// Ambiguous framing.
	os.Remove(lab + "/raw.log")
	raw(t, "127.0.0.1:8095", "POST /echo HTTP/1.1\r\nHost: a.test\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /admin HTTP/1.1\r\nHost: a.test\r\n\r\n")
	if got := raw(t, "127.0.0.1:8095", "GET /x HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding : chunked\r\n\r\n0\r\n\r\n"); !strings.HasPrefix(got, "HTTP/1.1 400") {
		t.Errorf("space before colon: %q", firstLine(got))
	}
	time.Sleep(time.Second)
	rl, _ := os.ReadFile(lab + "/raw.log")
	// Each connection the backend saw: a request with Transfer-Encoding
	// must carry no Content-Length, and the pipelined request must not
	// travel inside its body (a separate request is fine).
	for _, conn := range strings.Split(strings.ToLower(string(rl)), "=== conn")[1:] {
		if strings.Contains(conn, "transfer-encoding") && (strings.Contains(conn, "content-length") || strings.Contains(conn, "get /admin")) {
			t.Errorf("backend received ambiguous framing: %s", conn)
		}
	}
	ok("Content-Length with Transfer-Encoding normalized, smuggled request not forwarded; malformed header refused")

	// Health and drain.
	os.WriteFile(lab+"/a.down", nil, 0o644)
	waitFor(t, "a down", func() bool { return serverStatus(t, rt, "a", "a1") == "DOWN" })
	if got := get(t, "http://127.0.0.1:8080/whoami", "a.test", nil); !strings.Contains(got, "503") {
		t.Errorf("all servers down: %q", firstLine(got))
	}
	os.Remove(lab + "/a.down")
	waitFor(t, "a up", func() bool { return serverStatus(t, rt, "a", "a1") == "UP" })
	if err := rt.SetServerState(ctx, "b", "b1", StateDrain); err != nil {
		t.Fatal(err)
	}
	if s := serverStatus(t, rt, "b", "b1"); s != "DRAIN" {
		t.Errorf("drained status %q", s)
	}
	rt.SetServerState(ctx, "b", "b1", StateReady)
	if err := rt.SetServerState(ctx, "b", "nope", StateDrain); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown server: %v", err)
	}
	ok("health: down gives 503, up again serves; drain and ready over the Runtime API")

	// Activate a change while a response streams: it must complete.
	stream := make(chan string, 1)
	go func() { stream <- get(t, "http://127.0.0.1:8080/slow", "a.test", nil) }()
	time.Sleep(1500 * time.Millisecond)
	cfg.Frontends[0].Routes = append(cfg.Frontends[0].Routes, Route{ID: "c", Hosts: []string{"c.test"}, Backend: "b"})
	r2, _ := Render(cfg)
	a, err := d.Activate(ctx, r2)
	if err != nil || a.Outcome != OutcomeApplied || a.PreviousDigest != r.Digest {
		t.Fatalf("activate: %+v %v", a, err)
	}
	if got := get(t, "http://127.0.0.1:8080/whoami", "c.test", nil); !strings.Contains(got, "backend=b ") {
		t.Errorf("new route: %q", firstLine(got))
	}
	if s := <-stream; !strings.HasSuffix(s, "done\n") {
		t.Errorf("stream cut by the reload: %d bytes, ends %q", len(s), s[max(0, len(s)-40):])
	}
	ok("activation with a new worker; an in-flight response completed across it")

	// A configuration the check accepts but the reload cannot bind.
	bad := liveConfig(lab, dir)
	bad.Frontends[2].Binds[0].Address = netip.MustParseAddrPort("192.0.2.99:9000")
	rb, _ := Render(bad)
	a, err = d.Activate(ctx, rb)
	if !errors.Is(err, ErrInvalid) || a.Outcome != OutcomeRefused || a.Reload == nil || a.Reload.Success {
		t.Fatalf("unbindable: %+v %v", a, err)
	}
	if act, _ := d.Active(); act.Digest != r2.Digest {
		t.Error("file not put back after a refused reload")
	}
	if got := get(t, "http://127.0.0.1:8080/whoami", "c.test", nil); !strings.Contains(got, "backend=b ") {
		t.Errorf("not served after a refused reload: %q", firstLine(got))
	}
	ok("a reload HAProxy refuses (address not available) leaves the previous file and the previous worker serving")

	// A configuration the check refuses.
	a, err = d.Activate(ctx, Rendered{Text: []byte("global\n\tfrobnicate\n"), Digest: digest([]byte("global\n\tfrobnicate\n"))})
	if !errors.Is(err, ErrInvalid) || a.Outcome != OutcomeRefused || len(a.Check.Alerts) == 0 || a.Reload != nil {
		t.Errorf("syntax error: %+v %v", a, err)
	}
	ok("a configuration the check refuses is never loaded")

	// Restore goes back to the first configuration.
	a, err = d.Restore(ctx)
	if err != nil || a.Outcome != OutcomeApplied || a.Digest != r.Digest {
		t.Fatalf("restore: %+v %v", a, err)
	}
	if got := get(t, "http://127.0.0.1:8080/whoami", "c.test", nil); !strings.Contains(got, "404") {
		t.Errorf("route still there after restore: %q", firstLine(got))
	}
	ok("restore activates the previous configuration")

	// --- M2 ---

	// Logs: one JSON object per request, host as routed, no query string.
	get(t, "http://127.0.0.1:8080/whoami?token=s3cr3t", "A.Test:8080", nil)
	time.Sleep(500 * time.Millisecond)
	logMu.Lock()
	var entry map[string]any
	for _, l := range logLines {
		if strings.Contains(l, "s3cr3t") {
			t.Errorf("query string logged: %s", l)
		}
		if i := strings.Index(l, "{"); i >= 0 && strings.Contains(l, `"a.test"`) {
			json.Unmarshal([]byte(l[i:]), &entry)
		}
	}
	logMu.Unlock()
	if entry == nil || entry["path"] != "/whoami" || entry["status"] != float64(200) || entry["backend"] != "a" || entry["client_ip"] != "127.0.0.1" {
		t.Errorf("JSON log entry %v (%d lines)", entry, len(logLines))
	}
	ok("JSON log over UDP: routed host, path without query string, status, backend")

	// Limits: 413 by Content-Length, 429 after 3 requests per window,
	// TCP connections closed after 3 per window.
	if got := raw(t, "127.0.0.1:8097", "POST /echo HTTP/1.1\r\nHost: a.test\r\nContent-Length: 500\r\nConnection: close\r\n\r\n"); !strings.HasPrefix(got, "HTTP/1.1 413") {
		t.Errorf("large body: %q", got)
	}
	for i, want := range []string{"backend=a ", "backend=a ", "429"} {
		if got := get(t, "http://127.0.0.1:8097/whoami", "a.test", nil); !strings.Contains(got, want) {
			t.Errorf("request %d: %q, want %q", i+2, firstLine(got), want)
		}
	}
	for i := 1; i <= 4; i++ {
		got := raw(t, "127.0.0.1:9001", "GET /health HTTP/1.0\r\n\r\n")
		if (i <= 3) != strings.HasPrefix(got, "HTTP/1.") {
			t.Errorf("tcp connection %d: %q", i, got)
		}
	}
	ok("limits: 413 over the body limit, 429 over the request rate, TCP connections closed over the connection rate")

	if got := get(t, "http://[::1]:8096/whoami", "v6.test", nil); !strings.Contains(got, "backend=v6 ") || !strings.Contains(got, "h X-Forwarded-For: ::1\n") {
		t.Errorf("IPv6: %q", got)
	}
	ok("IPv6 bind and IPv6 server")

	// Servers without a reload.
	workerPID := func() int {
		ws, err := d.workers(ctx)
		if err != nil || len(ws) != 1 {
			t.Fatalf("workers %+v %v", ws, err)
		}
		return ws[0].PID
	}
	pid := workerPID()
	cfg = liveConfig(lab, dir)
	cfg.Backends[0].Servers = append(cfg.Backends[0].Servers, Server{Name: "a2", Address: netip.MustParseAddrPort("127.0.0.18:8081")})
	a, err = d.Activate(ctx, mustRender(t, cfg))
	if err != nil || a.Outcome != OutcomeApplied || a.Method != MethodRuntime {
		t.Fatalf("add server: %+v %v", a, err)
	}
	waitFor(t, "a2 up", func() bool { return serverStatus(t, rt, "a", "a2") == "UP" })
	seen := map[string]bool{}
	for range 6 {
		seen[strings.Fields(get(t, "http://127.0.0.1:8080/whoami", "a.test", nil) + " ")[0]] = true
	}
	if !seen["backend=a"] || !seen["backend=a2"] {
		t.Errorf("round robin over a and a2: %v", seen)
	}
	cfg.Backends[0].Servers[0].State = StateDrain
	if a, err = d.Activate(ctx, mustRender(t, cfg)); err != nil || a.Method != MethodRuntime {
		t.Fatalf("drain a1: %+v %v", a, err)
	}
	for range 4 {
		if got := get(t, "http://127.0.0.1:8080/whoami", "a.test", nil); !strings.Contains(got, "backend=a2 ") {
			t.Errorf("a1 drained, got %q", firstLine(got))
		}
	}
	cfg.Backends[0].Servers = cfg.Backends[0].Servers[:1]
	cfg.Backends[0].Servers[0].State = StateReady
	if a, err = d.Activate(ctx, mustRender(t, cfg)); err != nil || a.Method != MethodRuntime {
		t.Fatalf("remove a2: %+v %v", a, err)
	}
	if serverStatus(t, rt, "a", "a2") != "" || workerPID() != pid {
		t.Error("a2 still there, or the worker changed")
	}
	// The file says the same as the running worker: a reload keeps it.
	if res, err := d.Master.Reload(ctx); err != nil || !res.Success {
		t.Fatalf("reload: %+v %v", res, err)
	}
	waitFor(t, "a1 up after reload", func() bool { return serverStatus(t, rt, "a", "a1") == "UP" })
	if serverStatus(t, rt, "a", "a2") != "" {
		t.Error("a2 back after reload")
	}
	ok("servers added, drained and removed over the Runtime API without a new worker; the file matches (reload keeps it)")

	cfg.Backends[2].Servers = append(cfg.Backends[2].Servers, Server{Name: "s2", Address: netip.MustParseAddrPort("127.0.0.13:8444")})
	a, err = d.Activate(ctx, mustRender(t, cfg))
	if err != nil || a.Outcome != OutcomeApplied {
		t.Fatalf("add TLS server: %+v %v", a, err)
	}
	waitFor(t, "s2 up", func() bool { return serverStatus(t, rt, "tlsok", "s2") == "UP" })
	ok(fmt.Sprintf("verified TLS server added by %s %s", a.Method, a.Fallback))

	cfg.Backends[5].Servers = append(cfg.Backends[5].Servers, Server{Name: "s2", Address: netip.MustParseAddrPort("127.0.0.18:8081")})
	if a, err = d.Activate(ctx, mustRender(t, cfg)); err != nil || a.Method != MethodReload {
		t.Fatalf("balance source: %+v %v", a, err)
	}
	ok("balance source: server change by reload")

	// Certificate replaced without a reload.
	pid = workerPID()
	leafOf := func() string {
		c, err := tls.Dial("tcp", "127.0.0.1:8443", &tls.Config{ServerName: "a.test", RootCAs: pool})
		if err != nil {
			t.Fatalf("TLS: %v", err)
		}
		defer c.Close()
		sum := sha256.Sum256(c.ConnectionState().PeerCertificates[0].Raw)
		return hex.EncodeToString(sum[:])
	}
	before := leafOf()
	bundle, _ := os.ReadFile(lab + "/gw2.test.pem")
	info2, err := d.ReplaceCertificate(ctx, lab+"/gw.test.pem", bundle)
	if err != nil {
		t.Fatalf("replace certificate: %v", err)
	}
	if after := leafOf(); after != info2.Fingerprint || after == before || workerPID() != pid {
		t.Errorf("certificate served %s, want %s (was %s)", after, info2.Fingerprint, before)
	}
	wrongKey, _ := os.ReadFile(lab + "/wrong.test.key")
	cert2, _ := os.ReadFile(lab + "/gw2.test.crt")
	if _, err := d.ReplaceCertificate(ctx, lab+"/gw.test.pem", append(cert2, wrongKey...)); !errors.Is(err, ErrInvalid) {
		t.Errorf("mismatched key: %v", err)
	}
	if leafOf() != info2.Fingerprint {
		t.Error("certificate changed by a refused replacement")
	}
	ok("certificate replaced in the running worker; a mismatched key is refused before HAProxy")

	in, err := rt.Info(ctx)
	if err != nil || in.Version == "" {
		t.Errorf("info: %+v %v", in, err)
	}

	if ev := os.Getenv("HAPROXY_EVIDENCE_DIR"); ev != "" && !t.Failed() {
		osrel, _ := syscall.Sysctl("kern.osrelease")
		arch, _ := syscall.Sysctl("hw.machine_arch")
		out, _ := json.MarshalIndent(map[string]any{
			"kern.osrelease": osrel, "hw.machine_arch": arch,
			"haproxy": caps.Release, "ssl": caps.SSLRunning, "checks": checks,
		}, "", "  ")
		os.WriteFile(filepath.Join(ev, "live.json"), append(out, '\n'), 0o644)
	}
}

func liveConfig(lab, dir string) *Config {
	c := sample()
	c.Global.RuntimeSocket = dir + "/runtime.sock"
	c.Frontends[0].Binds[1].TLS.Certificates = []string{lab + "/gw.test.pem"}
	c.Backends[0].Health.Interval = Duration(500 * time.Millisecond)
	c.Backends[0].Health.Fall = 1
	c.Backends[0].Health.Rise = 1
	ap := netip.MustParseAddrPort
	ca := lab + "/lab-ca.pem"
	c.Backends[2].TLS.CAFile = ca
	c.Backends = append(c.Backends,
		Backend{Name: "tlswrong", Mode: ModeHTTP, Servers: []Server{{Name: "s", Address: ap("127.0.0.14:8444")}},
			TLS: &ServerTLS{CAFile: ca, ServerName: "backend.test"}},
		Backend{Name: "tlsunknown", Mode: ModeHTTP, Servers: []Server{{Name: "s", Address: ap("127.0.0.15:8444")}},
			TLS: &ServerTLS{CAFile: ca, ServerName: "backend.test"}},
		Backend{Name: "raw", Mode: ModeHTTP, Servers: []Server{{Name: "s", Address: ap("127.0.0.16:8081")}}},
		Backend{Name: "slow", Mode: ModeHTTP, Servers: []Server{{Name: "s", Address: ap("127.0.0.11:8081")}},
			ServerTimeout: Duration(time.Second), ConnectTimeout: Duration(time.Second)},
	)
	c.Frontends = append(c.Frontends,
		Frontend{Name: "upwrong", Mode: ModeHTTP, Binds: []Bind{{Address: ap("127.0.0.1:8092")}}, DefaultBackend: "tlswrong"},
		Frontend{Name: "upunknown", Mode: ModeHTTP, Binds: []Bind{{Address: ap("127.0.0.1:8093")}}, DefaultBackend: "tlsunknown"},
		Frontend{Name: "rawfe", Mode: ModeHTTP, Binds: []Bind{{Address: ap("127.0.0.1:8095")}}, DefaultBackend: "raw"},
		Frontend{Name: "timeouts", Mode: ModeHTTP, Binds: []Bind{{Address: ap("127.0.0.1:8096")}}, DefaultBackend: "slow",
			ClientTimeout: Duration(5 * time.Second)},
	)
	return c
}

func mustRender(t *testing.T, c *Config) Rendered {
	t.Helper()
	r, err := Render(c)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func serverStatus(t *testing.T, rt Runtime, backend, server string) string {
	st, err := rt.Stats(context.Background())
	if err != nil {
		t.Logf("stats: %v", err)
		return ""
	}
	for _, s := range st {
		if s.Proxy == backend && s.Name == server {
			return strings.Fields(s.Status + " ")[0]
		}
	}
	return ""
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// get returns the body, or the status line when it is not 200.
func get(t *testing.T, url, host string, headers map[string]string) string {
	req, _ := http.NewRequest("GET", url, nil)
	req.Host = host
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	client := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	resp, err := client.Do(req)
	if err != nil {
		return "error: " + err.Error()
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		return fmt.Sprintf("%d %s", resp.StatusCode, b)
	}
	return string(b)
}

// raw sends bytes as they are and returns the first answer.
func raw(t *testing.T, address, request string) string {
	c, err := net.DialTimeout("tcp", address, 3*time.Second)
	if err != nil {
		return "error: " + err.Error()
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(c, request)
	line, _ := bufio.NewReader(c).ReadString('\n')
	return line
}
