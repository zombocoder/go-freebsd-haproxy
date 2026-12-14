package haproxy

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func renderOrFail(t *testing.T, c *Config) Rendered {
	t.Helper()
	r, err := Render(c)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestServerLineRoundTrip(t *testing.T) {
	c := sample()
	c.Backends[1].Servers[0].MaxConn = 7
	c.Backends[0].Servers[0].State = StateDrain
	for i := range c.Backends {
		b := &c.Backends[i]
		for _, s := range b.Servers {
			line := serverLine(b, s)
			f, ok := parseServerLine(line)
			if !ok {
				t.Fatalf("cannot parse %q", line)
			}
			add := addCommands(b.Name, f)[0].Command
			want := "add server " + b.Name + "/" + strings.TrimSuffix(strings.TrimPrefix(line, "server "), " disabled")
			want = strings.Replace(want, b.Name+"/"+s.Name+" ", b.Name+"/"+s.Name+" ", 1)
			if add != want {
				t.Errorf("\n got %s\nwant %s", add, want)
			}
		}
	}
	for _, bad := range []string{"server a 1.2.3.4:5", "server a 1.2.3.4:5 weight x", "server a 1.2.3.4:5 weight 1 on-error mark-down;x",
		"server a host:80 weight 1", "server a 1.2.3.4:5 weight 1 maxconn"} {
		if _, ok := parseServerLine(bad); ok {
			t.Errorf("parsed %q", bad)
		}
	}
}

func TestPlan(t *testing.T) {
	base := renderOrFail(t, sample())
	ap := netip.MustParseAddrPort
	cases := []struct {
		name   string
		change func(c *Config)
		method Method
		want   []string // commands, or a fragment of the reason
	}{
		{"unchanged", func(c *Config) {}, MethodNone, nil},
		{"add", func(c *Config) {
			c.Backends[0].Servers = append(c.Backends[0].Servers, Server{Name: "a2", Address: ap("127.0.0.18:8081"), Weight: 3})
		}, MethodRuntime, []string{
			"add server a/a2 127.0.0.18:8081 weight 3 check inter 1000ms rise 2 fall 3",
			"enable health a/a2", "enable server a/a2"}},
		{"add maint, no check", func(c *Config) {
			c.Backends[3].Servers = append(c.Backends[3].Servers, Server{Name: "a2", Address: ap("[fd00::12]:8081"), State: StateMaint})
		}, MethodRuntime, []string{"add server tcp-a/a2 [fd00::12]:8081 weight 1"}},
		{"add TLS", func(c *Config) {
			c.Backends[2].Servers = append(c.Backends[2].Servers, Server{Name: "t", Address: ap("127.0.0.19:8444")})
		}, MethodRuntime, []string{
			"add server tlsok/t 127.0.0.19:8444 weight 1 ssl verify required ca-file /usr/local/etc/haproxy/lab-ca.pem sni str(backend.test) verifyhost backend.test check inter 2000ms rise 2 fall 3 check-sni backend.test",
			"enable health tlsok/t", "enable server tlsok/t"}},
		{"remove", func(c *Config) { c.Backends[1].Servers = c.Backends[1].Servers[:1] }, MethodRuntime,
			[]string{"set server b/b2 state maint", "del server b/b2"}},
		{"change", func(c *Config) {
			s := &c.Backends[1].Servers[0]
			s.Weight, s.MaxConn, s.Address = 20, 9, ap("[fd00::13]:8082")
			c.Backends[1].Servers[1].State = StateReady
		}, MethodRuntime, []string{
			"set server b/b1 addr fd00::13 port 8082", "set server b/b1 weight 20", "set maxconn server b/b1 9",
			"set server b/b2 state ready"}},
		{"drain and maint", func(c *Config) {
			c.Backends[0].Servers[0].State = StateDrain
			c.Backends[1].Servers[0].State = StateMaint
		}, MethodRuntime, []string{"set server a/a1 weight 0", "set server b/b1 state maint"}},
		{"replace", func(c *Config) {
			c.Backends[0].Servers = []Server{{Name: "a9", Address: ap("127.0.0.18:8081")}}
		}, MethodRuntime, []string{
			"add server a/a9 127.0.0.18:8081 weight 1 check inter 1000ms rise 2 fall 3", "enable health a/a9", "enable server a/a9",
			"set server a/a1 state maint", "del server a/a1"}},
		{"static balance", func(c *Config) {
			c.Backends[5].Servers = append(c.Backends[5].Servers, Server{Name: "s2", Address: ap("127.0.0.18:8081")})
		}, MethodReload, []string{"balance source"}},
		{"check options", func(c *Config) { c.Backends[0].Health.Interval = Duration(3 * time.Second) }, MethodReload, []string{"options"}},
		{"route", func(c *Config) { c.Frontends[0].Routes = c.Frontends[0].Routes[:1] }, MethodReload, []string{"more than servers"}},
		{"servers and a route", func(c *Config) {
			c.Frontends[0].Routes = c.Frontends[0].Routes[:1]
			c.Backends[0].Servers[0].Weight = 5
		}, MethodReload, []string{"more than servers"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := sample()
			tc.change(c)
			p := planChange(base.Text, renderOrFail(t, c).Text)
			if p.Method != tc.method {
				t.Fatalf("method %s (%s), want %s", p.Method, p.Reason, tc.method)
			}
			switch tc.method {
			case MethodRuntime:
				if !slices.Equal(p.Commands, tc.want) {
					t.Errorf("commands\n%s\nwant\n%s", strings.Join(p.Commands, "\n"), strings.Join(tc.want, "\n"))
				}
			case MethodReload:
				if !strings.Contains(p.Reason, tc.want[0]) {
					t.Errorf("reason %q, want %q", p.Reason, tc.want[0])
				}
			}
		})
	}
	if p := planChange(nil, base.Text); p.Method != MethodReload {
		t.Error("no file must reload")
	}
	hand := strings.Replace(string(base.Text), "server a1 127.0.0.11:8081 weight 1", "server a1 127.0.0.11:8081 weight 1 send-proxy", 1)
	if p := planChange([]byte(hand), base.Text); p.Method != MethodReload || !strings.Contains(p.Reason, "options") {
		t.Errorf("hand-edited file: %+v", p)
	}
	if p := planChange([]byte(strings.Replace(string(base.Text), "server a1", "server a1;x", 1)), base.Text); p.Method != MethodReload {
		t.Errorf("unparsable server line: %+v", p)
	}
}

// fakeRuntime keeps servers per backend and answers like HAProxy 3.4.
type fakeRuntime struct {
	mu      sync.Mutex
	servers map[string][]string
	refuse  map[string]string // command prefix -> answer
	ignore  string            // command accepted but without effect
}

func newFakeRuntime(text []byte) *fakeRuntime {
	_, bs, _, _ := parseFile(text)
	f := &fakeRuntime{servers: map[string][]string{}, refuse: map[string]string{}}
	for name, b := range bs {
		for _, s := range b.servers {
			f.servers[name] = append(f.servers[name], s.Name)
		}
	}
	return f
}

func (f *fakeRuntime) answer(cmd string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	for p, a := range f.refuse {
		if strings.HasPrefix(cmd, p) {
			return a
		}
	}
	t := strings.Fields(cmd)
	if cmd == "show stat" {
		var b strings.Builder
		b.WriteString("# pxname,svname,status,type,\n")
		for be, ss := range f.servers {
			for _, s := range ss {
				b.WriteString(be + "," + s + ",UP,2,\n")
			}
		}
		return b.String()
	}
	if cmd == f.ignore {
		return "Server deleted.\n\n"
	}
	switch {
	case len(t) > 2 && t[0] == "add" && t[1] == "server":
		be, s, _ := strings.Cut(t[2], "/")
		f.servers[be] = append(f.servers[be], s)
		return "New server registered.\n\n"
	case len(t) > 2 && t[0] == "del" && t[1] == "server":
		be, s, _ := strings.Cut(t[2], "/")
		f.servers[be] = slices.DeleteFunc(f.servers[be], func(x string) bool { return x == s })
		return "Server deleted.\n\n"
	case len(t) > 3 && t[0] == "set" && t[3] == "addr":
		return "IP changed from 'x' to 'y' by 'stats socket command'\n\n"
	}
	return "\n"
}

func TestActivateRuntime(t *testing.T) {
	d, fm := newDeployer(t)
	ctx := context.Background()
	r1 := renderOrFail(t, sample())
	os.WriteFile(d.ConfigPath, r1.Text, 0o640)
	fr := newFakeRuntime(r1.Text)
	rs := newFakeSocket(t, fr.answer)
	d.Runtime = Runtime{Socket: rs.path}

	c := sample()
	c.Backends[0].Servers = append(c.Backends[0].Servers, Server{Name: "a2", Address: netip.MustParseAddrPort("127.0.0.18:8081")})
	c.Backends[1].Servers = c.Backends[1].Servers[:1]
	r2 := renderOrFail(t, c)
	p, _ := d.Plan(r2)
	if p.Method != MethodRuntime || len(p.Commands) != 5 {
		t.Fatalf("plan %+v", p)
	}
	a, err := d.Activate(ctx, r2)
	if err != nil || a.Outcome != OutcomeApplied || a.Method != MethodRuntime || a.Reload != nil || fm.reloads != 0 {
		t.Fatalf("runtime activation: %+v %v (reloads %d)", a, err, fm.reloads)
	}
	if !slices.Equal(a.Commands, p.Commands) || !slices.Equal(rs.commands(), append(slices.Clone(p.Commands), "show stat")) {
		t.Errorf("commands %v", rs.commands())
	}
	if b, _ := os.ReadFile(d.ConfigPath); string(b) != string(r2.Text) {
		t.Error("file not written")
	}
	if b, _ := os.ReadFile(d.ConfigPath + ".previous"); string(b) != string(r1.Text) {
		t.Error("previous not kept")
	}

	// HAProxy refuses a command: reload instead.
	c.Backends[0].Servers = append(c.Backends[0].Servers, Server{Name: "a3", Address: netip.MustParseAddrPort("127.0.0.19:8081")})
	fr.refuse["add server a/a3"] = cli(t, "add-cafile")
	a, err = d.Activate(ctx, renderOrFail(t, c))
	if err != nil || a.Method != MethodReload || fm.reloads != 1 || !strings.Contains(a.Fallback, "unable to load") {
		t.Errorf("fallback on refusal: %+v %v", a, err)
	}

	// A command that has no effect: the check catches it, reload.
	c.Backends[1].Servers = append(c.Backends[1].Servers, Server{Name: "b5", Address: netip.MustParseAddrPort("127.0.0.20:8081")})
	r3 := renderOrFail(t, c)
	os.WriteFile(d.ConfigPath, r3.Text, 0o640)
	fr2 := newFakeRuntime(r3.Text)
	fr2.ignore = "del server b/b5"
	d.Runtime = Runtime{Socket: newFakeSocket(t, fr2.answer).path}
	c.Backends[1].Servers = c.Backends[1].Servers[:1]
	a, err = d.Activate(ctx, renderOrFail(t, c))
	if err != nil || a.Method != MethodReload || fm.reloads != 2 || !strings.Contains(a.Fallback, "holds servers") {
		t.Errorf("fallback on mismatch: %+v %v", a, err)
	}

	// Without a Runtime socket, server changes reload.
	d.Runtime = Runtime{}
	c.Backends[0].Servers[0].Weight = 4
	if p, _ := d.Plan(renderOrFail(t, c)); p.Method != MethodReload {
		t.Errorf("plan without runtime: %+v", p)
	}
}

func TestRuntimeServers(t *testing.T) {
	answers := map[string]string{
		"add server src/s2 127.0.0.18:8081 weight 1": cli(t, "add-static"),
		"set server src/s1 weight 5":                 cli(t, "weight-static"),
		"del server a/a1":                            cli(t, "del-conns"),
		"set server a/a1 addr 127.0.0.13 port 8081":  cli(t, "addr-ok"),
	}
	s := newFakeSocket(t, func(cmd string) string {
		if a, ok := answers[cmd]; ok {
			return a
		}
		if strings.HasPrefix(cmd, "add server") {
			return cli(t, "add-ok")
		}
		return "\n"
	})
	rt := Runtime{Socket: s.path}
	ctx := context.Background()
	c := sample()
	ap := netip.MustParseAddrPort
	if err := rt.AddServer(ctx, &c.Backends[0], Server{Name: "a2", Address: ap("127.0.0.18:8081")}); err != nil {
		t.Error(err)
	}
	if err := rt.AddServer(ctx, &c.Backends[5], Server{Name: "s2", Address: ap("127.0.0.18:8081")}); !errors.Is(err, ErrUnsupported) {
		t.Errorf("static: %v", err)
	}
	if err := rt.AddServer(ctx, &c.Backends[0], Server{Name: "bad name", Address: ap("127.0.0.18:8081")}); !errors.Is(err, ErrInvalid) {
		t.Errorf("bad name: %v", err)
	}
	if err := rt.SetServerWeight(ctx, "src", "s1", 5); !errors.Is(err, ErrUnsupported) {
		t.Errorf("static weight: %v", err)
	}
	if err := rt.DeleteServer(ctx, "a", "a1"); !errors.Is(err, ErrBusy) {
		t.Errorf("connections: %v", err)
	}
	if err := rt.SetServerAddress(ctx, "a", "a1", ap("127.0.0.13:8081")); err != nil {
		t.Error(err)
	}
	if err := rt.SetServerMaxConn(ctx, "a", "a1", 3); err != nil {
		t.Error(err)
	}
	want := []string{
		"add server a/a2 127.0.0.18:8081 weight 1 check inter 1000ms rise 2 fall 3", "enable health a/a2", "enable server a/a2",
		"add server src/s2 127.0.0.18:8081 weight 1",
		"set server src/s1 weight 5",
		"set server a/a1 state maint", "del server a/a1",
		"set server a/a1 addr 127.0.0.13 port 8081",
		"set maxconn server a/a1 3",
	}
	if got := s.commands(); !slices.Equal(got, want) {
		t.Errorf("commands\n%s", strings.Join(got, "\n"))
	}
}

// A timeout lives outside the server lines: changing it reloads.
func TestTimeoutChangeReloads(t *testing.T) {
	a := sample()
	b := sample()
	b.Backends[1].ServerTimeout = Duration(50 * time.Second)
	ra, err := Render(a)
	if err != nil {
		t.Fatal(err)
	}
	rb, err := Render(b)
	if err != nil {
		t.Fatal(err)
	}
	if p := planChange(ra.Text, rb.Text); p.Method != MethodReload {
		t.Fatalf("%+v", p)
	}
}
