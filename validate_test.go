package haproxy

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestValidateRefuses(t *testing.T) {
	cases := []struct {
		name   string
		change func(c *Config)
		field  string
	}{
		{"root user", func(c *Config) { c.Global.User = "root" }, "global.user"},
		{"log with both targets", func(c *Config) { c.Global.Log.Path = "/var/run/log" }, "global.log"},
		{"log with no target", func(c *Config) { c.Global.Log.Address = netip.AddrPort{} }, "global.log"},
		{"log socket in chroot", func(c *Config) {
			c.Global.Log = &Log{Path: "/var/run/log"}
		}, "global.log.path"},
		{"log facility", func(c *Config) { c.Global.Log.Facility = "local9" }, "global.log.facility"},
		{"log level", func(c *Config) { c.Global.Log.Level = "verbose" }, "global.log.level"},
		{"log format", func(c *Config) { c.Global.Log.Format = "xml" }, "global.log.format"},
		{"log to port 0", func(c *Config) { c.Global.Log.Address = netip.MustParseAddrPort("127.0.0.1:0") }, "global.log.address"},
		{"empty limits", func(c *Config) { c.Frontends[3].Limits = &Limits{} }, "frontends[3].limits"},
		{"request rate on tcp", func(c *Config) { c.Frontends[4].Limits.RequestRate = 5 }, "frontends[4].limits"},
		{"body limit on tcp", func(c *Config) { c.Frontends[4].Limits.MaxRequestBody = 5 }, "frontends[4].limits"},
		{"sub-second window", func(c *Config) { c.Frontends[4].Limits.Window = Duration(1500 * time.Millisecond) }, "frontends[4].limits.window"},
		{"window too long", func(c *Config) { c.Frontends[4].Limits.Window = Duration(2 * time.Hour) }, "frontends[4].limits.window"},
		{"negative rate", func(c *Config) { c.Frontends[4].Limits.ConnectionRate = -1 }, "frontends[4].limits.connection_rate"},
		{"exempt host bits", func(c *Config) {
			c.Frontends[3].Limits.Exempt = []netip.Prefix{netip.MustParsePrefix("10.30.0.1/24")}
		}, "frontends[3].limits.exempt[0]"},
		{"negative client timeout", func(c *Config) { c.Frontends[2].ClientTimeout = -1 }, "frontends[2].client_timeout"},
		{"server timeout too long", func(c *Config) { c.Backends[1].ServerTimeout = Duration(25 * time.Hour) }, "backends[1].server_timeout"},
		{"connect timeout not ms", func(c *Config) { c.Backends[1].ConnectTimeout = Duration(1500 * time.Microsecond) }, "backends[1].connect_timeout"},
		{"no user", func(c *Config) { c.Global.User = "" }, "global.user"},
		{"no runtime socket", func(c *Config) { c.Global.RuntimeSocket = "" }, "global.runtime_socket"},
		{"relative socket", func(c *Config) { c.Global.RuntimeSocket = "run/h.sock" }, "global.runtime_socket"},
		{"space in path", func(c *Config) { c.Global.Chroot = "/var/my empty" }, "global.chroot"},
		{"dotdot in path", func(c *Config) { c.Global.Chroot = "/var/../etc" }, "global.chroot"},
		{"tls 1.1", func(c *Config) { c.Global.TLSMinVersion = "1.1" }, "global.tls_min_version"},
		{"sub-ms timeout", func(c *Config) { c.Defaults.Client = Duration(1500 * time.Microsecond) }, "defaults.client"},
		{"negative timeout", func(c *Config) { c.Defaults.Server = Duration(-time.Second) }, "defaults.server"},
		{"reserved name", func(c *Config) { c.Backends[0].Name = "_refuse_http" }, "backends[0].name"},
		{"name with space", func(c *Config) { c.Frontends[0].Name = "web front" }, "frontends[0].name"},
		{"no binds", func(c *Config) { c.Frontends[0].Binds = nil }, "frontends[0].binds"},
		{"port zero", func(c *Config) { c.Frontends[0].Binds[0].Address = netip.MustParseAddrPort("127.0.0.1:0") }, "frontends[0].binds[0].address"},
		{"tls on tcp", func(c *Config) {
			c.Frontends[2].Binds[0].TLS = &BindTLS{Certificates: []string{"/c.pem"}}
		}, "frontends[2].binds[0].tls"},
		{"no certificate", func(c *Config) { c.Frontends[0].Binds[1].TLS.Certificates = nil }, "frontends[0].binds[1].tls.certificates"},
		{"host bits", func(c *Config) {
			c.Frontends[1].AllowedSources = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/8")}
		}, "frontends[1].allowed_sources[0]"},
		{"upper-case host", func(c *Config) { c.Frontends[0].Routes[0].Hosts = []string{"A.test"} }, "frontends[0].routes[0].hosts[0]"},
		{"host with port", func(c *Config) { c.Frontends[0].Routes[0].Hosts = []string{"a.test:80"} }, "frontends[0].routes[0].hosts[0]"},
		{"wildcard host", func(c *Config) { c.Frontends[0].Routes[0].Hosts = []string{"*.test"} }, "frontends[0].routes[0].hosts[0]"},
		{"no hosts", func(c *Config) { c.Frontends[0].Routes[0].Hosts = nil }, "frontends[0].routes[0].hosts"},
		{"path with space", func(c *Config) { c.Frontends[0].Routes[1].PathPrefix = "/a b" }, "frontends[0].routes[1]"},
		{"path with quote", func(c *Config) { c.Frontends[0].Routes[1].PathPrefix = `/a"b` }, "frontends[0].routes[1]"},
		{"path with hash", func(c *Config) { c.Frontends[0].Routes[1].PathPrefix = "/a#b" }, "frontends[0].routes[1]"},
		{"path with percent", func(c *Config) { c.Frontends[0].Routes[1].PathPrefix = "/a%20" }, "frontends[0].routes[1]"},
		{"path with dollar", func(c *Config) { c.Frontends[0].Routes[1].PathPrefix = "/${HOME}" }, "frontends[0].routes[1]"},
		{"relative path", func(c *Config) { c.Frontends[0].Routes[1].PathPrefix = "api/" }, "frontends[0].routes[1]"},
		{"prefix and exact", func(c *Config) { c.Frontends[0].Routes[1].PathExact = "/x" }, "frontends[0].routes[1]"},
		{"unknown backend", func(c *Config) { c.Frontends[0].Routes[0].Backend = "nope" }, "frontends[0].routes[0].backend"},
		{"tcp backend for http", func(c *Config) { c.Frontends[0].Routes[0].Backend = "tcp-a" }, "frontends[0].routes[0].backend"},
		{"tcp without default", func(c *Config) { c.Frontends[2].DefaultBackend = "" }, "frontends[2].default_backend"},
		{"routes on tcp", func(c *Config) { c.Frontends[2].Routes = []Route{{ID: "x", Hosts: []string{"x"}, Backend: "tcp-a"}} }, "frontends[2].routes"},
		{"no servers", func(c *Config) { c.Backends[0].Servers = nil }, "backends[0].servers"},
		{"weight", func(c *Config) { c.Backends[0].Servers[0].Weight = 300 }, "backends[0].servers[0].weight"},
		{"unspecified server", func(c *Config) {
			c.Backends[0].Servers[0].Address = netip.MustParseAddrPort("0.0.0.0:80")
		}, "backends[0].servers[0].address"},
		{"state", func(c *Config) { c.Backends[0].Servers[0].State = "down" }, "backends[0].servers[0].state"},
		{"http check without path", func(c *Config) { c.Backends[0].Health.Path = "" }, "backends[0].health.path"},
		{"tcp check with path", func(c *Config) { c.Backends[2].Health.Path = "/x" }, "backends[2].health"},
		{"bad status", func(c *Config) { c.Backends[0].Health.ExpectStatus = 99 }, "backends[0].health.expect_status"},
		{"fast interval", func(c *Config) { c.Backends[0].Health.Interval = Duration(time.Millisecond) }, "backends[0].health.interval"},
		{"tls without ca", func(c *Config) { c.Backends[2].TLS.CAFile = "" }, "backends[2].tls.ca_file"},
		{"tls bad name", func(c *Config) { c.Backends[2].TLS.ServerName = "" }, "backends[2].tls.server_name"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := sample()
			tc.change(c)
			err := Validate(c)
			var ve *ValidationError
			if !errors.As(err, &ve) || !errors.Is(err, ErrInvalid) {
				t.Fatalf("err = %v, want a ValidationError wrapping ErrInvalid", err)
			}
			found := false
			for _, p := range ve.Problems {
				if p.Field == tc.field {
					found = true
				}
			}
			if !found {
				t.Errorf("no problem at %s: %v", tc.field, err)
			}
			if _, err := Render(c); err == nil {
				t.Error("Render accepted a model Validate refused")
			}
		})
	}
}

func TestValidateConflicts(t *testing.T) {
	cases := map[string]func(c *Config){
		"same route twice": func(c *Config) {
			c.Frontends[0].Routes = append(c.Frontends[0].Routes, Route{ID: "a2", Hosts: []string{"a.test"}, Backend: "b"})
		},
		"same bind twice": func(c *Config) { c.Frontends[1].Binds[0].Address = c.Frontends[0].Binds[0].Address },
		"name shared": func(c *Config) {
			b := c.Backends[0]
			b.Name = "web"
			c.Backends = append(c.Backends, b)
		},
		"route id twice": func(c *Config) { c.Frontends[0].Routes[1].ID = "a" },
		"server twice":   func(c *Config) { c.Backends[1].Servers[1].Name = "B1" },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			c := sample()
			change(c)
			if err := Validate(c); !errors.Is(err, ErrConflict) {
				t.Errorf("err = %v, want ErrConflict", err)
			}
		})
	}
	// Same match with another priority is a precedence, not a conflict.
	c := sample()
	c.Frontends[0].Routes = append(c.Frontends[0].Routes, Route{ID: "a2", Hosts: []string{"a.test"}, Backend: "b", Priority: 1})
	if err := Validate(c); err != nil {
		t.Error(err)
	}
}

func TestValidateReportsAll(t *testing.T) {
	c := sample()
	c.Global.User = ""
	c.Backends[0].Servers[0].Weight = -1
	err := Validate(c)
	if err == nil || !strings.Contains(err.Error(), "global.user") || !strings.Contains(err.Error(), "backends[0].servers[0].weight") {
		t.Errorf("not every problem reported: %v", err)
	}
}
