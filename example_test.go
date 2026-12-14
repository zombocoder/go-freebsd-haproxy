package haproxy

import (
	"net/netip"
	"time"
)

// sample is the model used by the golden and live tests: the R0 lab's
// topology (two HTTP backends by host and path, TLS termination, verified
// TLS to a server, a TCP relay), plus M2: JSON logs over UDP, limits,
// IPv6, a backend with a static balance algorithm.
func sample() *Config {
	ap := netip.MustParseAddrPort
	return &Config{
		Global: Global{
			User: "www", Group: "www", Chroot: "/var/empty",
			RuntimeSocket: "/var/run/haproxy.sock",
			Log:           &Log{Address: ap("127.0.0.1:5514"), Format: LogJSON},
		},
		Frontends: []Frontend{
			{
				Name: "web", Mode: ModeHTTP,
				Binds: []Bind{
					{Address: ap("127.0.0.1:8080")},
					{Address: ap("127.0.0.1:8443"), TLS: &BindTLS{Certificates: []string{"/usr/local/etc/haproxy/gw.test.pem"}}},
				},
				Routes: []Route{
					{ID: "a", Hosts: []string{"a.test"}, Backend: "a"},
					{ID: "b-api", Hosts: []string{"b.test"}, PathPrefix: "/api/", Backend: "b"},
					{ID: "b-health", Hosts: []string{"b.test"}, PathExact: "/api/health", Backend: "a", Priority: 0},
				},
				TrustForwarded: []netip.Prefix{netip.MustParsePrefix("10.20.0.0/24")},
			},
			{
				Name: "upstream", Mode: ModeHTTP,
				Binds:          []Bind{{Address: ap("127.0.0.1:8091")}},
				DefaultBackend: "tlsok",
				AllowedSources: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")},
			},
			{
				Name: "tcp", Mode: ModeTCP, ClientTimeout: Duration(time.Minute),
				Binds:          []Bind{{Address: ap("127.0.0.1:9000")}},
				DefaultBackend: "tcp-a",
				MaxConn:        100,
			},
			{
				Name: "limited", Mode: ModeHTTP,
				Binds:          []Bind{{Address: ap("127.0.0.1:8097")}},
				DefaultBackend: "a",
				Limits: &Limits{RequestRate: 3, MaxRequestBody: 100, SessionRate: 1000,
					Exempt: []netip.Prefix{netip.MustParsePrefix("10.30.0.0/24")}},
			},
			{
				Name: "tcp-limited", Mode: ModeTCP,
				Binds:          []Bind{{Address: ap("127.0.0.1:9001")}},
				DefaultBackend: "tcp-a",
				Limits:         &Limits{ConnectionRate: 3, Window: Duration(20 * time.Second)},
			},
			{
				Name: "web6", Mode: ModeHTTP,
				Binds:          []Bind{{Address: ap("[::1]:8096")}},
				DefaultBackend: "v6",
			},
		},
		Backends: []Backend{
			{
				Name: "a", Mode: ModeHTTP,
				Servers: []Server{{Name: "a1", Address: ap("127.0.0.11:8081")}},
				Health:  &HealthCheck{Type: CheckHTTP, Path: "/health", Interval: Duration(time.Second)},
			},
			{
				Name: "b", Mode: ModeHTTP, Balance: BalanceLeastConn, ServerTimeout: Duration(45 * time.Second), ConnectTimeout: Duration(3 * time.Second),
				Servers: []Server{
					{Name: "b1", Address: ap("127.0.0.12:8081"), Weight: 10},
					{Name: "b2", Address: ap("127.0.0.17:8081"), State: StateMaint},
				},
				Health: &HealthCheck{Type: CheckHTTP, Path: "/health", Host: "b.test", Rise: 1, Fall: 2},
			},
			{
				Name: "tlsok", Mode: ModeHTTP,
				Servers: []Server{{Name: "s", Address: ap("127.0.0.13:8444")}},
				TLS:     &ServerTLS{CAFile: "/usr/local/etc/haproxy/lab-ca.pem", ServerName: "backend.test"},
				Health:  &HealthCheck{Type: CheckTCP},
			},
			{
				Name: "tcp-a", Mode: ModeTCP,
				Servers: []Server{{Name: "a1", Address: ap("127.0.0.11:8081"), MaxConn: 50}},
			},
			{
				Name: "v6", Mode: ModeHTTP,
				Servers: []Server{{Name: "v6a", Address: ap("[fd00::11]:8081")}},
				Health:  &HealthCheck{Type: CheckHTTP, Path: "/health"},
			},
			{
				Name: "src", Mode: ModeHTTP, Balance: BalanceSource,
				Servers: []Server{{Name: "s1", Address: ap("127.0.0.12:8081")}},
			},
		},
	}
}
