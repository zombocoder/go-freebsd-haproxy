package haproxy

import (
	"net/netip"
	"time"
)

// Duration is a time.Duration that reads and writes as text ("2s",
// "1m30s") in JSON.
type Duration time.Duration

// MarshalText writes the duration as time.Duration.String does.
func (d Duration) MarshalText() ([]byte, error) { return []byte(time.Duration(d).String()), nil }

// UnmarshalText reads a duration as time.ParseDuration does.
func (d *Duration) UnmarshalText(b []byte) error {
	v, err := time.ParseDuration(string(b))
	if err != nil {
		return err
	}
	*d = Duration(v)
	return nil
}

func (d Duration) String() string { return time.Duration(d).String() }

// Config is the whole proxy: what Render turns into haproxy.cfg. Only
// the subset below is modelled; anything else is not rendered.
type Config struct {
	Global    Global     `json:"global"`
	Defaults  Defaults   `json:"defaults"`
	Frontends []Frontend `json:"frontends"`
	Backends  []Backend  `json:"backends"`
}

// Global holds process-wide settings.
type Global struct {
	// User and Group the workers run as after binding. Required: HAProxy
	// is never left running as root.
	User  string `json:"user"`
	Group string `json:"group"`
	// Chroot is the directory the workers are confined to, typically
	// an empty one such as /var/empty. Empty means no chroot.
	Chroot string `json:"chroot,omitempty"`
	// MaxConn caps concurrent connections for the process (0: 4096).
	MaxConn int `json:"max_conn,omitempty"`
	// RuntimeSocket is the stats socket for the Runtime API, created with
	// mode 0600 and level admin (required).
	RuntimeSocket string `json:"runtime_socket"`
	// HardStopAfter bounds how long an old worker may keep serving
	// connections after a reload (0: 30s).
	HardStopAfter Duration `json:"hard_stop_after,omitempty"`
	// TLSMinVersion is the lowest TLS version for listeners and servers:
	// "1.2" (default) or "1.3".
	TLSMinVersion string `json:"tls_min_version,omitempty"`
	// Log, when set, sends one line per request or connection to syslog.
	Log *Log `json:"log,omitempty"`
}

// Log is where and how HAProxy logs. Exactly one of Address and Path.
type Log struct {
	// Address of a syslog server over UDP, such as 127.0.0.1:514 (on
	// FreeBSD syslogd must accept it: syslogd_flags="-a 127.0.0.1",
	// not -s).
	Address netip.AddrPort `json:"address,omitzero"`
	// Path of a local datagram socket such as /var/run/log. Refused with
	// Global.Chroot: the workers resolve it inside the chroot.
	Path string `json:"path,omitempty"`
	// Facility (default local0): kern, user, mail, daemon, auth, syslog,
	// lpr, news, uucp, cron, auth2, ftp, ntp, audit, alert, cron2,
	// local0-local7.
	Facility string `json:"facility,omitempty"`
	// Level is the most verbose severity sent (default info).
	Level string `json:"level,omitempty"`
	// Format of request lines: LogHTTP (default) or LogJSON.
	Format LogFormat `json:"format,omitempty"`
}

// LogFormat is the format of the per-request log line.
type LogFormat string

// Log formats.
const (
	// LogHTTP is HAProxy's standard format (option httplog, tcplog).
	LogHTTP LogFormat = "http"
	// LogJSON is one JSON object per line with fixed keys: client_ip,
	// client_port, frontend, backend, server, termination, bytes,
	// time_total; for HTTP also host (as routed), method, path (without
	// the query string), status, time_response.
	LogJSON LogFormat = "json"
)

// Defaults holds timeouts shared by every proxy. Zero values take the
// documented defaults.
type Defaults struct {
	// Connect: establishing a connection to a server (0: 5s).
	Connect Duration `json:"connect,omitempty"`
	// Client and Server: inactivity on either side (0: 30s each).
	Client Duration `json:"client,omitempty"`
	Server Duration `json:"server,omitempty"`
	// HTTPRequest: receiving the whole request head (0: 10s); bounds slow
	// clients.
	HTTPRequest Duration `json:"http_request,omitempty"`
	// HTTPKeepAlive: idle time between requests on one connection (0: 10s).
	HTTPKeepAlive Duration `json:"http_keep_alive,omitempty"`
	// Queue: waiting for a free server slot (0: 5s).
	Queue Duration `json:"queue,omitempty"`
}

// Mode is how a proxy treats traffic.
type Mode string

// Modes.
const (
	// ModeHTTP parses HTTP/1.1: routes, header policy, HTTP checks.
	ModeHTTP Mode = "http"
	// ModeTCP forwards bytes without parsing (TLS passthrough included).
	ModeTCP Mode = "tcp"
)

// Frontend is one listener (or a few sharing routes).
type Frontend struct {
	// Name is the proxy's name in HAProxy: letters, digits, '.', '-', '_',
	// starting with a letter or digit.
	Name  string `json:"name"`
	Mode  Mode   `json:"mode"`
	Binds []Bind `json:"binds"`
	// AllowedSources, when not empty, is the only client networks whose
	// connections are accepted; others are closed before any data.
	AllowedSources []netip.Prefix `json:"allowed_sources,omitempty"`
	// MaxConn caps this frontend's concurrent connections (0: no own cap).
	MaxConn int `json:"max_conn,omitempty"`
	// Routes select a backend for an HTTP request (ModeHTTP only).
	Routes []Route `json:"routes,omitempty"`
	// DefaultBackend receives what no route matches. Empty in ModeHTTP:
	// such requests are refused with 404. Required in ModeTCP.
	DefaultBackend string `json:"default_backend,omitempty"`
	// TrustForwarded keeps X-Forwarded-For, X-Real-IP and Forwarded from
	// clients in these networks (a trusted upstream proxy). Otherwise
	// they are removed and X-Forwarded-For is set to the client address.
	TrustForwarded []netip.Prefix `json:"trust_forwarded,omitempty"`
	// Limits, when set, bound what one client may do.
	Limits *Limits `json:"limits,omitempty"`
	// ClientTimeout overrides Defaults.Client for this frontend: client
	// inactivity (0: the default).
	ClientTimeout Duration `json:"client_timeout,omitempty"`
}

// Limits protect a frontend. Rates are counted per client address over
// Window; the counters live in the running worker and start again after
// a reload.
type Limits struct {
	// ConnectionRate: connections from one address per Window; more are
	// closed at once (0: no limit).
	ConnectionRate int `json:"connection_rate,omitempty"`
	// RequestRate: HTTP requests from one address per Window; more are
	// answered with 429 (0: no limit; mode http only).
	RequestRate int `json:"request_rate,omitempty"`
	// Window of the rates (0: 10s; 1s-1h, whole seconds).
	Window Duration `json:"window,omitempty"`
	// TrackedClients is how many addresses are counted at once (0:
	// 100000); the least recently seen are forgotten first.
	TrackedClients int `json:"tracked_clients,omitempty"`
	// Exempt networks are not counted (monitoring, trusted upstreams).
	Exempt []netip.Prefix `json:"exempt,omitempty"`
	// SessionRate caps new sessions per second for the whole frontend;
	// more wait in the kernel's accept queue (0: no cap).
	SessionRate int `json:"session_rate,omitempty"`
	// MaxRequestBody refuses requests whose Content-Length is larger
	// with 413 (0: no limit; mode http only). Chunked bodies carry no
	// length and are not bounded by it.
	MaxRequestBody int64 `json:"max_request_body,omitempty"`
}

// Bind is one listening address.
type Bind struct {
	Address netip.AddrPort `json:"address"`
	// TLS, when set, terminates TLS on this address.
	TLS *BindTLS `json:"tls,omitempty"`
}

// BindTLS terminates TLS with one or more certificates; the client's SNI
// selects among them, the first is the default.
type BindTLS struct {
	// Certificates are absolute paths of PEM files holding the chain and
	// the private key (RSA or ECDSA).
	Certificates []string `json:"certificates"`
}

// Route sends matching requests to a backend.
type Route struct {
	// ID is unique within the frontend and names the route in errors.
	ID string `json:"id"`
	// Hosts the request's Host must equal, without port, case-insensitive.
	// Lower-case DNS names (A-labels for IDNs). At least one.
	Hosts []string `json:"hosts"`
	// PathPrefix or PathExact narrows the route; at most one is set. A
	// prefix "/api/" matches "/api/x", not "/api".
	PathPrefix string `json:"path_prefix,omitempty"`
	PathExact  string `json:"path_exact,omitempty"`
	// Priority orders routes: higher first (default 0).
	Priority int    `json:"priority,omitempty"`
	Backend  string `json:"backend"`
}

// Balance is a load-balancing algorithm.
type Balance string

// Balance algorithms.
const (
	BalanceRoundRobin Balance = "roundrobin"
	BalanceLeastConn  Balance = "leastconn"
	BalanceSource     Balance = "source"
)

// Backend is a pool of servers.
type Backend struct {
	Name    string   `json:"name"`
	Mode    Mode     `json:"mode"`
	Balance Balance  `json:"balance,omitempty"` // default round robin
	Servers []Server `json:"servers"`
	// Health, when set, checks every server; without it servers are
	// always considered up.
	Health *HealthCheck `json:"health,omitempty"`
	// TLS, when set, connects to every server over verified TLS.
	TLS *ServerTLS `json:"tls,omitempty"`
	// ServerTimeout and ConnectTimeout override Defaults.Server and
	// Defaults.Connect for this backend (0: the default).
	ServerTimeout  Duration `json:"server_timeout,omitempty"`
	ConnectTimeout Duration `json:"connect_timeout,omitempty"`
}

// ServerState is the administrative state of a server.
type ServerState string

// Server states.
const (
	// StateReady takes traffic.
	StateReady ServerState = "ready"
	// StateDrain takes no new connections, except persistent ones, and
	// keeps the existing ones.
	StateDrain ServerState = "drain"
	// StateMaint takes no traffic; health checks stop.
	StateMaint ServerState = "maint"
)

// Server is one backend member.
type Server struct {
	Name    string         `json:"name"`
	Address netip.AddrPort `json:"address"`
	// Weight 1-256 (0: 1).
	Weight int `json:"weight,omitempty"`
	// State at start (empty: ready).
	State ServerState `json:"state,omitempty"`
	// MaxConn caps connections to this server (0: no cap).
	MaxConn int `json:"max_conn,omitempty"`
}

// CheckType is the kind of health check.
type CheckType string

// Health check types.
const (
	CheckTCP  CheckType = "tcp"
	CheckHTTP CheckType = "http" // over TLS when the backend uses TLS
)

// HealthCheck probes every server of a backend.
type HealthCheck struct {
	Type CheckType `json:"type"`
	// Path and Host of the HTTP request (Host defaults to the server's
	// TLS name, else none). Path required for CheckHTTP.
	Path string `json:"path,omitempty"`
	Host string `json:"host,omitempty"`
	// ExpectStatus is the status that means healthy (0: 200).
	ExpectStatus int `json:"expect_status,omitempty"`
	// Interval between probes (0: 2s), Timeout of one probe (0: 1s).
	Interval Duration `json:"interval,omitempty"`
	Timeout  Duration `json:"timeout,omitempty"`
	// Rise and Fall: consecutive results to change state (0: 2 and 3).
	Rise int `json:"rise,omitempty"`
	Fall int `json:"fall,omitempty"`
}

// ServerTLS makes connections to servers use TLS that is verified: the
// certificate must chain to CAFile and name ServerName. There is no
// unverified mode.
type ServerTLS struct {
	// CAFile is the absolute path of the PEM bundle of trusted CAs.
	CAFile string `json:"ca_file"`
	// ServerName is sent as SNI and must be in the certificate.
	ServerName string `json:"server_name"`
}
