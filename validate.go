package haproxy

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"time"
)

// Every value reaches the configuration unquoted, so each is checked
// against a character set that needs no quoting or escaping in HAProxy's
// parser: no space, quote, backslash, '#', '$' or '%'. A value outside
// it is refused, never escaped.
var (
	reName    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`)
	reAccount = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	reFile    = regexp.MustCompile(`^/[A-Za-z0-9._@+/-]{1,1000}$`)
	reURLPath = regexp.MustCompile(`^/[A-Za-z0-9._~!&()*+,;=:@/-]{0,1000}$`)
	reLabel   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
)

// Validate checks a model completely and reports every problem at once.
// Render calls it; a model that passes renders a configuration HAProxy
// accepts (checked by the live tests).
func Validate(c *Config) error {
	v := &validator{}
	v.global(&c.Global)
	v.defaults(&c.Defaults)
	v.names(c)
	backends := map[string]*Backend{}
	for i := range c.Backends {
		b := &c.Backends[i]
		v.backend(fmt.Sprintf("backends[%d]", i), b)
		backends[b.Name] = b
	}
	binds := map[netip.AddrPort]string{}
	for i := range c.Frontends {
		v.frontend(fmt.Sprintf("frontends[%d]", i), &c.Frontends[i], backends, binds)
	}
	return v.err()
}

type validator struct {
	problems  []Problem
	conflicts int
}

func (v *validator) add(field, format string, args ...any) {
	v.problems = append(v.problems, Problem{Field: field, Message: fmt.Sprintf(format, args...)})
}

func (v *validator) conflict(field, format string, args ...any) {
	v.add(field, format, args...)
	v.conflicts++
}

func (v *validator) err() error {
	if len(v.problems) == 0 {
		return nil
	}
	return &ValidationError{Problems: v.problems, conflict: v.conflicts == len(v.problems)}
}

func (v *validator) file(field, path string, required bool) {
	switch {
	case path == "" && !required:
	case path == "":
		v.add(field, "required")
	case !reFile.MatchString(path) || strings.Contains(path, "/../") || strings.HasSuffix(path, "/..") || strings.Contains(path, "/./"):
		v.add(field, "%q is not an absolute path of letters, digits and . _ @ + / -", path)
	}
}

func (v *validator) duration(field string, dd Duration) {
	d := time.Duration(dd)
	if d < 0 || d%time.Millisecond != 0 {
		v.add(field, "%v is not a whole, non-negative number of milliseconds", d)
	}
	if d > 24*time.Hour {
		v.add(field, "%v is longer than 24h", d)
	}
}

func (v *validator) count(field string, n, max int) {
	if n < 0 || n > max {
		v.add(field, "%d is outside 0-%d", n, max)
	}
}

func (v *validator) prefix(field string, p netip.Prefix) {
	if !p.IsValid() {
		v.add(field, "not a valid prefix")
	} else if p != p.Masked() {
		v.add(field, "%v has host bits set (use %v)", p, p.Masked())
	}
}

func (v *validator) global(g *Global) {
	if !reAccount.MatchString(g.User) {
		v.add("global.user", "%q is not a user name (required: HAProxy never keeps running as root)", g.User)
	}
	if g.User == "root" {
		v.add("global.user", "root is refused")
	}
	if !reAccount.MatchString(g.Group) {
		v.add("global.group", "%q is not a group name (required)", g.Group)
	}
	v.file("global.chroot", g.Chroot, false)
	v.file("global.runtime_socket", g.RuntimeSocket, true)
	v.count("global.max_conn", g.MaxConn, 1<<22)
	v.duration("global.hard_stop_after", g.HardStopAfter)
	switch g.TLSMinVersion {
	case "", "1.2", "1.3":
	default:
		v.add("global.tls_min_version", "%q is not 1.2 or 1.3", g.TLSMinVersion)
	}
	if l := g.Log; l != nil {
		switch {
		case l.Address.IsValid() == (l.Path != ""):
			v.add("global.log", "exactly one of address and path is required")
		case l.Address.IsValid():
			if l.Address.Port() == 0 || l.Address.Addr().IsUnspecified() || l.Address.Addr().Zone() != "" {
				v.add("global.log.address", "%v is not a host address with a port", l.Address)
			}
		default:
			v.file("global.log.path", l.Path, true)
			if g.Chroot != "" {
				v.add("global.log.path", "a socket path is resolved inside the chroot %s; use a UDP address", g.Chroot)
			}
		}
		if l.Facility != "" && !logFacilities[l.Facility] {
			v.add("global.log.facility", "%q is not a syslog facility", l.Facility)
		}
		if l.Level != "" && !logLevels[l.Level] {
			v.add("global.log.level", "%q is not a syslog level (emerg alert crit err warning notice info debug)", l.Level)
		}
		if l.Format != "" && l.Format != LogHTTP && l.Format != LogJSON {
			v.add("global.log.format", "%q is not http or json", l.Format)
		}
	}
}

var logFacilities = map[string]bool{}
var logLevels = map[string]bool{}

func init() {
	for _, f := range strings.Fields("kern user mail daemon auth syslog lpr news uucp cron auth2 ftp ntp audit alert cron2 local0 local1 local2 local3 local4 local5 local6 local7") {
		logFacilities[f] = true
	}
	for _, l := range strings.Fields("emerg alert crit err warning notice info debug") {
		logLevels[l] = true
	}
}

func (v *validator) limits(at string, mode Mode, l *Limits) {
	v.count(at+".connection_rate", l.ConnectionRate, 1<<24)
	v.count(at+".request_rate", l.RequestRate, 1<<24)
	v.count(at+".tracked_clients", l.TrackedClients, 1<<24)
	v.count(at+".session_rate", l.SessionRate, 1<<24)
	if w := time.Duration(l.Window); w != 0 && (w < time.Second || w > time.Hour || w%time.Second != 0) {
		v.add(at+".window", "%v is not a whole number of seconds between 1s and 1h", w)
	}
	if l.MaxRequestBody < 0 || l.MaxRequestBody > 1<<50 {
		v.add(at+".max_request_body", "%d is outside 0-2^50", l.MaxRequestBody)
	}
	if mode == ModeTCP && (l.RequestRate != 0 || l.MaxRequestBody != 0) {
		v.add(at, "request_rate and max_request_body need mode http")
	}
	for i, p := range l.Exempt {
		v.prefix(fmt.Sprintf("%s.exempt[%d]", at, i), p)
	}
	if l.ConnectionRate == 0 && l.RequestRate == 0 && l.SessionRate == 0 && l.MaxRequestBody == 0 {
		v.add(at, "no limit is set")
	}
}

func (v *validator) defaults(d *Defaults) {
	v.duration("defaults.connect", d.Connect)
	v.duration("defaults.client", d.Client)
	v.duration("defaults.server", d.Server)
	v.duration("defaults.http_request", d.HTTPRequest)
	v.duration("defaults.http_keep_alive", d.HTTPKeepAlive)
	v.duration("defaults.queue", d.Queue)
}

// names: proxy names are unique across frontends and backends, and the
// names starting with '_' are the library's own.
func (v *validator) names(c *Config) {
	seen := map[string]string{}
	check := func(field, name string) {
		if !reName.MatchString(name) {
			v.add(field, "%q is not a name (letters, digits, . _ -; starting with a letter or digit; at most 63)", name)
			return
		}
		if prev, ok := seen[strings.ToLower(name)]; ok {
			v.conflict(field, "%q is also the name of %s", name, prev)
			return
		}
		seen[strings.ToLower(name)] = field
	}
	for i, f := range c.Frontends {
		check(fmt.Sprintf("frontends[%d].name", i), f.Name)
	}
	for i, b := range c.Backends {
		check(fmt.Sprintf("backends[%d].name", i), b.Name)
	}
}

func (v *validator) mode(field string, m Mode) {
	if m != ModeHTTP && m != ModeTCP {
		v.add(field, "%q is not http or tcp", m)
	}
}

func (v *validator) host(field, h string) {
	if len(h) == 0 || len(h) > 253 {
		v.add(field, "%q is not a host name", h)
		return
	}
	for _, l := range strings.Split(h, ".") {
		if !reLabel.MatchString(l) {
			v.add(field, "%q is not a lower-case DNS name (A-labels for IDNs; no port, no wildcard)", h)
			return
		}
	}
}

func (v *validator) frontend(at string, f *Frontend, backends map[string]*Backend, binds map[netip.AddrPort]string) {
	v.mode(at+".mode", f.Mode)
	if len(f.Binds) == 0 {
		v.add(at+".binds", "at least one bind is required")
	}
	for i, b := range f.Binds {
		bf := fmt.Sprintf("%s.binds[%d]", at, i)
		if !b.Address.IsValid() || b.Address.Port() == 0 {
			v.add(bf+".address", "an address with a port is required")
		} else if b.Address.Addr().Zone() != "" {
			v.add(bf+".address", "zoned addresses are not supported")
		} else if prev, ok := binds[b.Address]; ok {
			v.conflict(bf+".address", "%v is also bound by %s", b.Address, prev)
		} else {
			binds[b.Address] = bf
		}
		if b.TLS != nil {
			if f.Mode == ModeTCP {
				v.add(bf+".tls", "TLS termination needs mode http (tcp forwards TLS untouched)")
			}
			if len(b.TLS.Certificates) == 0 {
				v.add(bf+".tls.certificates", "at least one certificate is required")
			}
			for j, c := range b.TLS.Certificates {
				v.file(fmt.Sprintf("%s.tls.certificates[%d]", bf, j), c, true)
			}
		}
	}
	for i, p := range f.AllowedSources {
		v.prefix(fmt.Sprintf("%s.allowed_sources[%d]", at, i), p)
	}
	for i, p := range f.TrustForwarded {
		v.prefix(fmt.Sprintf("%s.trust_forwarded[%d]", at, i), p)
	}
	if len(f.TrustForwarded) > 0 && f.Mode != ModeHTTP {
		v.add(at+".trust_forwarded", "only for mode http")
	}
	v.count(at+".max_conn", f.MaxConn, 1<<22)
	v.duration(at+".client_timeout", f.ClientTimeout)
	if f.Limits != nil {
		v.limits(at+".limits", f.Mode, f.Limits)
	}

	useBackend := func(field, name string) {
		b, ok := backends[name]
		switch {
		case !ok:
			v.add(field, "no backend %q", name)
		case b.Mode != f.Mode:
			v.add(field, "backend %q has mode %s, the frontend %s", name, b.Mode, f.Mode)
		}
	}
	switch {
	case f.DefaultBackend != "":
		useBackend(at+".default_backend", f.DefaultBackend)
	case f.Mode == ModeTCP:
		v.add(at+".default_backend", "required for mode tcp")
	}
	if f.Mode == ModeTCP && len(f.Routes) > 0 {
		v.add(at+".routes", "routes need mode http")
	}

	ids := map[string]bool{}
	type key struct {
		prio int
		host string
		kind byte
		path string
	}
	matches := map[key]string{}
	for i, r := range f.Routes {
		rf := fmt.Sprintf("%s.routes[%d]", at, i)
		if !reName.MatchString(r.ID) {
			v.add(rf+".id", "%q is not an identifier", r.ID)
		} else if ids[r.ID] {
			v.conflict(rf+".id", "%q is used twice", r.ID)
		}
		ids[r.ID] = true
		if len(r.Hosts) == 0 {
			v.add(rf+".hosts", "at least one host is required")
		}
		kind, path := byte('h'), ""
		switch {
		case r.PathPrefix != "" && r.PathExact != "":
			v.add(rf, "path_prefix and path_exact are exclusive")
		case r.PathPrefix != "":
			kind, path = 'p', r.PathPrefix
		case r.PathExact != "":
			kind, path = 'e', r.PathExact
		}
		if path != "" && !reURLPath.MatchString(path) {
			v.add(rf, "path %q is not an absolute URL path without spaces, quotes, '#', '$', '%%' or '\\'", path)
		}
		if r.Priority < -1000 || r.Priority > 1000 {
			v.add(rf+".priority", "%d is outside -1000-1000", r.Priority)
		}
		useBackend(rf+".backend", r.Backend)
		for j, h := range r.Hosts {
			v.host(fmt.Sprintf("%s.hosts[%d]", rf, j), h)
			k := key{r.Priority, h, kind, path}
			if prev, ok := matches[k]; ok {
				v.conflict(rf, "matches exactly what %s matches (host %s)", prev, h)
			} else {
				matches[k] = rf
			}
		}
	}
}

func (v *validator) backend(at string, b *Backend) {
	v.duration(at+".server_timeout", b.ServerTimeout)
	v.duration(at+".connect_timeout", b.ConnectTimeout)
	v.mode(at+".mode", b.Mode)
	switch b.Balance {
	case "", BalanceRoundRobin, BalanceLeastConn, BalanceSource:
	default:
		v.add(at+".balance", "%q is not roundrobin, leastconn or source", b.Balance)
	}
	if len(b.Servers) == 0 {
		v.add(at+".servers", "at least one server is required")
	}
	names := map[string]bool{}
	for i, s := range b.Servers {
		sf := fmt.Sprintf("%s.servers[%d]", at, i)
		if !reName.MatchString(s.Name) {
			v.add(sf+".name", "%q is not a name", s.Name)
		} else if names[strings.ToLower(s.Name)] {
			v.conflict(sf+".name", "%q is used twice in the backend", s.Name)
		}
		names[strings.ToLower(s.Name)] = true
		if !s.Address.IsValid() || s.Address.Port() == 0 || s.Address.Addr().IsUnspecified() {
			v.add(sf+".address", "an address with a port is required")
		} else if s.Address.Addr().Zone() != "" {
			v.add(sf+".address", "zoned addresses are not supported")
		}
		if s.Weight < 0 || s.Weight > 256 {
			v.add(sf+".weight", "%d is outside 1-256", s.Weight)
		}
		switch s.State {
		case "", StateReady, StateDrain, StateMaint:
		default:
			v.add(sf+".state", "%q is not ready, drain or maint", s.State)
		}
		v.count(sf+".max_conn", s.MaxConn, 1<<22)
	}
	if h := b.Health; h != nil {
		hf := at + ".health"
		switch h.Type {
		case CheckTCP:
			if h.Path != "" || h.Host != "" || h.ExpectStatus != 0 {
				v.add(hf, "path, host and expect_status are for http checks")
			}
		case CheckHTTP:
			if !reURLPath.MatchString(h.Path) {
				v.add(hf+".path", "%q is not an absolute URL path without spaces, quotes, '#', '$', '%%' or '\\'", h.Path)
			}
			if h.Host != "" {
				v.host(hf+".host", h.Host)
			}
			if h.ExpectStatus != 0 && (h.ExpectStatus < 100 || h.ExpectStatus > 599) {
				v.add(hf+".expect_status", "%d is not an HTTP status", h.ExpectStatus)
			}
		default:
			v.add(hf+".type", "%q is not tcp or http", h.Type)
		}
		v.duration(hf+".interval", h.Interval)
		v.duration(hf+".timeout", h.Timeout)
		if h.Interval != 0 && time.Duration(h.Interval) < 100*time.Millisecond {
			v.add(hf+".interval", "%v is shorter than 100ms", h.Interval)
		}
		v.count(hf+".rise", h.Rise, 100)
		v.count(hf+".fall", h.Fall, 100)
	}
	if t := b.TLS; t != nil {
		v.file(at+".tls.ca_file", t.CAFile, true)
		v.host(at+".tls.server_name", t.ServerName)
	}
}
