// Package haproxy drives HAProxy on FreeBSD from Go: it renders
// haproxy.cfg from a typed model, validates it with the installed binary,
// activates it through the master process with a known outcome, restores
// the previous configuration, and observes and drains servers over the
// Runtime API.
//
// The model covers a qualified subset: HTTP/1.1 and TCP frontends, TLS
// termination, host and path routes, verified TLS to servers, health
// checks. Every value is validated and rendered unquoted; a value that
// would need escaping is refused. Requests no route matches are refused
// with 404, and forwarding headers from clients are replaced unless the
// client is a trusted upstream.
//
// A typical cycle:
//
//	r, err := haproxy.Render(&cfg)       // ErrInvalid or ErrConflict: nothing to do
//	d := &haproxy.Deployer{Binary: haproxy.DefaultBinary, ConfigPath: "/usr/local/etc/haproxy.conf",
//		Master: haproxy.Master{Socket: "/var/run/haproxy-master.sock"}}
//	a, err := d.Activate(ctx, r)         // applied, or refused with nothing changed
//
// See docs/design.md for the decisions behind the model.
package haproxy
