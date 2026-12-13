# go-freebsd-haproxy

[![CI](https://github.com/zombocoder/go-freebsd-haproxy/actions/workflows/ci.yml/badge.svg)](https://github.com/zombocoder/go-freebsd-haproxy/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/zombocoder/go-freebsd-haproxy.svg)](https://pkg.go.dev/github.com/zombocoder/go-freebsd-haproxy)
[![License](https://img.shields.io/badge/license-BSD--2--Clause-green.svg)](LICENSE)
[![Go Version](https://img.shields.io/badge/Go-%3E%3D1.26-00ADD8.svg)](https://golang.org/)

Drive HAProxy on FreeBSD from Go. The library:

- renders `haproxy.cfg` from a typed model;
- checks it with the installed binary;
- activates it through the master process, with a known outcome;
- restores the previous configuration;
- observes and drains servers over the Runtime API.

It is pure Go with no cgo and no shell. The only program it runs is
`haproxy` itself.

- **A model, not a template.** Frontends, binds, TLS termination, host
  and path routes, backends, servers, health checks and verified TLS to
  servers. Every value is validated, and every problem is reported at
  once. A value that would need quoting or escaping is refused, never
  escaped.
- **Safe by default.** The rendered configuration has these properties:
  - A request that no route matches is refused with 404.
  - A request with two Host headers is refused with 400.
  - Forwarding headers sent by clients (`X-Forwarded-*`, `Forwarded`,
    `X-Real-IP`, `True-Client-IP` and others) are removed, unless the
    client is a trusted upstream.
  - Routes match the Host header without its port and in any case.
  - Connections to servers check the certificate's name.
  - TLS starts at 1.2.
- **Deterministic.** The same model renders the same bytes. The digest
  of the file says whether anything would change.
- **A known outcome.** `Activate` returns one of three outcomes:
  - **applied:** the check passed, the master reported a successful
    reload, and a new worker is running.
  - **unchanged:** the file already holds this configuration.
  - **refused:** the check or the reload refused the configuration.
    The previous file is put back and the previous workers keep
    serving.

  A reload whose answer was lost is reported as `ErrIndeterminate`. It
  is never assumed to have worked.
- **Reloads without cutting connections.** HAProxy runs in master-worker
  mode, so in-flight responses finish on the old worker.
- **No reload when only servers change.** Adding, draining, reweighting
  or removing servers goes through the Runtime API and the file is
  written to match; anything HAProxy refuses falls back to a reload.
  Certificates are replaced in the running worker too.
- **Limits and logs.** Connection and request rates per client, body
  size, and one JSON log line per request.

> **Status:** milestones 1 and 2 of the [plan](FEATURES.md): model,
> rendering, check, activation (reload or runtime), restore,
> certificates, limits, logs, the Runtime API and the CLI, with live
> tests on FreeBSD 15.1 (and 14.5 in CI).

## Requirements

- FreeBSD 14.x or 15.x (amd64, arm64). Tested on 14.5 and 15.1.
- HAProxy 2.7 or later from packages (`pkg install haproxy`).
  Qualified with 3.4.4.
- HAProxy started in master-worker mode with a master socket. Use
  `Binary.Start`, or add `-W -S /var/run/haproxy-master.sock,mode,600`
  to the service flags.
- Go 1.26 or later.

## Quick start

```go
cfg := haproxy.Config{
	Global: haproxy.Global{User: "www", Group: "www", Chroot: "/var/empty",
		RuntimeSocket: "/var/run/haproxy.sock"},
	Frontends: []haproxy.Frontend{{
		Name: "web", Mode: haproxy.ModeHTTP,
		Binds: []haproxy.Bind{
			{Address: netip.MustParseAddrPort("192.0.2.10:80")},
			{Address: netip.MustParseAddrPort("192.0.2.10:443"),
				TLS: &haproxy.BindTLS{Certificates: []string{"/usr/local/etc/ssl/site.pem"}}},
		},
		Routes: []haproxy.Route{
			{ID: "app", Hosts: []string{"app.example.com"}, Backend: "app"},
			{ID: "api", Hosts: []string{"app.example.com"}, PathPrefix: "/api/", Backend: "api"},
		},
	}},
	Backends: []haproxy.Backend{
		{Name: "app", Mode: haproxy.ModeHTTP, // roundrobin: servers change without a reload
			Servers: []haproxy.Server{{Name: "app1", Address: netip.MustParseAddrPort("10.0.0.11:8080")}},
			Health:  &haproxy.HealthCheck{Type: haproxy.CheckHTTP, Path: "/health"}},
		{Name: "api", Mode: haproxy.ModeHTTP, Balance: haproxy.BalanceLeastConn,
			Servers: []haproxy.Server{{Name: "api1", Address: netip.MustParseAddrPort("10.0.0.21:8443")}},
			TLS:     &haproxy.ServerTLS{CAFile: "/usr/local/etc/ssl/internal-ca.pem", ServerName: "api.internal"}},
	},
}

r, err := haproxy.Render(&cfg) // ErrInvalid or ErrConflict: every problem listed
if err != nil {
	log.Fatal(err)
}
d := &haproxy.Deployer{
	Binary:     haproxy.DefaultBinary,
	ConfigPath: "/usr/local/etc/haproxy.conf",
	Master:     haproxy.Master{Socket: "/var/run/haproxy-master.sock"},
	Runtime:    haproxy.Runtime{Socket: "/var/run/haproxy.sock"}, // optional
}
a, err := d.Activate(ctx, r)
switch {
case err == nil:
	log.Printf("%s by %s %s", a.Outcome, a.Method, a.Digest) // applied or unchanged; runtime or reload
case errors.Is(err, haproxy.ErrInvalid):
	log.Printf("refused, nothing changed: %v %v", a.Check.Alerts, a.Reload)
case errors.Is(err, haproxy.ErrIndeterminate):
	// Read the state again: d.Active(), d.Master.Processes(ctx).
}

// Take a server out of rotation; established connections stay.
rt := haproxy.Runtime{Socket: "/var/run/haproxy.sock"}
err = rt.SetServerState(ctx, "app", "app1", haproxy.StateDrain)
```

## haproxyctl

```sh
haproxyctl capabilities                           # version, TLS library, features
haproxyctl render --file model.json               # the configuration, to stdout
haproxyctl check --config /usr/local/etc/haproxy.conf
haproxyctl activate --file model.json             # plan: check, and say what would change
haproxyctl activate --file model.json --apply     # activate
haproxyctl restore --apply                        # back to the previous configuration
haproxyctl status                                 # frontends, backends, servers, checks
haproxyctl processes                              # master and workers
haproxyctl server app/app1 drain                  # ready | drain | maint
haproxyctl cert --file new.pem /usr/local/etc/ssl/site.pem          # check the bundle
haproxyctl cert --file new.pem --apply /usr/local/etc/ssl/site.pem  # install without a reload
```

The model is the JSON form of `Config`. Durations are written as text,
such as `"2s"` or `"500ms"`. Unknown fields are refused.

## Documentation

- [docs/design.md](docs/design.md): goals, non-goals and decisions.
- [docs/architecture.md](docs/architecture.md): how activation works,
  what each outcome means and the error classes.
- [docs/security.md](docs/security.md): threat model and what the
  rendered configuration enforces.
- [docs/compatibility.md](docs/compatibility.md): FreeBSD and HAProxy
  versions tested.
- [FEATURES.md](FEATURES.md): requirements and milestones.

## License

BSD 2-Clause. See [LICENSE](LICENSE).

The library runs HAProxy as a separate program and talks to it through
files and sockets; it contains no HAProxy code. HAProxy itself is
licensed under GPLv2 (LGPL 2.1 for its headers): whoever ships the
HAProxy binary, for example in an appliance image, takes on the GPL's
obligations for it (license text, corresponding source).
