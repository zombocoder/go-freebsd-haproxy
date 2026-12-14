# Changelog

All notable changes to this project are documented here. The format is
based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and
the project follows [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.2.0] - 2026-12-14

### Added

- Per-proxy timeouts: `Frontend.ClientTimeout` (`timeout client`) and
  `Backend.ServerTimeout` and `Backend.ConnectTimeout` (`timeout server`,
  `timeout connect`) override the `Defaults` for one frontend or backend.
  Zero keeps the default; validated like the defaults (whole
  milliseconds, at most 24h). A changed timeout is activated by reload.
  Live-tested on FreeBSD 15.1 with HAProxy 3.4.4: a backend answering
  after 2s behind a 1s server timeout gives 504.

## [0.1.0] - 2026-12-13

First release: milestones 1 and 2. Supports HAProxy 2.7 and later on
FreeBSD 14.x and 15.x; qualified with HAProxy 3.4.4. Milestone 1 was
live-tested on FreeBSD 14.5 and 15.1 amd64 in CI; milestone 2 on
FreeBSD 15.1 amd64 on a test host (CI could not download its VM images
at release time). Built for arm64.

### Added

- `Config` model: global settings, defaults, frontends (HTTP and TCP),
  binds with TLS, routes by host and path, backends, servers, health
  checks and verified TLS to servers, limits, logs. `Validate` reports
  every problem. Conflicts are `ErrConflict`; anything else wrong is
  `ErrInvalid`.
- `Render`: deterministic configuration with a SHA-256 digest.
  - Requests that no route matches are refused with 404.
  - A request with two Host headers is refused with 400.
  - Host matching ignores the port and case.
  - Headers that claim a client address, host, port, scheme or
    original URL are removed unless the client is a trusted upstream.
  - Every server option is on the server line (no `default-server`),
    so servers added at runtime get the same options.
- `Binary`: `Capabilities` (`haproxy -vv`), `Check` (`haproxy -c`) and
  `Start` (master-worker with a master socket). It is the only place
  that runs a program.
- `Master`: `Reload` reads the reload status (`Success=1|0`).
  `Processes` lists the master and the current and old workers.
- `Deployer`:
  - `Activate` checks, keeps the previous file, reloads and confirms a
    new worker. A refused reload puts both files back.
  - When only servers of roundrobin or leastconn backends change,
    `Activate` sends `add server`, `del server`, `set server ...
    weight|addr|state` and `set maxconn server`, checks the result with
    `show stat` and writes the file, without a reload
    (`MethodRuntime`). A refused command or a different result falls
    back to a reload (`Activation.Fallback`). `Plan` tells the method.
  - `Restore` goes back to the previous configuration.
  - `ReplaceCertificate` checks a certificate bundle (the key must match
    the leaf, which HAProxy does not check), writes it atomically and
    loads it with `set ssl cert` and `commit ssl cert`, putting the file
    back when HAProxy refuses.
  - Concurrent calls fail with `ErrBusy`.
- `Runtime`: `Info`, `Stats`, `SetServerState` (ready, drain, maint),
  `AddServer`, `DeleteServer`, `SetServerWeight`, `SetServerAddress`,
  `SetServerMaxConn`, `SetCertificate`.
- `ParseCertificate`: one key matching the leaf, valid now, no encrypted
  keys; re-encoded without comments.
- `Frontend.Limits`: connection and request rates per client address,
  exempt networks, session rate, request body size by Content-Length.
- `Global.Log`: syslog over UDP or a local socket, HAProxy's format or
  JSON with fixed keys (no query strings).
- `haproxyctl`: capabilities, render, check, activate (plan by default,
  with the method and runtime commands), restore, status, processes,
  server and cert.
- Live tests in a disposable VNET jail: routing, TLS in both directions,
  ambiguous framing, health checks, drain, reload under a stream,
  refused check, refused reload, restore, JSON logs, limits, IPv6,
  servers changed without a reload, certificate replacement.

[Unreleased]: https://github.com/zombocoder/go-freebsd-haproxy/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/zombocoder/go-freebsd-haproxy/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/zombocoder/go-freebsd-haproxy/releases/tag/v0.1.0
