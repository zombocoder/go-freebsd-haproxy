# Changelog

All notable changes to this project are documented here. The format is
based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and
the project follows [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added (milestone 2)

- Server changes without a reload. When a new configuration differs
  from the running file only in servers of roundrobin or leastconn
  backends, `Deployer.Activate` sends `add server`, `del server`,
  `set server ... weight|addr|state` and `set maxconn server`, checks
  the result with `show stat`, then writes the file (`MethodRuntime`).
  A refused command or a different result falls back to a reload
  (`Activation.Fallback`). `Deployer.Plan` tells which method a change
  takes. `Deployer.Runtime` enables it.
- `Runtime.AddServer`, `DeleteServer`, `SetServerWeight`,
  `SetServerAddress`, `SetServerMaxConn`.
- Certificates without a reload: `ParseCertificate` (one key, matching
  the leaf, valid now, no encrypted keys; re-encoded),
  `Runtime.SetCertificate` (`set ssl cert`, `commit ssl cert`, abort on
  failure) and `Deployer.ReplaceCertificate` (atomic file, put back when
  HAProxy refuses). HAProxy itself accepts a key that does not match.
- `Frontend.Limits`: connection and request rates per client address
  (stick table), exempt networks, session rate, request body size by
  Content-Length.
- `Global.Log`: syslog over UDP or a local socket, HAProxy's format or
  JSON with fixed keys (no query strings).
- `haproxyctl cert`; `activate` shows the method and the runtime
  commands.

### Changed

- Server options (TLS, check) are written on every server line instead
  of `default-server`, because servers added at runtime do not inherit
  `default-server`. The rendered text changes; the behaviour does not.

### Milestone 1

Milestone 1. Supports HAProxy 2.7 and later on FreeBSD 14.x and 15.x.
Live-tested with HAProxy 3.4.4 on 14.5 and 15.1 amd64, and built for
arm64.

### Added

- `Config` model: global settings, defaults, frontends (HTTP and TCP),
  binds with TLS, routes by host and path, backends, servers, health
  checks and verified TLS to servers. `Validate` reports every problem.
  Conflicts are `ErrConflict`; anything else wrong is `ErrInvalid`.
- `Render`: deterministic configuration with a SHA-256 digest.
  - Requests that no route matches are refused with 404.
  - A request with two Host headers is refused with 400.
  - Host matching ignores the port and case.
  - Headers that claim a client address, host, port, scheme or
    original URL are removed unless the client is a trusted upstream.
- `Binary`: `Capabilities` (`haproxy -vv`), `Check` (`haproxy -c`) and
  `Start` (master-worker with a master socket). It is the only place
  that runs a program.
- `Master`: `Reload` reads the reload status (`Success=1|0`).
  `Processes` lists the master and the current and old workers.
- `Deployer`: `Activate` checks, keeps the previous file, reloads and
  confirms a new worker. A refused reload puts both files back.
  `Restore` goes back to the previous configuration. Concurrent calls
  fail with `ErrBusy`.
- `Runtime`: `Info`, `Stats` and `SetServerState` (ready, drain, maint).
- `haproxyctl`: capabilities, render, check, activate (plan by default),
  restore, status, processes and server.
- Live tests in a disposable VNET jail: routing, TLS in both directions,
  ambiguous framing, health checks, drain, reload under a stream,
  refused check, refused reload and restore.
