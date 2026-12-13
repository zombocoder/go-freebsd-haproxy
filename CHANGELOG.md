# Changelog

All notable changes to this project are documented here. The format is
based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and
the project follows [Semantic Versioning](https://semver.org/).

## [Unreleased]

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
