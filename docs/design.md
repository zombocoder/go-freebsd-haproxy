# go-freebsd-haproxy: design (M1)

Date: 2026-12-13. Status: accepted for M1.

## Why

Gateway OS (product specification v0.2, §9) needs a reverse-proxy
engine it can drive declaratively: render a configuration from a typed
model, validate it with the pinned binary, activate it without cutting
connections, restore the last verified one, and observe health. The R0
audit (company-os `R0_Audit/README.md`) rejected relayd on FreeBSD and
chose HAProxy: it verifies backend certificate names, normalizes
ambiguous framing, and keeps in-flight responses across reloads. This
library is that adapter, reusable outside Gateway OS.

## Goals

- **A typed model of the qualified subset**: frontends (HTTP or TCP,
  TLS termination, source allowlist, host and path routes), backends
  (balance, servers, health checks, verified TLS to servers), global and
  default settings that matter for safety (user, chroot, limits,
  timeouts, TLS floor).
- **Fail-closed rendering.** Every value is validated against a strict
  character set and rendered without quoting. A value that would need
  escaping is refused. Unmatched requests go to a refusing backend.
  Forwarding headers from clients are removed and set from the
  connection. Output is deterministic: the same model gives the same
  bytes and digest.
- **Validation with the binary.** `haproxy -c -f` on the staged file;
  warnings and alerts returned.
- **Activation with a determinate result.** Write the file atomically,
  keep the previous one, reload through the master CLI (`reload` reports
  `Success=1|0` since HAProxy 2.7), check a new worker serves; on failure
  put the previous file back and reload it. Outcomes: applied, refused
  (nothing changed), restored, or indeterminate.
- **Observation and drain** over the Runtime API: info, per-proxy and
  per-server status and counters, server state ready/drain/maint.
- **Capabilities** from `haproxy -vv`: version, TLS library, features.

## Non-goals (M1)

HTTP/2 and gRPC to backends, WebSocket, rate limits, ACME, Lua,
caching, compression, maps and dynamic servers, log targets, peers and
stick tables, QUIC. Each can come later behind a capability check and
a live test.

## Constraints

- Pure Go, no cgo. `os/exec` only in `binary.go`, running the configured
  binary with fixed argument lists; never a shell.
- No dependency on Gateway OS types; Gateway OS wraps this in its
  `ProxyEngine` interface.
- Error classes of the product: `ErrInvalid`, `ErrUnsupported`,
  `ErrDenied`, `ErrConflict`, `ErrNotFound`, `ErrBusy`,
  `ErrUnavailable`, `ErrIndeterminate`, `ErrPartial`.
- Tested live on FreeBSD 14.5 and 15.1 with the HAProxy package, in a
  disposable VNET jail; the R0 lab scenarios become integration tests.

## Approaches considered

1. **Typed model and renderer (chosen).** The product never writes
   HAProxy syntax; the library owns precedence, header policy and the
   refusing default. Cost: each feature needs modelling.
2. **Templates filled by the caller.** Fast to start, but escaping and
   rule order (HAProxy runs every `http-request` rule before
   `use_backend`) become the caller's problem: the bugs the audit found.
3. **Runtime API only (dynamic servers, maps), static file written by
   hand.** Avoids reloads, but listeners and TLS still need a file, and
   the file stays unvalidated.

## Shape

```
Config ──Validate──► Render ──► Rendered{Text, Digest}
                                  │
Deployer.Activate(ctx, Rendered):  stage → haproxy -c → swap file
                                  (keep .previous) → master "reload"
                                  → verify new worker → done
                                  on failure: restore .previous, reload
Runtime (stats socket):  Info, Stats, SetServerState
Binary:                  Version, Capabilities, Check
```

Route precedence inside a frontend is explicit: higher `Priority`
first; for equal priority, exact path before longer prefix before
host-only; equal routes with the same match are refused as ambiguous.
Host names match case-insensitively, without the port, after the
request's Host is normalized once (`req.hdr(host),field(1,:),lower`);
a request with two Host headers is refused.

## Left to the builder

Exact timeouts and defaults (conservative, documented in the code);
the CLI's command set; the live test harness, reusing the R0 lab.
