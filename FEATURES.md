# go-freebsd-haproxy Features

This file lists the requirements for the Gateway OS proxy adapter, what
covers each one, and its status. The requirements come from the Gateway
OS specification (data plane, §9.1 and §9.5) and its R0 proxy lab. The
decisions behind them are in [docs/design.md](docs/design.md).

| Requirement | Covered by | Status |
|---|---|---|
| HPX-01 Typed model: HTTP and TCP frontends, binds, routes, backends, servers | `Config`, `Validate`; JSON form with text durations | M1 done |
| HPX-02 Deterministic rendering with nothing escaped | `Render`, `Rendered.Digest`; golden file `testdata/sample.cfg` | M1 done: `haproxy -c` passes on 3.4.4 |
| HPX-03 Routes by host (port and case ignored) and path; precedence by priority, then exact path, longest prefix, host only; unmatched requests refused | `Route`, `orderRoutes`, refuse backend (404) | M1 done, live |
| HPX-04 Forwarding headers: client values replaced, trusted upstreams kept; X-Forwarded-Proto | `Frontend.TrustForwarded` | M1 done, live |
| HPX-05 TLS termination: certificates, TLS ≥ 1.2, HTTP/1.1 ALPN | `BindTLS`, `Global.TLSMinVersion` | M1 done, live |
| HPX-06 TLS to servers with chain and name verification | `ServerTLS` (`verify required`, `verifyhost`, SNI) | M1 done, live: wrong name and unknown CA refused |
| HPX-07 Health checks (TCP, HTTP with Host and status), rise/fall | `HealthCheck` | M1 done, live |
| HPX-08 Check before activation with the installed binary | `Binary.Check`, `CheckReport` | M1 done |
| HPX-09 Activation through the master with a known outcome; restore | `Deployer.Activate`, `Restore`, `Master.Reload`, `Master.Processes` | M1 done, live: stream across reload, refused bind put back |
| HPX-10 Runtime state: servers, checks, sessions; drain, maint, ready | `Runtime.Stats`, `Runtime.Info`, `SetServerState` | M1 done, live |
| HPX-11 Capabilities of the installed binary | `Binary.Capabilities` | M1 done |
| HPX-12 CLI | `haproxyctl` | M1 done, live |
| HPX-13 Server sets changed at runtime without reload | `Deployer.Activate` (`MethodRuntime`, `Plan`), `Runtime.AddServer`, `DeleteServer`, `SetServerWeight`, `SetServerAddress`, `SetServerMaxConn` | M2 done, live: add, drain, remove without a new worker; verified TLS server; reload fallback for balance source |
| HPX-14 Certificates replaced at runtime | `Deployer.ReplaceCertificate`, `Runtime.SetCertificate`, `ParseCertificate` | M2 done, live: new leaf served by the same worker; mismatched key refused |
| HPX-15 Limits: connection and request rates per client, session rate, body size | `Frontend.Limits` | M2 done, live: 413, 429, TCP close |
| HPX-16 Logs to syslog, standard or JSON | `Global.Log` | M2 done, live: JSON over UDP, no query strings |
| HPX-17 IPv6 binds and servers | `[addr]:port` everywhere | M2 done, live |
| HPX-18 Timeouts per frontend and backend | `Frontend.ClientTimeout`, `Backend.ServerTimeout`, `Backend.ConnectTimeout` | v0.2.0, live: 504 after the server timeout |
