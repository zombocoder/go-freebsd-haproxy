# Architecture

## Files

| File | What it does |
|---|---|
| `config.go`, `validate.go` | The model and its rules. `Validate` collects every problem. |
| `render.go` | Turns the model into configuration text and its digest. |
| `binary.go` | `haproxy -vv`, `-c`, start. The only place that runs a program. |
| `runtime.go` | Talks to the Runtime API socket: info, stats, server state. |
| `master.go` | Talks to the master CLI socket: reload, process list. |
| `deploy.go` | Activation, restore, the active file. |
| `plan.go` | Decides between a runtime change and a reload. |
| `servers.go` | Server changes over the Runtime API. |
| `cert.go` | Certificate checks and replacement without a reload. |
| `cmd/haproxyctl` | The CLI. |

## Rendering

The rendering is plain text with a fixed order:

1. `global`
2. `defaults`
3. frontends, in model order
4. backends, in model order
5. the refuse backend (`_refuse_http`), only when an HTTP frontend has
   no default backend

Routes become `use_backend` rules in precedence order:

1. priority, highest first;
2. then an exact path;
3. then a longer prefix;
4. then host only;
5. then the route ID.

HAProxy takes the first match, so the order alone decides.

Every HTTP frontend does this:

- refuses a second Host header with 400 (`http-request deny`);
- removes every header that claims a client address, host, port, scheme
  or original URL (`forwardingHeaders`), unless the client is in
  `TrustForwarded`;
- adds `X-Forwarded-For`, and sets `X-Forwarded-Proto` unless a trusted
  upstream sent one;
- sets `txn.host` to the Host header without its port, in lower case.
  Routes compare against it.

Requests that no route matches go to the default backend, if the
frontend names one. Otherwise they go to `_refuse_http`, which answers
404. HAProxy runs `http-request deny` rules before `use_backend`, so a
refusal by rule would refuse routed requests too. The refuse backend
avoids that.

## Activation

```
Activate(r)
  ├─ busy?                       → ErrBusy
  ├─ digest(r.Text) ≠ r.Digest   → ErrInvalid
  ├─ file already holds r        → unchanged
  ├─ write <file>.staged, haproxy -c
  │     refused                  → refused (ErrInvalid), nothing changed
  ├─ only servers changed, Runtime set?
  │     add/set/del server, show stat matches
  │                              → keep .previous, write r → applied (runtime)
  │     a command refused or a different result
  │                              → Fallback = why; continue with a reload
  ├─ show proc (workers before)
  ├─ keep the file as <file>.previous; write r to the file (atomic rename)
  ├─ master: reload
  │     no or unknown answer     → ErrIndeterminate
  │     Success=0                → put both files back → refused (ErrInvalid)
  │                                (could not put back → ErrPartial)
  ├─ show proc (workers after)
  │     no new worker            → ErrIndeterminate
  └─ applied
```

`Restore` activates `<file>.previous`. Calling it twice returns to
where it started.

### Runtime changes

`Plan` compares the file now with the new one. Lines other than
`server` lines must be identical, and each changed backend must use
roundrobin or leastconn: HAProxy refuses dynamic servers with static
algorithms. Per backend, new servers are added first, then existing ones
changed, then removed ones put in maintenance and deleted:

| Change | Commands |
|---|---|
| new server | `add server b/s ADDR weight W [maxconn M] OPTIONS`, `enable health` (with a check), `enable server` (unless maint) |
| address | `set server b/s addr IP port P` |
| weight, drain | `set server b/s weight W` (drain is weight 0, as rendered) |
| maxconn | `set maxconn server b/s M` |
| maint, ready | `set server b/s state maint|ready` |
| removed | `set server b/s state maint`, `del server b/s` |
| TLS or check options | reload |

The server lines are rendered with every option, not through
`default-server`, which dynamic servers do not inherit. HAProxy refuses
`del server` while connections are attached; drain first, or the
activation falls back to a reload and the old worker finishes them.
Server state set by hand (`SetServerState`) is not in the file and is
lost by a reload, as before.

### Certificates

`ReplaceCertificate` accepts only a path the active file binds with
`crt`, checks the bundle (`ParseCertificate`: the key must match the
leaf, which HAProxy does not check), writes the file atomically, sends
`set ssl cert PATH <<` with the bundle and `commit ssl cert PATH`. When
HAProxy refuses, the transaction is aborted and the previous file put
back. A lost commit answer is `ErrIndeterminate`; the file then holds
the new, valid bundle.

With HAProxy 2.7 and later, the master answers a reload only after the
new worker has loaded or failed. `Success=1` means a new worker runs
the new file. `Success=0` means the reload was refused:

- the previous workers keep serving and are listed under `# old
  workers`;
- the log after `--` tells why.

The live test confirms that the old worker still serves after a refused
reload.

## Errors

Every error is an `*OpError` that wraps one class:

| Class | Meaning | What to do |
|---|---|---|
| `ErrInvalid` | Model, check or reload refused | Fix the input; nothing changed |
| `ErrConflict` | Two parts of the model collide | Fix the input |
| `ErrUnsupported` | HAProxy lacks the command or feature | Upgrade or avoid it |
| `ErrNotFound` | Binary, file, backend or server missing | |
| `ErrDenied` | Permission refused | Run as root or fix socket permissions |
| `ErrBusy` | Another activation is running | Retry later |
| `ErrUnavailable` | Socket or binary not answering | Is HAProxy running? |
| `ErrIndeterminate` | The outcome is unknown | Read the state again before acting |
| `ErrPartial` | A refused change could not be undone | Inspect the files; the old workers serve |

`ValidationError` lists every problem with its field path, for example
`frontends[0].routes[2].backend`.

## Sockets

One command per connection. Each command is a single line; newline,
carriage return and `;` are refused, so a value cannot add a second
command. After sending, the client closes its writing side, because the
master CLI waits for that before closing. Answers are limited to
16 MiB, and the default timeout is 10 s.
