# Security

## Threat model

These are the inputs and what defends against each:

- **Clients on the network.** The rendered configuration defends
  against them; see the next section.
- **The model.** It comes from an administrator or an API. A value that
  is not valid must never become a directive. Validation accepts only
  plain names, addresses, DNS names, paths and file names. Every
  character that HAProxy treats specially is refused: spaces, quotes,
  `#`, `%`, `\`, `{`, `}` and line breaks.
- **Backends.** They may answer with anything. HAProxy parses their
  responses; the library does not.
- **The sockets.** They are local files that give full control of
  HAProxy:
  - the master socket is created with mode 600;
  - the Runtime socket with `mode 600 level admin`;
  - no command can carry a second one.

## What the rendered configuration enforces

| Property | How |
|---|---|
| Only routed traffic reaches backends | `use_backend` per route; otherwise the default backend or a 404 |
| One Host per request | `http-request deny deny_status 400` when `req.hdr_cnt(host) gt 1` |
| Host matching ignores port and case | `req.hdr(host),field(1,:),lower` |
| Backends see the real client | Headers claiming a client address, host, port, scheme or original URL (`forwardingHeaders` in render.go: `Forwarded`, `X-Forwarded-*`, `X-Real-IP`, `X-Client-IP`, `True-Client-IP`, `X-Original-URL` and others) removed unless from `TrustForwarded`; X-Forwarded-For set from the connection; X-Forwarded-Proto from TLS, a trusted upstream's kept |
| Allowed sources | `tcp-request connection reject` unless the source is in `AllowedSources` |
| TLS to clients ≥ 1.2, HTTP/1.1 | `ssl-default-bind-options ssl-min-ver`, `alpn http/1.1` |
| TLS to servers verified | `ssl verify required ca-file … verifyhost …`, with SNI |
| Ambiguous framing | HAProxy normalizes Content-Length plus Transfer-Encoding and rejects malformed headers (live-tested) |
| Not root | `user` and `group` are required and must not be root; `chroot` is recommended |
| Bounded stops | `hard-stop-after` (30 s by default) ends old workers |

## Files

- Configuration files are written with mode 640, by an atomic rename
  with fsync of the file and the directory.
- Private keys are only referenced by path and never read by the
  library.

## Not covered

Rate limits, body-size limits, WAF rules, HTTP/2 to clients, QUIC and
ACME are not part of M1; see FEATURES.md.
