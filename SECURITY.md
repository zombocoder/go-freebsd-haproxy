# Security Policy

## Supported versions

Security fixes are made on the `main` branch and released as a new version
of the latest release (currently 0.x).

## Reporting a vulnerability

Please **do not open a public issue** for security problems. Report them
privately through GitHub:
[Report a vulnerability](https://github.com/zombocoder/go-freebsd-haproxy/security/advisories/new).

Please include what you can of the following:

- the affected function and the commit you tested;
- the FreeBSD and HAProxy versions (`freebsd-version -ku`, `haproxy -v`);
- the model, or the steps that reproduce the problem;
- the expected impact. Examples:
  - a model value that reaches the configuration as a directive;
  - a request that reaches a backend no route allows;
  - client forwarding headers passed on to backends;
  - a TLS connection to a server accepted without verification;
  - an activation reported as applied that did not happen.

You should get a first response within a week. When a fix is available,
the advisory is published with credit to the reporter unless you prefer
otherwise.

## Scope

The library, the configuration it renders, and `haproxyctl`. HAProxy
itself is out of scope: report its problems upstream. See
[docs/security.md](docs/security.md) for the threat model.
