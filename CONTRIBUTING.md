# Contributing

Thanks for your interest in improving go-freebsd-haproxy.

## Ground rules

- **Proven by HAProxy itself.** Every directive the renderer writes is
  checked in three places:
  - the golden file;
  - `haproxy -c` on the qualified version;
  - the live tests, with real requests.

  Answers from the master and Runtime sockets are captured from a real
  HAProxy into `testdata/cli/`, never written by hand.
- **Refuse, don't escape.** The model accepts only values that need no
  quoting. Widen a pattern only when you have a case that needs it and a
  test that proves it safe.
- **A known outcome.** An activation is reported as applied only when
  the master reported success and a new worker runs. Anything less
  certain is `ErrIndeterminate`.
- **One exec site.** Only `binary.go` runs a program, with a fixed
  environment and no shell (`TestExecOnlyInBinary`). There is no cgo.
  Every exported identifier has a doc comment
  (`TestAllExportedHaveDocs`).

## Running the tests

```sh
make fmt-check vet test-unit test-race    # test-race: Linux/macOS only
make golden                               # after a deliberate rendering change; review the diff
make remote T=test-unit TEST_HOST=<host>
doas make test-live                       # FreeBSD as root with haproxy installed
```

`test-live` does the following, then removes the jail and its files:

1. Creates a VNET jail and adds loopback aliases inside it.
2. Makes a throwaway CA and certificates.
3. Starts the test backends (`tests/backend`).
4. Runs `TestLive` against the installed HAProxy.
5. Runs a short `haproxyctl` session.

It configures nothing outside the jail. Use test machines only. Set
`JAIL_ROOT` to run the jail from another root that has HAProxy
installed.

## Pull requests

Keep changes focused. Update `CHANGELOG.md`, and update `FEATURES.md`
when you change what is covered. CI must be green.
