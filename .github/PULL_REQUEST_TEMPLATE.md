## What and why

<!-- What does this change do, and what problem does it solve? Link issues with "Fixes #123". -->

## How it was tested

<!-- CI runs the unit and golden tests with -race on Linux and macOS, and the live tests against the HAProxy package in a VNET jail on FreeBSD 14.x and 15.x VMs. If a golden configuration changed, explain why the new output is right. -->

## Checklist

- [ ] New behavior is covered by tests (a failing test first, then the fix)
- [ ] Every rendered directive is checked by `haproxy -c` in the live tests, and its behavior by a request when it changes routing, TLS or headers
- [ ] Golden configurations changed only on purpose (`go test -run TestGolden -update`)
- [ ] Nothing from the model reaches the configuration without validation (no quoting or escaping: unsafe values are refused)
- [ ] No cgo, no shell; `os/exec` only in `binary.go`, with fixed arguments (`TestExecOnlyInBinary`)
- [ ] Every exported identifier has a doc comment (`TestAllExportedHaveDocs`)
- [ ] Public API changes are documented and listed in `CHANGELOG.md`; support changes update `FEATURES.md` and `docs/compatibility.md`
- [ ] `gofmt -l .` prints nothing
