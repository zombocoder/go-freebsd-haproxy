# Compatibility

| Release | HAProxy | Status | Evidence |
|---|---|---|---|
| FreeBSD 15.1 amd64 | 3.4.4 (pkg), OpenSSL 3.5 | live-tested in CI and on a test host (15.1-RELEASE-p8) | `tests/results/15.1/amd64/` |
| FreeBSD 14.5 amd64 | pkg | live-tested in CI | CI log |
| arm64 | — | built and vetted | — |
| HAProxy 2.7–3.3 | — | expected to work (same reload status and CLI) | none |
| HAProxy < 2.7 | — | `Capabilities` reports it; reload status unsupported | — |

Version-dependent facts the library relies on:

- **Reload status.** HAProxy 2.7 and later answer a master CLI `reload`
  with `Success=1|0`, then `--` and the startup log.
- **Master-worker mode.** It is started with `-W`. The `master-worker`
  global keyword is deprecated in 3.3 and removed in 3.5, so it is
  never rendered.
- **Process list.** `show proc` lists the master, then `# workers` and
  `# old workers`. 3.x adds `[failed: N]` after the reload count; the
  parser accepts both forms.
- **Dynamic servers** (`add server`, `del server`, `enable health`):
  qualified on 3.4.4; HAProxy accepts them only with dynamic balance
  algorithms. On an older HAProxy a refused command makes the
  activation fall back to a reload.
- **Certificate transactions** (`set ssl cert <<`, `commit ssl cert`):
  qualified on 3.4.4. HAProxy does not check that the key matches; the
  library does.
- **JSON logs** (`%{+json}o`): qualified on 3.4.4. A HAProxy without
  this encoding refuses the configuration at the check, so nothing is
  activated.
- **Unknown commands** are answered with `Unknown command: '…'` and map
  to `ErrUnsupported`.

The answers in `testdata/cli/` and `testdata/vv-3.4.4-freebsd15.1.txt`
were captured from HAProxy 3.4.4 on FreeBSD 15.1.
