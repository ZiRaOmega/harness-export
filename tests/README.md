# Tests

The suite is layered so a failure tells you *where* the contract broke. Every test
runs on temporary directories, never touches the real `$HOME`, never uses the
network, and never needs a credential.

| Layer | File | What it answers |
|---|---|---|
| Unit | `test_units.py` | Does one function behave on its edge cases (formatting, passphrase sources, SQLite snapshots, catalog validation, `/proc` parsing)? |
| Unit | `test_compare.py` | Does the comparison engine separate added/removed/modified/identical, and name the reason (type, link, size, content, permissions)? |
| Unit, existing modules | `test_archive.py`, `test_scan.py`, `test_restore.py`, `test_usercatalog.py`, `test_portability.py`, `test_hardening.py` | Do the building blocks keep their historical contracts? |
| Functional CLI | `test_cli.py` | Do the commands, options and exit codes still do what the documentation says? |
| Functional CLI | `test_inspect_diff.py` | Do `inspect`, `diff`, `doctor` and `export --verify` report what they claim, on text and JSON, including encrypted archives and a real subprocess? |
| Safety | `test_safety.py` | Can an incomplete export, a restore, an external path or a missing `gpg` destroy or leak data? |
| End-to-end | `test_e2e.py` | Does the real program, started in a subprocess on an isolated HOME, complete scan → export → verify → import, including the interactive menu in a real PTY? |
| Non-regression contracts | `test_contract.py` | Are the public interfaces still stable (exit codes, command surface, catalog shape, manifest format, generated `CATALOG.md`, packaging metadata)? |
| Regressions | `test_regressions.py` | Do the bugs that actually happened stay fixed (XDG override, unprinted warnings, exit code of a corrupted archive, `.partial` leftovers, process names)? |

## Run

```bash
python3 -m unittest discover -s tests -t .        # whole suite (~14 s, 219 tests)
python3 -m unittest tests.test_e2e -v             # one layer
python3 -m unittest tests.test_units.CliRenderingTest.test_git_state_covers_clean_dirty_and_unknown
ruff check .
```

Coverage (development tool, not a runtime dependency):

```bash
python3 -m coverage run --branch --source=harness_export \
    -m unittest discover -s tests -t .
python3 -m coverage report --omit='harness_export/catalog_data.py'
```

`harness_export/catalog_data.py` is generated data and excluded from the ratio.
Coverage does not see subprocesses, so `__main__.py` is covered by
`test_e2e.py` while appearing at 0 % in the report; that is expected.

## Prove the tests can fail

A green suite proves nothing if the tests cannot detect a regression. The mutation
check breaks eight behaviours on purpose (explicit HOME, portability warning, exit
code, archive sniffing, restore backup, permission comparison, `export --verify`,
wrong-passphrase race), runs the relevant tests, expects red, and restores every
file:

```bash
python3 tools/mutation_check.py     # prints MUTATIONS_DETECTED and exits 0
```

Run it after changing the code paths it names, and add a mutation when you add a
critical invariant.

## Rules for new tests

- **Isolate**: use `tempfile.mkdtemp()` (resolved with `.resolve()`: macOS
  `/private/var`) or `tests.helpers.make_fake_home()`. Pass `--home` / `home=`
  explicitly; never rely on the ambient `$HOME`, `XDG_CONFIG_HOME` or
  `HARNESS_EXPORT_CONFIG`.
- **No network, no sleeps** (the PTY menu is the only timed interaction).
- **GnuPG**: set `GNUPGHOME` to a fresh temporary directory, as `make_gnupghome()`
  does. Never reuse the developer's keyring.
- **Linux-only checks**: guard them with
  `@unittest.skipUnless(liveness.available(), ...)` so macOS stays green.
- **Explain why**: each non-obvious test starts with a one-line comment stating
  the failure it prevents. A test without a reason is the first one deleted.
- **Assert observable behaviour**: exit codes, files on disk, printed warnings.
  Avoid asserting internal call order unless the order is the contract.
- **One behaviour per test**. If the name contains "and", split it.

## CI

GitHub Actions runs the suite on Ubuntu and macOS with Python 3.10 and 3.14,
plus `ruff`, `python -m build`, `twine check` and an install-and-smoke-test of the
built wheel. A coverage floor and the mutation check run on one job.
