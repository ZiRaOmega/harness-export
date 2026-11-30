# Changelog

Notable changes to `harness-export` are recorded here. This file describes
implemented behaviour only; planned work is not listed as available.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
the project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.2] - 2026-11-30

### Added

- A layered test suite: 180 tests covering units, functional CLI, safety
  contracts, real subprocess end-to-end runs (including the interactive menu in a
  pseudo-terminal), non-regression contracts and past-bug regressions.
  `tests/README.md` documents the layers, the isolation rules and how to add a
  test.
- A branch-coverage gate (88 % measured, floor 85 %) and
  `tools/mutation_check.py`, which breaks five critical behaviours on purpose and
  requires the suite to go red before restoring them. Both run in CI.

### Fixed

- A corrupted manifest inside an archive is now reported as an invalid archive
  (exit 2) instead of a generic error (exit 1).
- A file that is neither gzip nor OpenPGP is now named as "not a harness-export
  archive" instead of the misleading "encrypted: passphrase required".

## [1.0.1] - 2026-11-30

### Fixed

- An explicit `--home` (and any explicit HOME passed by a tool) now wins over an
  ambient `XDG_CONFIG_HOME` when locating the user catalog, so scanning another
  tree can no longer silently read the wrong declarations.
- The test suite is portable: checks that need `/proc` are skipped where the
  descriptor table is absent, temporary paths are resolved (macOS `/private/var`),
  and process names are matched without assuming `python3`.

### Changed

- CI uses `actions/checkout@v7` and `actions/setup-python@v7`.

## [1.0.0] - 2026-11-30

First public release.

### Added

- `list`: 81 built-in harnesses and 112 `$HOME` locations, with presence
  detection and a generated Markdown catalog (`CATALOG.md`).
- `scan`: read-only inventory of included and excluded paths, with the reason for
  each exclusion, three profiles (`core`, `full`, `everything`), `--only`,
  `--include`, `--exclude` and JSON output.
- `export`: streaming tar archive, encrypted with GnuPG by default
  (AES-256, SHA-512 S2K), plus a `<archive>.sha256` sidecar. `--plaintext` is
  explicit and discouraged. Files are created mode `0600`.
- Per-member SHA-256 hashes in a manifest stored as the **last** archive member,
  so truncation and tampering are detectable.
- `verify`: re-reads the archive, checks the archive digest and every member
  against the manifest, with distinct exit codes for an invalid archive (2) and a
  wrong passphrase (4).
- `import`: restore plan, `--dry-run`, explicit confirmation (`--yes`), automatic
  backup of replaced files (`~/.harness-export-restore-backup-DATE/`),
  `--no-overwrite`, `--backup-dir`, `--allow-external`.
- Restore guards: archive digest mismatch, plan/archive mismatch, path traversal
  and symlinked parents, files held open by an agent (Linux `/proc`), running as
  root, insufficient disk space, unsupported newer archive format.
- SQLite snapshots through the SQLite backup API (WAL included) and
  `PRAGMA quick_check` before installation on restore.
- Symlinks preserved as links, never followed; permissions of files and
  restrictive directories restored; git checkouts excluded and reported with
  commit, branch, remote and dirty state; Ollama manifests exported instead of
  model weights.
- Interactive two-choice menu when run without arguments in a terminal.
- Bilingual help, menu and prompts (English/French), detected from the locale or
  forced with `--lang fr|en`.
- User-defined harness catalog: `catalog list|add|remove|path`, validated JSON at
  `~/.config/harness-export/harnesses.json` (or `HARNESS_EXPORT_CONFIG` /
  `XDG_CONFIG_HOME`), merged with the built-in catalog, with root and identifier
  collision checks and `never-export` guarantees preserved.
- Packaging: `pyproject.toml` (setuptools, dynamic version, console script,
  Python ≥ 3.10, no runtime dependencies), MIT license, `SECURITY.md`,
  `CONTRIBUTING.md`, GitHub Actions CI (Linux/macOS, Ruff, tests, build and
  `twine check`) and Dependabot for Actions.
- Documentation in English (`README.md`) and French (`README.fr.md`), plus
  `examples/harnesses.example.json`.

### Known limitations

- Detailed `scan`, `export` and `import` reports are written in French; help,
  menu and prompts are bilingual.
- File-in-use detection requires `/proc` and is therefore Linux-only.
- No continuous synchronisation and no conversion between harnesses.
