# harness-export

**Move an AI coding setup from one computer to another — complete, encrypted, and verifiable.**

`harness-export` takes one archive of everything your AI agents keep in your home
directory: settings, skills, hooks, rules, slash commands, sub-agents, plugins,
memories, MCP servers, credentials, sessions, SQLite databases, cron entries and
data. Restore it on another machine and keep working with the same setup.

It is a backup/restore tool, **not** a sync daemon and **not** a converter
between harnesses.

- Python ≥ 3.10, **no Python dependencies** (standard library only).
- One external executable: `gpg` (GnuPG) for encryption.
- 81 harnesses and 112 locations known out of the box — see [CATALOG.md](CATALOG.md).
- 219 tests (unit, functional, end-to-end, safety, non-regression), no network access at runtime.

## Why another backup tool

Agent harnesses scatter state across dozens of hidden directories, and each one
invents its own layout. Copying `~` by hand brings caches, sockets, PID files and
multi-gigabyte model weights along, and still misses the SQLite databases that
hold sessions. `harness-export` knows where each harness stores what, classifies
every path (config, skills, credentials, sessions, state, cache…), and applies
the same rules on the destination.

## What is exported

The catalog covers, among others, Hermes Agent, Claude Code, Codex CLI, OpenCode,
Cursor, Gemini CLI, Windsurf, Zed, OpenClaw, shared skills (`~/.agents`), Ollama,
LM Studio, and your shell/systemd customisations. `harness-export list` prints
the full list; [CATALOG.md](CATALOG.md) is the same table in Markdown.

For each harness the tool records files, directories, symbolic links (kept as
links, never followed), permissions and modification times. SQLite databases are
snapshotted through SQLite's own backup API, so a database opened by a running
agent is captured consistently, WAL included, without writing to the source.

## Requirements

- Linux or macOS. Windows is not supported (the restore planner relies on POSIX
  permissions and, on Linux, on `/proc` to detect files held open by an agent).
- Python 3.10 or newer.
- GnuPG (`gpg`) in `PATH` for encrypted archives.
- `git` is optional: it is only used to report the state of repositories that are
  deliberately left out of the export.

## Install

From GitHub with pipx (recommended, isolated environment):

```bash
pipx install git+https://github.com/ZiRaOmega/harness-export.git
```

With uv:

```bash
uv tool install git+https://github.com/ZiRaOmega/harness-export.git
```

From a clone, without publishing anything:

```bash
git clone https://github.com/ZiRaOmega/harness-export.git
cd harness-export
pipx install .
# or, with no packaging step at all:
./install.sh          # symlink ~/.local/bin/harness-export -> ./bin/harness-export
```

`install.sh` only creates a symlink; remove it to uninstall. You can also run the
tool without installing anything:

```bash
python3 -m harness_export --help
```

## Quick start

```bash
# On the source machine
harness-export scan                  # read-only: what would be exported, and why
harness-export export                # encrypted archive + <archive>.sha256

# Copy the archive, its .sha256 file and the passphrase through separate channels

# On the destination machine
harness-export verify  harness-export-2026-01-31.tar.gz.gpg --passphrase-file pass.txt
harness-export import  harness-export-2026-01-31.tar.gz.gpg --dry-run
harness-export import  harness-export-2026-01-31.tar.gz.gpg
```

`export` asks for a passphrase (minimum 8 characters, confirmed twice) unless
`--passphrase-file` or `--passphrase-fd` is given. `import` never writes anything
without `--yes` or an explicit "yes" answer, and backs up every file it replaces.

Run `harness-export` with no arguments in a terminal to get a two-choice menu:

```
What would you like to do?
  1) Create an encrypted backup
  2) Restore a backup
  0) Exit
```

In a pipe or script (no TTY), the same command prints a short hint and exits
instead of waiting for input.

## Language

The interface language is detected from `LANGUAGE`, `LC_ALL`, `LC_MESSAGES` and
`LANG`: French when the locale starts with `fr`, English otherwise. Force it with
`--lang fr` or `--lang en`, before or after the subcommand:

```bash
harness-export --lang fr export --help
harness-export export --help --lang en
```

Help, the interactive menu and the prompts are bilingual. Detailed scan, export
and import reports are currently written in French; that is a known limitation,
tracked in the changelog.

## Commands

| Command | Purpose |
|---|---|
| `list` | known harnesses, their locations and which are present here |
| `scan` | read-only inventory: included, excluded, and the reason for each |
| `export` | create the archive (`.tar.gz.gpg` by default) and its `.sha256` |
| `verify` | check the archive digest and every member against the manifest |
| `inspect` | archive inventory: harnesses, sizes, warnings, file list (`--files`) |
| `diff` | compare two archives, or an archive with this machine (`--home`); exit 6 on differences |
| `doctor` | offline preflight: GnuPG, HOME permissions, catalog, disk space, open files |
| `import` | restore into `$HOME`, with plan, confirmation and backups |
| `catalog` | declare your own harnesses (`list`, `add`, `remove`, `path`) |

Exit codes are stable and scriptable:

| Code | Meaning |
|---|---|
| 0 | success |
| 1 | usage or generic error |
| 2 | invalid or tampered archive |
| 3 | restore refused (safety check) |
| 4 | wrong passphrase |
| 5 | export incomplete (a file vanished or could not be read) |
| 6 | `diff` found differences |

## See inside, compare, preflight

Three read-only commands answer the questions a migration raises:

```bash
harness-export inspect backup.tar.gz --files        # inventory, no extraction
harness-export inspect backup.tar.gz --harness claude-code --json
harness-export diff old.tar.gz new.tar.gz           # what changed between two backups
harness-export diff backup.tar.gz --home ~          # does this machine match the archive?
harness-export doctor                               # can this machine export and restore?
```

`diff` hashes the files on this machine when comparing an archive with a HOME, so
it proves that every configuration file arrived byte-for-byte. Live SQLite
databases are listed as "not compared": the archive holds a consistent snapshot,
and hashing a database while an agent writes it would always differ. `diff` exits
6 when it finds a difference (0 when identical), which makes it usable as a
post-migration gate:

On an encrypted archive the manifest is the last member, so `inspect` and `diff`
decrypt the whole stream (like `verify`, but without hashing every member).

```bash
harness-export import backup.tar.gz.gpg --yes --passphrase-file ~/.backup-pass
harness-export diff backup.tar.gz.gpg --home ~ --passphrase-file ~/.backup-pass \
  && echo "migration verified"
```

`doctor` is offline and read-only: Python version, GnuPG, HOME permissions,
catalog validity, disk space and open-file detection. It exits 1 if a required
check fails, so a cron job can stop before writing an archive that would be
useless.

`export --verify` reads the archive back once it is written and checks every
member and the archive digest. It doubles the export time; use it for unattended
backups.

## Profiles

`--profile` selects how much is captured:

- `core` — settings, skills, hooks, rules, commands, agents, plugins, memories,
  MCP configuration, credentials, identity.
- `full` (default) — `core` plus sessions, SQLite databases, cron, snapshots, data.
- `everything` — adds caches, histories, archives, workspaces and logs.

`--only`, `--include` and `--exclude` refine the selection. Paths added with
`--include` that live outside `$HOME` need `--allow-external` at restore time.

## What never leaves the machine

- Lock files, PID files, sockets and transient files (`*.tmp`,
  scheduler heartbeats, `catch_up_occurrences`).
- SQLite sidecars (`-wal`, `-shm`, `-journal`): the snapshot already contains
  their content.
- Git repositories inside workspace directories. The archive records their
  commit, branch and remote, and the export **names repositories with uncommitted
  work** so the omission is visible. Add one explicitly with `--include PATH`.
- Ollama model weights (gigabytes). Only manifests are exported; `ollama pull`
  recreates the models on the target. If the system Ollama service owns its store,
  manifests may not be writable on import: the tool says so and suggests
  `--ollama-models DIR` or a plain `ollama pull`.
- Runtime directories, `node_modules`, embedded browsers.

## Custom harnesses

If a harness is not in the catalog, declare it once:

```bash
harness-export catalog add mytool --path .mytool --name "My Tool"
harness-export catalog add acme --path .config/acme,.acme-cache --name "Acme CLI" \
    --rule "skills/**=skills" --rule "cache/**=cache"
harness-export catalog list
harness-export catalog remove mytool
```

Paths must be relative to `$HOME`, normalised, without `..`. An identifier cannot
shadow a built-in harness, and a root cannot overlap one. The declaration lives in
`~/.config/harness-export/harnesses.json` (override with `HARNESS_EXPORT_CONFIG`,
or follow `XDG_CONFIG_HOME`), is validated on every read, and is merged with the
built-in catalog. Invalid entries are reported and skipped; they never corrupt
the rest. See [examples/harnesses.example.json](examples/harnesses.example.json).

Safety rules keep applying: a user-declared root can never make lock files,
temporary files or SQLite sidecars exportable.

## Security model

- The archive contains **all your credentials**. It is encrypted by default with
  GnuPG (AES-256, strengthened SHA-512 S2K derivation). Archive, `.partial`,
  `.sha256` and passphrase-bearing files are created mode `0600` regardless of
  `umask`. No plaintext copy is written unless you pass `--plaintext`.
- Every member is hashed with SHA-256 as it enters the archive; the manifest is
  the **last** member, so a truncated archive is detectable. `verify` re-reads the
  whole archive and compares every file.
- Encrypted archives are authenticated: a wrong passphrase or a modified byte
  fails loudly (exit 2 or 4).
- SQLite databases are checked with `PRAGMA quick_check` **before** being put in
  place on restore.
- The runtime performs no network requests.

Treat the archive and the passphrase as two separate secrets, moved through two
separate channels. Never commit either one.

## Restore safety

1. `import --dry-run` prints the plan and writes nothing.
2. Nothing is written without `--yes` or a "yes" answer.
3. Every file that would be replaced is backed up first in
   `~/.harness-export-restore-backup-DATE/`, unless `--no-overwrite` is used.
4. Before any write, the tool refuses: an archive whose SHA-256 does not match,
   an archive different from the one the plan was computed on, a path escaping
   `$HOME` (`..`, symlinked parent), a file held open by an agent (unless
   `--force`), running as root, or insufficient disk space.
5. File **and directory** permissions are preserved (a `0700` vault comes back as
   `0700`). Agents running on the target are named: stop them first.
6. Archives written by a newer format version are refused; older ones restore
   as-is.

## Limitations

- **Rotating OAuth tokens** (Claude Code, Codex, OpenCode, Hermes) are copied but
  not machine-bound: whichever machine refreshes first invalidates the other.
  Stop agents on the old machine, or re-authenticate on the new one.
- Machine-bound or installation-bound keys must be re-authenticated.
- The export is consistent file by file, not as a single instant. A file changed
  while the archive is being written can be captured in its previous state; a file
  that vanishes is reported and the run exits 5.
- `/proc`-based detection of files in use is Linux-only. On macOS the restore
  plan still works but cannot warn about open files: stop your agents first.
- `diff` compares the archive's inventory: files that exist only on this machine
  are not listed. Live SQLite databases are reported as "not compared".
- Two encrypted archives compared in one `diff` must share the same passphrase.
- No conversion between harnesses and no continuous synchronisation.

## Development

```bash
python3 -m unittest discover -s tests -t .    # 219 tests, isolated temporary HOMEs
ruff check .
python3 -m build && python3 -m twine check dist/*
```

The suite is layered and documented in [tests/README.md](tests/README.md):
unit, functional CLI, safety, real subprocess end-to-end, non-regression
contracts and past-bug regressions. Two extra gates are available:

```bash
python3 -m coverage run --branch --source=harness_export -m unittest discover -s tests -t .
python3 -m coverage report --omit='harness_export/catalog_data.py'   # current: 87 % branches
python3 tools/mutation_check.py    # breaks eight behaviours, expects red, restores
```

Design trade-offs and deliberately deferred features are recorded in
[ROADMAP.md](ROADMAP.md).

Layout:

- `harness_export/catalog_data.py` — generated by `tools/build_catalog.py` from
  the public [clients.dev](https://clients.dev/llms.txt) catalog; do not edit by hand.
- `harness_export/catalog.py` — catalog, classification rules, user catalog merge.
- `harness_export/scan.py` — read-only inventory.
- `harness_export/archive.py` — streaming tar + gpg, manifest, verification.
- `harness_export/compare.py` — archive vs archive, archive vs HOME.
- `harness_export/doctor.py` — offline preflight checks.
- `harness_export/restore.py` — plan, safety checks, atomic apply.
- `harness_export/cli.py` — command line, bilingual help/menu, exit codes.

See [CONTRIBUTING.md](CONTRIBUTING.md) for the test-first workflow and
[SECURITY.md](SECURITY.md) for vulnerability reporting.

## License

MIT — see [LICENSE](LICENSE). Copyright (c) 2026 ZiRaOmega.
