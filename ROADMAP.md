# Roadmap and design trade-offs

This file records what was considered, what shipped, and why the rest was
deferred. It exists so the same ground is not re-argued every release.

## Principles

- Reuse the existing modules (`scan`, `archive`, `manifest`, `restore`,
  `catalog`, `content`) instead of adding parallel machinery.
- A feature must answer a question the user actually has during a migration or a
  backup, not merely be possible.
- Read-only commands stay read-only; nothing gains write access to `$HOME` by
  accident.
- No new runtime dependency beyond GnuPG.

## Shipped in 1.1.0

| Command | Question it answers | Why now |
|---|---|---|
| `inspect` | What is inside this archive? | The only way to see the inventory was to restore it or read JSON by hand. |
| `diff A B` | What changed between two backups? | Turns two archives into a reviewable change set. |
| `diff ARCHIVE --home DIR` | Did the migration actually land? | Hashes the target, so "complete, without loss" is proven, not assumed. |
| `doctor` | Can this machine export and restore? | GnuPG, permissions, catalog and disk failures were discovered mid-operation. |
| `export --verify` | Is the archive I just wrote readable? | Unattended backups need a fail-fast check before the job reports success. |

## Considered and deferred

| Candidate | Why not now |
|---|---|
| `rollback --from BACKUP_DIR` | The backup holds replaced files, but not the files an import *created*: a correct undo needs a journal written during restore. Half an undo is worse than none. |
| Scheduled backups (`schedule install`) | Writing systemd units or crontab entries touches the user's machine; out of scope for a tool that has never installed itself. The README documents a cron-safe invocation instead. |
| Incremental / differential archives | Archives must stay self-contained and independently restorable; a chain of deltas changes the format and the failure modes. |
| Deduplication / compression tuning | `tar.gz` plus GnuPG already dominates the size; dedup would add complexity for little gain on text configuration. |
| Remote transfer (SSH, HTTP) | Adds a network surface, authentication and retry semantics. Moving the archive with `scp`/`rsync` already works and keeps the tool offline. |
| `import --keep-both` | Conflict naming and downstream harness behaviour are ambiguous; `--no-overwrite` plus a manual merge is honest. |
| Windows support | Path, symlink and permission semantics differ deeply; the catalog and restore checks assume POSIX. Not claimed. |
| Faster `inspect` | The manifest is the last member, so reaching it requires decrypting the stream. Fixing that means a format change (manifest first + separate digest), not a code tweak. |

## Next candidates, ranked

1. **Restore journal + `rollback`** — highest safety value, needs a journal format
   and tests for interrupted imports.
2. **`diff --home --extra`** — list files present on the machine but absent from
   the archive, using `scan`; useful for detecting manual drift, at the cost of a
   full scan.
3. **`prune` for dated archives and backup directories** — retention with a dry
   run by default.
4. **Config file defaults** (`~/.config/harness-export/config.json`) — fewer flags
   for recurring use; must not shadow explicit CLI values.
