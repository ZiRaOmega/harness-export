# Security Policy

## Sensitive data

An export archive can contain credentials, OAuth tokens, API keys, session data,
private conversations, SQLite databases, and other sensitive personal or
work-related information. Treat archives and any plaintext copies as highly
confidential. Do not share them or commit them to a repository.

Exports are encrypted with GnuPG by default. The explicit `--plaintext` option
disables that protection and is discouraged. If you must use it for a controlled
migration, protect the file from other users and securely remove it when it is no
longer needed. Transfer the archive and its passphrase through separate
channels; never store the passphrase alongside the archive or in source control.
Protect passphrase files and backups with the same care as the archive.

OAuth credentials may be copied, but refreshing a rotating token on one machine
can invalidate it on another. Stop using the old machine before refreshing on
the new one, or be prepared to authenticate again.

## Network behavior

The `harness-export` runtime does not make network requests. The optional catalog
regeneration tool (`tools/build_catalog.py`) fetches its public source data when
a contributor runs it; that is separate from normal program operation.

## Read-only commands

`inspect`, `verify`, `diff` and `doctor` never write: they open the archive (and,
for `diff --home`, the paths it names) for reading only. `diff --home` reads the
paths listed in the archive, including entries added with `--include` outside
HOME, so run it only against an archive you trust. It never follows a symlink to
write anywhere.

## Reporting a vulnerability

Please do not disclose suspected vulnerabilities in a public issue or other
public forum. Use GitHub's private vulnerability reporting for this repository
when it is available. If private reporting is unavailable, contact the
maintainers privately through GitHub and request a secure disclosure channel.
Include the affected version, a concise impact description, and steps to
reproduce where safe. Do not include real credentials, private archives, or
other users' data in a report.
