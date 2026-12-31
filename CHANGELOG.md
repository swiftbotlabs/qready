# Changelog

## 0.3.2 — 2026-12-31

- The signature-size note named only the old 1,232-byte transaction limit. Version 1 transactions, live on mainnet
  since September 2026, hold 4,096 bytes: the note now says what fits in each. Reports made before today carry the old note.

## 0.3.1 — 2026-12-31

- `qready scan ... --brief`: a few lines per finding (what is exposed, the line to change, whether that source matches
  the deployed bytes, the first step) and where to tell us a line is wrong. The full report is unchanged and stays the
  default. A precompile id that is only listed is still shown as "listed, use not confirmed", never as clean.

## 0.3.0 — 2026-12-29

Every finding says where to change it and what to consider for the migration.

- New per-finding JSON keys, after the three-way split: `where_to_change` (`bytecode`: call offset, the function
  holding it, call depth, reachability, or where a precompile id is stored; `source`: file, line, code, function,
  callers matched by name, the import it comes from, `Cargo.toml` lines with `Cargo.lock` versions, and
  `matches_deployed`) and `consider` (up to three short migration notes; empty where nothing needs doing).
- `qready scan <program id> --source auto|<folder>|https://github.com/<owner>/<repo>@<commit>` and
  `--source-cache <dir>`; `qready batch ... --source auto`. `auto` takes the commit from the verified-build registry and
  marks the lines as the deployed code only when the registry's hash equals the sha256 of the bytes read from the chain.
- `meta.source_tree` records the label, program crate, linked crates, files read, and why the source is or is not
  proven to match.
- Text and Markdown reports gain "Where to change it" and "What to consider for the migration"; SARIF results gain
  physical locations for source and `Cargo.toml` lines, and the notes in the rule help.
- `tools/where_table.py` builds the summary table of a run.

## 0.2.0 — 2026-12-26

The report JSON changed to the three-way split: every finding is now reported as a cryptographic **dependency**,
its **runtime usage**, and the **security risk** that follows.

Per-finding JSON fields:

- OLD top-level keys `evidence`, `why`, `migration` →
  NEW `dependency` (`{"what", "evidence"}`), `runtime_usage`, `security_risk` (`{"why", "exploitability",
  "migration"}`).
- New `runtime` field on findings (serialised as `runtime_usage`), defaulting to "not observed" — a static read
  cannot show whether or when the code runs, and it is never inferred from static reachability.
- `security_risk.exploitability` is always "not assessed".

Other changes:

- Source-tree scans now say "source" instead of "bytecode" in their rendered output (the runtime line and the
  Markdown footer); program and local-file scans still say "bytecode".
