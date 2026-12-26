# Changelog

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
