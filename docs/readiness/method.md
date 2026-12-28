# Solana program readiness — method and frozen program set

This measures how many of the most-used Solana mainnet programs depend on cryptography that a quantum computer — or
the BN254 break — would defeat. The program set is **frozen and committed before this scan**, so nothing is chosen by
looking at the results.

## Source and metric (one source, one metric, dated)
- **Source:** ProgramWatch — `https://programwatch.dev/api/top-programs` (public, keyless).
- **Metric:** program invocations over 24 hours, **including CPIs**, estimated from finalized blocks sampled by RPC.
  ProgramWatch excludes the Vote and ComputeBudget programs from this ranking.
- **Snapshot:** `capturedAt = 2026-12-23T21:02:12.983Z`, the top **100** programs. The exact response is committed
  verbatim at [`snapshot-2026-12-23.json`](snapshot-2026-12-23.json); the program ids, in rank order, are in
  [`ids.txt`](ids.txt).

## Selection rule
Scan **every** program in that snapshot — all 100, in rank order. Nothing is added or
dropped by hand. This file and the snapshot are committed before the scan results; because those commits are not public yet, the
guarantee to rely on is **reproducibility** — anyone can rebuild the exact set from the dated snapshot and this rule and
re-run the scan. The ranking is one 24-hour window of sampled invocations (including CPIs and bots), so programs that
secure much value but are called rarely are not in the set.

## What a scan reads
qready fetches each program's **deployed bytecode read-only** over RPC (`getAccountInfo` / the program's ProgramData
account); nothing is signed or sent on-chain. It then reports, per finding, the dependency (with its evidence and
whether it is reachable from the entrypoint), the runtime usage (not observed by a static scan), and the security risk
with the migration path. A finding is a **dependency to migrate, not a demonstrated exploit** — exploitability is not
assessed.

## How the count is kept honest
- **Every** program in the snapshot is in the count, including:
  - programs with **no readable bytecode** (closed / no ProgramData account / unresolved) — reported as "could not
    read," never silently dropped;
  - programs with **no breakable dependency** — reported as low exposure.
- The headline number is a count, not a percentage, and carries no dollar figure.
- secp256r1 is reported as "present / not present," not as a measured detector accuracy (that is in `accuracy.md`).

The totals are in `count.md`; per-program pages are held and follow after a flagged program's team has had notice. Earlier automatic reports on **39 of the 100** programs, 20 of them flagged, have been public in the older `readiness/2026-12-11` and `readiness/2026-12-23` folders since December (so we had already scanned those 39 when the set was frozen; what matters is that the set comes from the ranking, not from results).
