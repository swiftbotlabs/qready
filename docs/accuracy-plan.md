# qready detector accuracy — measurement plan (pre-registered; draft until the list is committed)

> **Working notes, kept as committed.** This plan was committed at `56d3e1c` **before any program in
> [`accuracy.md`](accuracy.md) was scanned**, in the same commit as the frozen set (`accuracy-set.md`) and the
> source-based labels (`accuracy-ground-truth.md`) — neither of which changed after scanning. The pre-scan candidate
> guesses below (see "The 48 — detector-coverage assessment") are left here unedited, so the plan reads as it was filed
> rather than tidied to match the outcome. Where a pre-scan guess here differs from what reading the source found, the
> measured label in `accuracy.md` governs.

Purpose: a credible accuracy number Kay would accept. The seven-program run (docs/accuracy.md) is only a
**pilot** used to find bugs, NOT the published number. Its weaknesses, which this plan fixes: too few programs;
several were used while qready was built; and ground truth from a program's *design* is not the same as its
*source*.

Target date: by 5 January 2027 (Virtax 28 Dec and Ringback 29 Dec come first).

## Rules (fixed BEFORE any program is scanned)
1. **Pick the list first, by rule, and commit it before scanning** (this file + a frozen `accuracy-set.json`),
   so nothing is cherry-picked after seeing a result.
2. **Size & balance:** ~20–30 programs; **at least one third** with NO occurrence of the target cryptography
   (negative controls), spread across the detectors (BN254, Poseidon, secp256k1 precompile, Curve25519/Ristretto
   curve-ops; add Ed25519/secp256r1 precompiles only if a confident source-backed positive exists).
3. **Public source + build match:** each program must have public source AND a source commit that matches the
   deployed build — **prefer verified builds** (Solana verified-build / OtterSec osec registry). For each program,
   record whether the deployed bytecode hash matches the source build: **confirmed** or **not confirmed** (and if
   not confirmed, it is dropped or flagged, never counted as ground truth).
4. **Ground truth from SOURCE, not design.** For each program × detector, read the source and record whether the
   program's own code calls that cryptography, with **file and line**. Only then scan the deployed bytecode and
   compare. Where the source is ambiguous, say so and **leave that cell out of the count**.
5. **Seen-before vs new.** Mark every program qready's detectors were developed or tested against (Light,
   Wormhole, Pyth, Token-2022, Squads, and anything in `examples/`) as **seen-before**. Report seen-before and
   new programs **separately**; the headline number is the NEW set. Keep the new programs untouched until the
   final run (don't tune detectors on them).
6. **Report counts, not only percentages** (numbers stay small): per detector, hits / misses / false alarms, plus
   the full list. Publish every miss and false alarm.
7. **Runtime usage is NOT part of this score** — accuracy is detector correctness (does qready find the
   dependency the source shows), not whether the code runs.

## Candidate pool (to be narrowed to the committed list after the build-match check)
Open-source Solana programs across the detectors + negatives, e.g.: SPL Token, Token-2022, Associated-Token,
Memo, Stake Pool, Governance; Light Protocol; Wormhole core; Pyth receiver; Squads v4; Metaplex (Token Metadata,
Bubblegum); Jupiter; and several AMM/lending programs (Orca, Raydium, Kamino, MarginFi, Drift) as likely
negatives for these specific detectors. The source-fetch task (below) reports which have a confirmed build match;
the final ~20–30 is chosen from those by rules 1–2 and committed here before scanning.

## Steps
1. Local agent fetches the candidate sources at the deploy-matching commit and reports build-match per program
   (task filed 2026-12-26).
2. Freeze the list (rules 1–2), commit it.
3. Label ground truth from source (rule 4), file+line per detector.
4. Scan deployed bytecode, compare, tally counts (rule 6), publish misses/false alarms.
5. Headline = the NEW-program set; seen-before reported separately.

## Pilot findings (7 programs, 2026-12-26) — bug-finding only, NOT the published number
Counts (one positive per detector, design-labelled, mostly seen-before — do not publish):
- BN254 1/0/0, Poseidon 1/0/0, curve-ops 1/0/0 (all hit, no miss, no false alarm).
- secp256k1 1 hit / 1 "miss" / 0 false alarms — the "miss" is attribution: Pyth uses `sol_secp256k1_recover`
  (QR-SECP256K1-RECOVER), not the secp256k1 **precompile** (QR-PRECOMPILE-SECP256K1). qready DID detect secp256k1.
- No false alarms. The three negative controls (SPL Token classic, Memo, Squads v4) fired no crypto detector.
No qready detector bug surfaced; no detector was changed.

Two lessons folded into the published measurement:
1. **secp256k1 has TWO detectors** — the **precompile** (QR-PRECOMPILE-SECP256K1) and the **recover syscall**
   (QR-SECP256K1-RECOVER). Ground-truth labels must distinguish them; both are real secp256k1 dependencies.
2. **Coverage gap:** the pilot had no confident Ed25519-precompile (QR-PRECOMPILE-ED25519) or secp256r1-precompile
   (QR-PRECOMPILE-SECP256R1) POSITIVE. The published set must include source-confirmed positives for those two.

## Source set confirmed (2026-12-26, task 1226-1502)
- **48 programs** have a confirmed match between public source and the deployed build; sources on disk at
  /data/project/solana-quantum/accuracy-sources/TABLE.md. **The published list is chosen ONLY from these 48.**
- **16 named candidates have NO matching build and stay OUT of the score** (named in the published method with
  the reason "no confirmed deploy↔source build match"): Light, Wormhole core, Pyth receiver, Jupiter, Raydium,
  Drift, MarginFi, Orca main, Metaplex, ATA, Memo, and others — see TABLE.md.
- **Per-detector coverage:** check whether the 48 include a source-confirmed POSITIVE for each detector. Where a
  detector has none, publish it as **"not measured"** — do not stretch the set to manufacture one.
- **Sources are other people's code: READ them to label ground truth (file + line); never build or run them.**
- Order: this runs AFTER the Assay PR. Then choose 20–30 from the 48 by the rules above, commit the list before
  any scan, label from source, scan deployed bytecode, tally counts.

## The 48 — detector-coverage assessment (26 Dec; to CONFIRM by reading source, file+line)
The 48 build-matched programs EXCLUDE the pilot positives (Light, Wormhole core, Pyth are in the no-match set),
so positives must come from the 48. Likely coverage from program identity (NOT yet source-confirmed):
- BN254 + Poseidon: **privacy-cash** (`9fhQBbum…`, Privacy-Cash/privacy-cash, a zkcash/Groth16 program) — the
  candidate positive for both.
- secp256k1: **wormhole-shim** (verify-vaa-shim `EFaNWErq…`), **m0-portal** (wormhole-adapter) — VAA verification;
  possibly **atomiq** btc-relay.
- Curve25519 / curve-ops: **token-2022** (`Tokenz…`, confidential transfers; seen-before).
- Ed25519 precompile: **vector-ed** (`ed25519X8…`); possibly an axelar gateway.
- secp256r1 precompile: no obvious candidate in the 48 → likely **"not measured"**.
- PQ (not our classical/quantum detectors): vector-mldsa (ML-DSA-44), vector-falcon (Falcon-512) — useful as
  "migrated / not-exposed" checks if a detector covers that; otherwise negatives.
- Negatives (no special crypto — token/AMM/lending/system math): token (classic), klend, kvault, kfarms,
  orca-new, phoenix, gmx, 1inch, single-pool, degate, config, feature, lookup, scope, subscriptions, etc.
  Ample for the ≥1/3 negative requirement.

Next step (by 5 Jan, after Virtax/Ringback): read each candidate's source for which detectors its OWN code calls
(file+line), confirm the positives above, decide "not measured" per detector, pick 20–30 (≥1/3 negatives,
seen-before marked), commit the frozen list, THEN scan + tally counts. (Reading source ≠ scanning; the frozen
list is still committed before any bytecode scan.)
