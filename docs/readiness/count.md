# Readiness of the 100 most-used Solana programs — the count

Scanned with qready on 2026-12-27, read-only, against the **frozen set** in [`method.md`](method.md): the top 100
Solana mainnet programs by 24-hour invocations (ProgramWatch snapshot `2026-12-23T21:02:12.983Z`). Every program in the
snapshot is counted, including the ones whose code could not be read. These are counts, not percentages, and carry no
dollar figure. Anyone can rebuild the exact set from the dated snapshot and the rule and re-run the scan.

## Headline

**41 of the 100 most-used Solana programs can be upgraded with a single Ed25519 key — a signature a large quantum
computer could forge, letting the holder replace the program's code.** Nobody can do this today; this is the end-2027
risk Solana's post-quantum plan is for.

## How a program's code can be changed (every program in one group; they add to 100)

| group | programs | meaning for the quantum-upgrade risk |
|---|---:|---|
| **Single Ed25519 key** | **41** | one on-curve key controls upgrades — one forged signature replaces the code |
| **Multisig / governance (PDA)** | **46** | several members approve upgrades; **still Ed25519**, so a large quantum computer breaks it too, just with more keys to forge — better, not safe |
| **Immutable** | **4** | no upgrade authority at all — the only group safe from this risk (its code also can't be fixed in place) |
| **Could not read** | **9** | 2 native builtin programs (no deployed bytecode) and 7 whose ProgramData account is closed — reported, not dropped |

So only **4** of the 91 readable programs are out of reach of the upgrade-key risk; the other 87 rest on Ed25519 keys,
41 of them on a single key.

## Breakable cryptography in a program's own code (a separate axis)

**7** of the readable programs verify a signature or run a curve operation a quantum computer would break in their own
logic — secp256k1 recovery (3), curve/Ristretto operations (2), and the Ed25519 (1) and secp256r1 (1) signature
precompiles. Of these 7, two are also in the single-key group and five in the multisig group. A further 11 programs only
**validate** a curve point (a lighter signal) and are not in the 7 above.

One more program carried three precompile ids, but inside a program-id **allow-list table**, not as a signature check:
qready reports that as "listed, use not confirmed" and does not count it. It was a false alarm we found and fixed — see
the note in [`accuracy.md`](../accuracy.md).

Counting a program once if it is in **either sharp category** — single-key upgrade or own-code crypto — **46** of the 91
readable qualify (41 + 7 − 2 overlap). The 46 multisig programs rest on Ed25519 keys too, so the number touched by the
upgrade-key risk in some form is 87; only the 4 immutable are out of reach.

## No BN254 in this set

BN254 — the curve the Ethereum Foundation flagged as insecure **today** — powers zero-knowledge verifiers (private
transfers, proofs, compression). Those are high-value but **low-invocation**, so none appears in a ranking by 24-hour
invocation count. qready does flag them on a direct scan: Light Protocol's system program reads "treat as insecure (BN254)" — its
report is in this repo's [`examples/`](../../examples) and in [`accuracy.md`](../accuracy.md). An invocation ranking surfaces the **upgrade-key** exposure; a ranking by value secured, or by ZK/compression
category, would surface BN254.

## Limits — read before using the number

- **One day of calls.** The ranking is 24 hours of sampled invocations (including CPIs and bots). Programs that secure
  a lot of value but are called rarely — many bridges, vaults and ZK verifiers — fall outside this top 100 and are not
  in these numbers.
- **A "single Ed25519 key" is what the chain shows, not necessarily one person's key.** qready calls an upgrade
  authority a single key when its address is **on the Ed25519 curve** (a normal keypair) rather than a program-derived
  address. That on-curve address may still be a shared multi-party (MPC) key, a hardware key, or an off-chain multisig
  that signs as one key — none of which is visible from outside. So "single key" is an upper bound on how concentrated
  the control is, not proof of it.
- A finding is a **dependency to migrate, not a demonstrated exploit** — exploitability is not assessed, and "reached
  from the entrypoint" means a code path exists, not that live traffic takes it.
- The set and rule are committed before the scan results, but those commits are not yet public, so the guarantee to
  rely on is **reproducibility** from the committed snapshot (`snapshot-2026-12-23.json`) and the rule — re-run the scan
  against it. ProgramWatch's live API samples a rolling 24-hour window and cannot be re-queried for a past date, so
  reproduce from the committed snapshot, not the live endpoint.

Only the total, the method and the list of 100 are published here; per-program pages are held and follow after a
flagged program's team has had notice (where a page later says a finding was hand-checked against the bytecode, that
was done for that page). Earlier automatic reports on **39 of the 100** programs, 20 of them flagged, have been public
in the older `readiness/2026-12-11` and `readiness/2026-12-23` folders since December.
