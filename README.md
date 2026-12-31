# qready: quantum readiness scanner for Solana programs

> **Correction (25 December 2026).** An earlier version of the 25 December live-traffic result and the Race Update #4 video said Pyth's receiver runs `sol_secp256k1_recover` on essentially every price update (141 of 145 invocations). **That is wrong.** The compute-unit census assumed any invocation costing at least 25,000 CU contained a recovery. Pyth's ordinary `PostUpdate` instruction costs about 28,800 CU and contains no recovery: it only checks that the message was already verified. The signature recovery runs in a separate program, Pyth's Wormhole receiver (`VerifyEncodedVaaV1`, about 81,725 CU), and inline only in the rare `PostUpdateAtomic` (about 114,400 CU). The static finding stands: the receiver bytecode does contain a `secp256k1_recover` call site, `PostUpdateAtomic` reaches it inline, and the Wormhole receiver runs it. But "once per ordinary price update" was not shown. We found this by re-checking our own data, and Pyth's published source confirms it: in [`lib.rs`](https://github.com/pyth-network/pyth-crosschain/blob/main/target_chains/solana/programs/pyth-solana-receiver/src/lib.rs) only `post_update_atomic` verifies guardian signatures. The census tool and the section below are corrected accordingly.

Paste a Solana program ID (or point it at a repo) and see every place the program depends on cryptography that a
quantum computer, or the December 2026 BN254 result, would break, with the migration path for each.

```
$ qready scan worm2ZoG2kUd4vFXhvjh93UUH596ayRfgQ2MgjNMTth

qready 0.2.0  ·  worm2ZoG2kUd4vFXhvjh93UUH596ayRfgQ2MgjNMTth
  loader: upgradeable (BPFLoaderUpgradeable) · SBPF v0 (legacy) · 973,360 bytes · upgrade authority: 2rCAC1VK…

   QUANTUM-EXPOSED   Its code relies on elliptic-curve cryptography a quantum computer would break; it needs its own migration plan.

  HIGH     Verifies secp256k1 signatures itself through the secp256k1 (Ethereum-style) signature precompile
      · secp256k1 program id KeccakSecp256k11111111111111111111111111111 found as four 64-bit constants in code
      · Instructions sysvar id found as raw bytes at file offset 0x4cf18 (instruction introspection)
      ...
      → Plan a second, post-quantum signature check this program can switch to ...
```

## Why

Solana's post-quantum plan protects wallets (backup-key registration, target 31 March 2027) and validators (hash-based
consensus, end of 2027). Programs are a separate problem. In Anza's words, the exception to "most programs should not
notice a switch" is "programs that check signatures themselves, such as bridges, which will need their own upgrade
path. We are still working through which programs and features are affected." Separately, on 6 December 2026 the Ethereum Foundation said BN254,
the curve behind most Groth16 verifiers on Solana, "should now be treated as insecure, including against classical,
non-quantum attackers", and Solana Developers asked teams using it to assess their exposure.

Generic Solana scanners look for bug classes. qready answers one narrower question: which cryptography does this
deployed program depend on, and what breaks it?

## What it checks

**Deployed bytecode** (fetched read-only with `getAccountInfo`, never signed or sent):

| Finding | What qready looks for | Threat |
|---|---|---|
| `QR-BN254` | `sol_alt_bn128_group_op` / `_compression` calls; pairing ops mark a Groth16-style verifier | classical (EF: treat as insecure now) |
| `QR-POSEIDON-BN254` | `sol_poseidon` (BN254 field only) | classical (EF: treat as insecure now); state must be recomputed |
| `QR-PRECOMPILE-*` | Ed25519 / secp256k1 / secp256r1 precompile ids in code or rodata, plus the Instructions sysvar | quantum |
| `QR-SECP256K1-RECOVER` | `sol_secp256k1_recover` | quantum |
| `QR-CURVE-OPS` | `sol_curve_*` arithmetic, with the curve resolved from the call argument (Ristretto, Edwards, BLS12-381, secp256r1) | quantum |
| `QR-PRIVATE-STATE` | a BN254 pairing (proof verifier) or Ristretto arithmetic: likely private state whose encryption runs off-chain, so qready cannot rate it (info, verdict unchanged) | quantum |
| `QR-CURVE-CHECK` | only `sol_curve_validate_point` on Curve25519 (often a wallet-key vs PDA check) | not affected (info) |
| `QR-MODEXP` | `sol_big_mod_exp` (often RSA) | quantum, low confidence |
| `QR-UPGRADE-KEY` / `-PDA` / `QR-IMMUTABLE` | who can replace the program: a single Ed25519 key, a program-derived address (multisig/governance), or nobody | quantum |
| `QR-HASHES`, `QR-KECCAK-P1600` | hash-only syscalls (good news) | not affected |

It reads both kinds of syscall linking: dynamic relocations (SBPF v0 to v2) and static syscalls, where the call
immediate is `murmur3_32(name)` (SBPF v3, SIMD-0178). 64-bit constants are collected from `lddw` and `mov32`+`hor64`
pairs, so program ids compiled into comparisons are found even when they are not stored as raw bytes.

**Source** (a local folder or a public GitHub URL, shallow clone, nothing executed): direct dependencies in every
`Cargo.toml` and `package.json` (groth16-solana, ark-bn254, light-poseidon, k256, libsecp256k1, solana-zk-sdk, p256,
blst, snarkjs, ...), code patterns (`alt_bn128_*`, `ed25519_program::ID`, `load_instruction_at_checked`, ...), and
`solana-winternitz` 0.1.x in `Cargo.lock`, whose signatures lack a checksum and can be forged. Hits under `tests/`,
`examples/` and dev-dependencies are reported as info.

Every finding carries its evidence (call offsets, constants, file and line), a plain-English reason, and the
migration path with links to the primary source.

## The three-way split

Every finding is reported in three parts, always in this order, so a dependency is never mistaken for proof that
something runs or that it can be exploited:

1. **Dependency** — what the program's code contains or calls, with the evidence (call offsets, constants, file and
   line).
2. **Runtime usage** — whether we actually saw it run. The default is **"not observed"**, because a static read
   cannot show whether or when the code runs. It is never inferred from static reachability: "reached from the
   entrypoint" means a path exists in the code, not that live transactions take it.
3. **Security risk** — what follows if the dependency matters, with the source for the claim. Exploitability is
   marked **"not assessed"**: qready does not test whether a finding can actually be exploited.

For example, the BN254 finding reads:

- **Dependency:** the program calls the BN254 (alt_bn128) syscalls — a Groth16-style proof verifier.
- **Runtime usage:** not observed by this scan.
- **Security risk:** on 6 December 2026 the Ethereum Foundation said BN254 "should now be treated as insecure,
  including against classical, non-quantum attackers"; exploitability not assessed.

What the scan **can't** show: whether the code actually runs on real mainnet transactions, and whether anything it
finds is exploitable.

## Where to change it

A finding a developer can act on names the code to change, not only the dependency. Give qready the program's source
and every finding gets a **Where to change it** block and a short **What to consider for the migration** list:

```
python3 -m qready scan gtwqvLL93XK7pC2eMvfGamqokvs19AytzaVhrL2iKiz --source auto
```

```
HIGH  Recovers secp256k1 (Ethereum-style) signers with sol_secp256k1_recover
  Where to change it:
  · bytecode: sol_secp256k1_recover call at file offset 0x164a8, inside the function at 0x16440, 5 call(s) below the entrypoint
  · source: programs/solana-axelar-gateway/src/state/verification_session.rs:146 in fn verify_ecdsa_signature,
    called from process_signature <- verify_signature_handler <- verify_signature (callers matched by name)
      solana_secp256k1_recover::secp256k1_recover(&hashed_message, *recovery_id, signature);
  · dependency: programs/solana-axelar-gateway/Cargo.toml:17 declares solana-secp256k1-recover 3.1.1 (Cargo.lock)
  · (source matches the deployed bytecode: https://github.com/axelarnetwork/axelar-amplifier-solana@3a1f2e7fa4c5)
  What to consider for the migration:
  1. Start with the signers, not the call: list whose secp256k1 keys this check accepts ...
  2. Add a second verification path instead of editing this one in place ...
  3. Plan for size: a Falcon-512 signature is 666 bytes and its public key 897 bytes ...
```

How it works, and how far to trust it:

- **Is this source the deployed code?** `--source auto` asks the public verified-build registry (verify.osec.io) which
  commit it built for the program, and compares the registry's hash with the sha256 of the bytes qready just read from
  the chain. Only an equal hash prints "source matches the deployed bytecode". A redeploy after the last verified build,
  a local folder, or a commit the registry did not build are all printed as "source NOT proven to match".
- **Which code?** qready finds the crate that declares the program id (or binds a constant holding it, as the
  Wormhole shims do; an interface crate gives way to the program crate that links it, as in Token-2022) and follows its
  `path =` dependencies. Lines in other crates of the repository, in tests, in comments, and in code built only off-chain
  (`#[cfg(test)]`, `#[cfg(not(target_os = "solana"))]`) are not locations.
- **Function and callers.** The function around each line is read from the source. The callers are matched by name in
  the same crates, so they are a hint of which instruction reaches the line, not a compiled call graph; a common name
  such as `add` only counts when the call is written with its module path.
- **Dependency.** The `Cargo.toml` line that declares a crate providing the primitive, with its version from
  `Cargo.lock`. When no line of the program's own crates makes the call, the report says so and names the crate.
- **Without source** a finding still gets its bytecode location: the call offset, the function holding it and how deep
  it sits below the entrypoint.
- **SARIF.** Source lines and `Cargo.toml` lines become SARIF locations, so GitHub code scanning marks them in the file
  view when the action runs in the program's repository: `target: <your program id>`, `source: .`.

Checked against the hand labels in [docs/accuracy-ground-truth.md](docs/accuracy-ground-truth.md): all 11 positives
land on the file and one of the lines the hand label cites. Run and table: [readiness/2026-12-29-where](readiness/2026-12-29-where/README.md).

## Install and run

Python 3.11+, no dependencies.

```
git clone https://github.com/swiftbotlabs/qready && cd qready
python3 -m qready scan SySTEM1eSU2p4BGQfQpimFEWWSC1XDFeun3Nqzz3rT7     # a program id (mainnet)
python3 -m qready scan path/to/program.so                               # a local build
python3 -m qready scan ./my-anchor-workspace                            # source
python3 -m qready scan https://github.com/Lightprotocol/groth16-solana  # a public repo
python3 -m qready serve                                                 # local web page on http://127.0.0.1:8765
```

Options: `-o report.md`, `-o report.json`, `-o report.sarif` (repeatable), `--json`, `--rpc <url>` or
`$QREADY_RPC` (default: the public mainnet endpoint), `--cache <dir>`, and `--fail-on high` to exit 3 in CI.
`qready batch ids.txt out/` scans a list of program ids into one report per program plus `index.json`.
Reachability runs automatically; each curve/secp256k1 finding's evidence says whether the call is reached from the entrypoint.
`--source auto` (or a folder, or `https://github.com/<owner>/<repo>@<commit>`) adds the source lines of each finding;
`--source-cache <dir>` reuses checkouts named `<owner>__<repo>@<commit10>`.
`--brief` prints the short view a maintainer needs first: what is exposed, the line to change, the first step. The full
report stays the default and holds the evidence.

### In CI (GitHub Actions)

Use the packaged action:

```yaml
- uses: swiftbotlabs/qready@v0.2.0
  with:
    target: .            # a program id, a .so, a repo path, or a URL
    fail-on: high        # critical | high | medium | low | none
    output: qready.sarif
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with: { sarif_file: qready.sarif }
```

Or run the steps yourself:

```yaml
- uses: actions/setup-python@v5
  with: { python-version: "3.12" }
- run: pip install git+https://github.com/swiftbotlabs/qready
- run: qready scan . -o qready.sarif --fail-on critical
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with: { sarif_file: qready.sarif }
```

## First results

Scans of a few well-known mainnet programs, 11 December 2026 (full reports in [`examples/`](examples/)):

| Program | Verdict | Main finding |
|---|---|---|
| Light Protocol system `SySTEM1e…` | TREAT AS INSECURE (BN254) | BN254 pairing verifier (add, mul, pairing) + Poseidon over BN254 |
| Wormhole core bridge `worm2ZoG…` | QUANTUM-EXPOSED | checks guardian signatures through the secp256k1 precompile |
| Pyth receiver `rec5EKMG…` | QUANTUM-EXPOSED | `sol_secp256k1_recover` call |
| Token-2022 `TokenzQd…` | QUANTUM-EXPOSED | Ristretto group operations (confidential transfers) |
| Squads v4 `SQDS4ep6…` | LOW EXPOSURE | hash syscalls only; immutable |

These are statements about bytecode, not audits. The teams behind these programs know their cryptography; the point
is that a reviewer can now see the dependency in seconds and follow the evidence.

**Measured accuracy.** We compared qready's crypto detectors with the public source of 26 programs, chosen and labelled
before the scans of this measurement. On the 22 programs that qready had not seen before, it found all 11
source-confirmed uses, with 0 misses and 0 false alarms. A later scan of 100 live mainnet programs did turn up one false alarm — a signature-precompile program id that was only an entry in an allow-list, not a real check — which we found ourselves and fixed with a guard and a test. The other four only confirm negatives. It is a small set, not
a large benchmark. Method, labels with `file:line` evidence and every excluded case:
[docs/accuracy.md](docs/accuracy.md).

## Limits (read before acting on a report)

The full threat model, including what "quantum-exposed" does and does not mean, is in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

Every report is meant to be checked line by line: each finding names its **source and time** (for a program, the ledger
slot and UTC that `getAccountInfo` was answered at, and the RPC method), and the report ends with a **"Not confirmed"**
block listing what this scan did not verify for that program.

- A call site in bytecode proves the dependency is linked in. qready now runs a static call-graph check from the
  program's entrypoint (`qready.reach`) and marks each curve/secp256k1 call site `direct`, `indirect` or `not reached`,
  and says when every path passes a fixed-value comparison first, without claiming what that value is. This proves a path exists in the code. To tell whether
  live transactions take it, qready reads what real transactions actually spent: `sol_secp256k1_recover` costs a fixed
  25,000 compute units, and compute units are recorded on-chain, so `tools/recover_census.py` classifies each program
  invocation by cost. A cost over 25,000 CU is
  only a screen, not proof that a recover ran: an instruction can cost that much for other reasons (Pyth's `PostUpdate`
  does). For a call whose cost is masked by a larger instruction, `qready.replay` loads the deployed program
  into an in-process validator, patches each recover call to a no-op, and takes the compute-unit difference.
- Curve ids and BN254 operation types come from a short backward scan for the constant loaded into `r1`; when the
  value is not a nearby constant the finding says so.
- A precompile id found without the Instructions sysvar is reported with medium confidence.
- A program-derived upgrade authority could be any program; qready does not yet identify which multisig or
  governance program controls it.
- Source rules cover direct dependencies and common code patterns, not every library that wraps a curve.
- Source lines are only as good as the match: trust them as the deployed code only when the report says "source
  matches the deployed bytecode". Callers are matched by name, a hint rather than a call graph. When no crate in the
  repository declares the program id (LayerZero sets it at build time), the lines come from the whole repository and
  the report says so.
- BN254 status follows the Ethereum Foundation and Solana Developers statements of 6 and 8 December 2026; qready
  will update its wording as those teams publish details.

## Roadmap

- Done 11 December 2026: [readiness table](readiness/2026-12-11/README.md) of the 50 most-used mainnet programs, with a
  report per program. Re-run monthly with `tools/top_programs.py` and `tools/readiness_table.py`.
- Done 23 December 2026: reachability. A static call graph from the entrypoint marks each curve/secp256k1 call site
  `direct`, `indirect` or `not reached`. On the 23 December table all 8 programs with such a call site reach it directly;
  Jupiter v6's `sol_secp256k1_recover` (offset `0xb5210`) is one of them. **Corrected 25 December 2026:** our Race
  Update #3 said that call is reached only through one instruction and never on an ordinary swap. That is withdrawn. The
  "instruction match" qready reported there is the program's check of its own id near the entrypoint, which nearly all of
  its code sits behind. The scan does not show which instructions lead to the call. qready now labels that check for
  what it is (`tests/test_reach.py`).
- Done 23 December 2026: provenance and a "Not confirmed" block. Every finding is stamped with where its evidence came
  from and when (program: ledger slot + UTC + `getAccountInfo`), and each report ends with an honest, program-specific
  list of what the scan did not verify (live use, who approves upgrades behind a PDA, off-chain cryptography, and so on).
- Done 25 December 2026: live-traffic measurement, **corrected.** A compute-unit census (`tools/recover_census.py`)
  reads recent real transactions and reports what each program invocation cost. Our first version treated any
  invocation of at least 25,000 CU (the fixed cost of `sol_secp256k1_recover`) as one that ran a recover, and concluded
  the flagged call ran on essentially every Pyth price update. **That inference was wrong.** Pyth's ordinary
  `PostUpdate` costs about 28,800 CU and contains no recovery. The recovery runs in a separate program, Pyth's Wormhole
  receiver (`VerifyEncodedVaaV1`, about 81,725 CU), and inline only in the rare `PostUpdateAtomic` (about 114,400 CU).
  In our sample of 145 invocations, the 137 `PostUpdate` calls ran no recover and only the 4 `PostUpdateAtomic` calls
  did. So Pyth's price feed does depend on secp256k1 recovery and it does run on-chain, but not once per ordinary price
  update. The evidence is Pyth's published source (only `post_update_atomic` verifies guardian signatures;
  `post_update` checks that the message is already marked verified) and the instruction names and costs in live
  transaction logs. The census tool no longer infers a recover from cost, and a regression test makes sure a cost like
  `PostUpdate`'s is never reported as one. The replay harness (`qready.replay`, `tests/test_replay.py`) compares a real
  run with one whose recover calls are patched out; our standalone replay of an inner `PostUpdate` stops at a signer
  check, so it proves nothing about this case.
- Done 29 December 2026: **where to change it**, after the STVN judge asked that each finding show the exact file and
  call site and what to consider for the migration. Each finding now names its bytecode call site and the function
  holding it; with `--source auto` also the source file, line, function, callers and `Cargo.toml` line, from the
  commit whose verified build matches the deployed bytes; and three or fewer short migration notes. 20 flagged
  programs re-scanned in [readiness/2026-12-29-where](readiness/2026-12-29-where/README.md).
- Next: replay a top-level atomic price update, and drive an inner recover call through its full calling-instruction
  context (CPI + `invoke_signed`).
- Identify which multisig or governance program controls a PDA upgrade authority.
- Follow the PQ Key Registry and proof-of-key-ownership rollout and add "migrated" checks.

## Sources

- Anza, "Solana's post-quantum path in the AI era": https://www.anza.xyz/blog/solanas-post-quantum-path-in-the-ai-era
- Anza, "Securing Solana against a powerful quantum adversary": https://www.anza.xyz/blog/securing-solana-against-a-powerful-quantum-adversary
- Solana Foundation BN254 to BLS12-381 examples: https://github.com/solana-foundation/program-examples/tree/main/cryptography/bn254-to-bls12-381
- SIMD-0178 static syscalls, SIMD-0388 BLS12-381 syscalls, SIMD-0579 Keccak-p1600: https://github.com/solana-foundation/solana-improvement-documents

## License

MIT. Built by Swift Bot Labs.
