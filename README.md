# qready: quantum readiness scanner for Solana programs

Paste a Solana program ID (or point it at a repo) and see every place the program depends on cryptography that a
quantum computer, or the December 2026 BN254 result, would break, with the migration path for each.

```
$ qready scan worm2ZoG2kUd4vFXhvjh93UUH596ayRfgQ2MgjNMTth

qready 0.1.0  ·  worm2ZoG2kUd4vFXhvjh93UUH596ayRfgQ2MgjNMTth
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
| `QR-BN254` | `sol_alt_bn128_group_op` / `_compression` calls; pairing ops mark a Groth16-style verifier | classical, now |
| `QR-POSEIDON-BN254` | `sol_poseidon` (BN254 field only) | classical, now (state must be recomputed) |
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

### In CI (GitHub Actions)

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
| Light Protocol system `SySTEM1e…` | EXPOSED NOW | BN254 pairing verifier (add, mul, pairing) + Poseidon over BN254 |
| Wormhole core bridge `worm2ZoG…` | QUANTUM-EXPOSED | checks guardian signatures through the secp256k1 precompile |
| Pyth receiver `rec5EKMG…` | QUANTUM-EXPOSED | `sol_secp256k1_recover` call |
| Token-2022 `TokenzQd…` | QUANTUM-EXPOSED | Ristretto group operations (confidential transfers) |
| Squads v4 `SQDS4ep6…` | LOW EXPOSURE | hash syscalls only; immutable |

These are statements about bytecode, not audits. The teams behind these programs know their cryptography; the point
is that a reviewer can now see the dependency in seconds and follow the evidence.

## Limits (read before acting on a report)

The full threat model, including what "quantum-exposed" does and does not mean, is in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

Every report is meant to be checked line by line: each finding names its **source and time** (for a program, the ledger
slot and UTC that `getAccountInfo` was answered at, and the RPC method), and the report ends with a **"Not confirmed"**
block listing what this scan did not verify for that program.

- A call site in bytecode proves the dependency is linked in. qready now runs a static call-graph check from the
  program's entrypoint (`qready.reach`) and marks each curve/secp256k1 call site `direct`, `indirect` or `not reached`,
  and names any instruction discriminator that must match first. This proves a path exists in the code. To tell whether
  live transactions take it, qready reads what real transactions actually spent: `sol_secp256k1_recover` costs a fixed
  25,000 compute units, and compute units are recorded on-chain, so `tools/recover_census.py` classifies each program
  invocation by cost. For a call whose cost is masked by a larger instruction, `qready.replay` loads the deployed program
  into an in-process validator, patches each recover call to a no-op, and takes the compute-unit difference.
- Curve ids and BN254 operation types come from a short backward scan for the constant loaded into `r1`; when the
  value is not a nearby constant the finding says so.
- A precompile id found without the Instructions sysvar is reported with medium confidence.
- A program-derived upgrade authority could be any program; qready does not yet identify which multisig or
  governance program controls it.
- Source rules cover direct dependencies and common code patterns, not every library that wraps a curve.
- BN254 status follows the Ethereum Foundation and Solana Developers statements of 6 and 8 December 2026; qready
  will update its wording as those teams publish details.

## Roadmap

- Done 11 December 2026: [readiness table](readiness/2026-12-11/README.md) of the 50 most-used mainnet programs, with a
  report per program. Re-run monthly with `tools/top_programs.py` and `tools/readiness_table.py`.
- Done 23 December 2026: reachability. A static call graph from the entrypoint marks each curve/secp256k1 call site
  `direct`, `indirect` or `not reached`. On the 23 December table all 8 programs with such a call site reach it directly;
  Jupiter v6's `sol_secp256k1_recover` is reached only through one instruction whose 32-byte discriminator is checked
  first (it hashes with keccak256 then recovers an Ethereum-style signer), not on an ordinary swap.
- Done 23 December 2026: provenance and a "Not confirmed" block. Every finding is stamped with where its evidence came
  from and when (program: ledger slot + UTC + `getAccountInfo`), and each report ends with an honest, program-specific
  list of what the scan did not verify (live use, who approves upgrades behind a PDA, off-chain cryptography, and so on).
- Done 25 December 2026: live-traffic measurement. A compute-unit census (`tools/recover_census.py`) reads recent real
  transactions and, because `sol_secp256k1_recover` is a fixed 25,000 CU, classifies each program invocation by cost. On
  the Pyth receiver (run of 24 December 2026, 20:37 UTC: the newest 40 transactions), 141 of 145 invocations spent at
  least 25,000 CU: 137 ordinary price updates at 28,740-28,947 CU — one recover plus overhead — and 4 atomic price
  updates at about 114,400 CU. The other 4 were rent reclaims at 2,453 CU, not price updates. So the flagged call ran on
  every price update in the sample. Each run reads the newest transactions, so the counts change from run to run. A
  replay harness (`qready.replay`, `tests/test_replay.py` with controls) loads a deployed program into LiteSVM and
  patches recover to a no-op to read the compute-unit difference. The 137 ordinary updates ran as inner calls (CPI)
  whose authority is a program-signed PDA, so a standalone replay of that inner instruction stops at the signer check;
  the 4 atomic updates were top-level calls and have not been replayed yet. The report says so rather than invent a
  number.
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
