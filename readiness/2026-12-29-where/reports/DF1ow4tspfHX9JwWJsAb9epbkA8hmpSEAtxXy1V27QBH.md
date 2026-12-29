# Quantum readiness report: `DF1ow4tspfHX9JwWJsAb9epbkA8hmpSEAtxXy1V27QBH`

**Verdict: QUANTUM-EXPOSED.** Its code relies on elliptic-curve cryptography a quantum computer would break; it needs its own migration plan.

Each finding is split three ways: the cryptographic dependency in the code, whether it was observed to run (default: not observed), and the security risk (exploitability not assessed).

| | |
|---|---|
| cluster rpc | https://api.mainnet-beta.solana.com |
| loader | upgradeable (BPFLoaderUpgradeable) |
| upgrade authority | 9uo2iJKJkmiYwy5MrkrbGQXbPqwHXqvQaUqxhCkowgsh |
| authority kind | program-derived address |
| programdata | HKHbVGGPJCbEkbY8Lg5kqdda3Mo8BJqUYaXqyPBaxy3m |
| last deploy slot | 484726056 |
| elf bytes | 2832624 |
| elf sha256 | 460314d7a5de0714e87bf78da4265b2ecd4828c4ef863fe10ef2e8d4aec83ae3 |
| sbpf version | v3 |
| syscalls imported | none |
| syscall call sites | 106 |
| security txt | none |
| reachability | 0x224f0: direct; 0x28c18: direct; 0x2f310: direct |
| provenance | input: deployed bytecode; rpc_method: getAccountInfo; rpc_url: https://api.mainnet-beta.solana.com; read_slot: 487313984; last_deploy_slot: 484726056; fetched_at: 2026-12-29T07:43:19Z; elf_sha256: 460314d7a5de0714e87bf78da4265b2ecd4828c4ef863fe10ef2e8d4aec83ae3 |
| source tree | matches_deployed: False; why: no verified build is published for this program |
| scanned | 2026-12-29T07:43:19Z (qready 0.3.0) |

## MEDIUM: Elliptic-curve arithmetic on Curve25519 Edwards

`QR-CURVE-OPS` · threat: quantum, future · confidence: high

**Dependency — what the code contains**

- `sol_curve_multiscalar_mul call at file offset 0x224f0 (static hash) — reached from the program's entrypoint (a path of direct calls exists); the program checks its own id on the way, which is not specific to this call`
- `sol_curve_multiscalar_mul call at file offset 0x28c18 (static hash) — reached from the program's entrypoint (a path of direct calls exists); the program checks its own id on the way, which is not specific to this call`
- `sol_curve_multiscalar_mul call at file offset 0x2f310 (static hash) — reached from the program's entrypoint (a path of direct calls exists)`
- `curves resolved from the call arguments: Curve25519 Edwards`

*Source: deployed bytecode of DF1ow4tspfHX9JwWJsAb9epbkA8hmpSEAtxXy1V27QBH, read at slot 487313984 via getAccountInfo (2026-12-29T07:43:19Z)*

**Where to change it**

- bytecode: sol_curve_multiscalar_mul call at file offset 0x224f0, inside the function at 0x1d168, 2 call(s) below the entrypoint
- bytecode: sol_curve_multiscalar_mul call at file offset 0x28c18, inside the function at 0x28ae8, 2 call(s) below the entrypoint
- bytecode: sol_curve_multiscalar_mul call at file offset 0x2f310, inside the function at 0x29f88, 2 call(s) below the entrypoint

**Runtime usage.** Not observed by this scan (a static read does not show whether or when the code runs).

**Security risk.** Elliptic-curve group operations rest on the discrete-log problem, which Shor's algorithm solves. Whatever these operations protect fails against a large quantum computer. On Curve25519/Ristretto this is typically ElGamal encryption or Pedersen commitments with sigma or range proofs (for example confidential balances): ciphertexts stored on-chain today could be decrypted later ('harvest now, decrypt later'), and proofs could be forged.

Exploitability: not assessed (we did not test whether this can be exploited).

**Migration path**

- Solana has no post-quantum replacement for these syscalls yet. Keep long-lived secrets out of on-chain ciphertexts, keep the program upgradeable, and track the network's post-quantum roadmap.
- [Anza: securing Solana against a powerful quantum adversary](https://www.anza.xyz/blog/securing-solana-against-a-powerful-quantum-adversary)

**What to consider for the migration**

1. First name what the curve arithmetic protects: an in-program signature or VRF proof, encrypted amounts (ElGamal), or commitments. That answer decides the fix.
2. Encrypted data stored on-chain today under this curve can be read once the curve falls ('harvest now, decrypt later'), so keep long-lived secrets out of it. Signatures and VRF proofs need a post-quantum replacement; keep the program upgradeable until there is one.
3. Solana has no post-quantum replacement for these curve syscalls yet; follow Anza's roadmap (link above) before building one yourself.

## INFO: Reads other instructions in the transaction (instruction introspection)

`QR-INTROSPECTION` · threat: quantum, future · confidence: low

**Dependency — what the code contains**

- `Instructions sysvar id found as four 64-bit constants in code`

*Source: deployed bytecode of DF1ow4tspfHX9JwWJsAb9epbkA8hmpSEAtxXy1V27QBH, read at slot 487313984 via getAccountInfo (2026-12-29T07:43:19Z)*

**Runtime usage.** Not observed by this scan (a static read does not show whether or when the code runs).

**Security risk.** Introspection is how Solana programs usually check a signature-verify precompile or a native proof program in the same transaction. No precompile id was found in the bytecode, so this may be harmless (for example flash-loan or CPI guards). Review what it checks.

Exploitability: not assessed (we did not test whether this can be exploited).

**Migration path**

- Review which instructions are inspected; if a signature or proof program is checked, list its scheme in your migration plan.

## INFO: Upgrade authority is a program-derived address (multisig or governance)

`QR-UPGRADE-PDA` · threat: quantum, future · confidence: high

**Dependency — what the code contains**

- `upgrade authority: 9uo2iJKJkmiYwy5MrkrbGQXbPqwHXqvQaUqxhCkowgsh (a system-owned address, as multisig vaults usually are), not on the Ed25519 curve`

*Source: deployed bytecode of DF1ow4tspfHX9JwWJsAb9epbkA8hmpSEAtxXy1V27QBH, read at slot 487313984 via getAccountInfo (2026-12-29T07:43:19Z)*

**Runtime usage.** Not observed by this scan (a static read does not show whether or when the code runs).

**Security risk.** A program controls upgrades, which is better than a single key. The members who approve upgrades still sign with Ed25519 keys, so the governing program's own post-quantum plan matters.

Exploitability: not assessed (we did not test whether this can be exploited).

**Migration path**

- Check the multisig or governance program's post-quantum plan (post-quantum voting, backup keys for members).
- [Anza: Solana's post-quantum path (PQ Key Registry, Falcon-512, March 2027 target)](https://www.anza.xyz/blog/solanas-post-quantum-path-in-the-ai-era)

**What to consider for the migration**

1. Ask the team behind the multisig or governance program what its plan is for its members' Ed25519 keys; your upgrades are only as safe as theirs.

## OK: Hash syscalls: sol_sha256, sol_sha512

`QR-HASHES` · threat: not affected · confidence: high

**Dependency — what the code contains**

- `sol_sha256 used`
- `sol_sha512 used`

*Source: deployed bytecode of DF1ow4tspfHX9JwWJsAb9epbkA8hmpSEAtxXy1V27QBH, read at slot 487313984 via getAccountInfo (2026-12-29T07:43:19Z)*

## Not confirmed

What this scan did **not** verify:

- Live use. A call site in the bytecode is a dependency, not proof that mainnet transactions reach it. Whether real traffic exercises it needs transaction replay, which this scan does not do.
- Reachability is a call-graph result. "Reached from the entrypoint" means a path exists in the code, not that mainnet transactions take that path.
- Who controls upgrades. The upgrade authority is a program-derived address owned by 11111111111111111111111111111111; qready does not identify the people or keys that approve upgrades through it.
- Off-chain cryptography. Anything a program does off-chain (encryption, key exchange, the signer set's own keys) is not in this bytecode and is not rated here.

---
Read-only scan of deployed bytecode. A call site in the bytecode shows a dependency; it does not prove the code path is reachable. Check the evidence and the "Not confirmed" list before acting.
