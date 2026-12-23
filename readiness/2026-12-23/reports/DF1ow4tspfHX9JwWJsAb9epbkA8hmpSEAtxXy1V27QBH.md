# Quantum readiness report: `DF1ow4tspfHX9JwWJsAb9epbkA8hmpSEAtxXy1V27QBH`

**Verdict: QUANTUM-EXPOSED.** Its code relies on elliptic-curve cryptography a quantum computer would break; it needs its own migration plan.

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
| scanned | 2026-12-23T10:31:48Z (qready 0.1.0) |

## MEDIUM: Elliptic-curve arithmetic on Curve25519 Edwards

`QR-CURVE-OPS` · threat: quantum, future · confidence: high

**Evidence**

- `sol_curve_multiscalar_mul call at file offset 0x224f0 (static hash) — reached from the program's entrypoint (a path of direct calls exists); only after an instruction match (4 guard(s))`
- `sol_curve_multiscalar_mul call at file offset 0x28c18 (static hash) — reached from the program's entrypoint (a path of direct calls exists); only after an instruction match (4 guard(s))`
- `sol_curve_multiscalar_mul call at file offset 0x2f310 (static hash) — reached from the program's entrypoint (a path of direct calls exists)`
- `curves resolved from the call arguments: Curve25519 Edwards`

**Why it matters.** Elliptic-curve group operations rest on the discrete-log problem, which Shor's algorithm solves. Whatever these operations protect fails against a large quantum computer. On Curve25519/Ristretto this is typically ElGamal encryption or Pedersen commitments with sigma or range proofs (for example confidential balances): ciphertexts stored on-chain today could be decrypted later ('harvest now, decrypt later'), and proofs could be forged.

**Migration path**

- Solana has no post-quantum replacement for these syscalls yet. Keep long-lived secrets out of on-chain ciphertexts, keep the program upgradeable, and track the network's post-quantum roadmap.
- [Anza: securing Solana against a powerful quantum adversary](https://www.anza.xyz/blog/securing-solana-against-a-powerful-quantum-adversary)

## INFO: Reads other instructions in the transaction (instruction introspection)

`QR-INTROSPECTION` · threat: quantum, future · confidence: low

**Evidence**

- `Instructions sysvar id found as four 64-bit constants in code`

**Why it matters.** Introspection is how Solana programs usually check a signature-verify precompile or a native proof program in the same transaction. No precompile id was found in the bytecode, so this may be harmless (for example flash-loan or CPI guards). Review what it checks.

**Migration path**

- Review which instructions are inspected; if a signature or proof program is checked, list its scheme in your migration plan.

## INFO: Upgrade authority is a program-derived address (multisig or governance)

`QR-UPGRADE-PDA` · threat: quantum, future · confidence: high

**Evidence**

- `upgrade authority: 9uo2iJKJkmiYwy5MrkrbGQXbPqwHXqvQaUqxhCkowgsh (a system-owned address, as multisig vaults usually are), not on the Ed25519 curve`

**Why it matters.** A program controls upgrades, which is better than a single key. The members who approve upgrades still sign with Ed25519 keys, so the governing program's own post-quantum plan matters.

**Migration path**

- Check the multisig or governance program's post-quantum plan (post-quantum voting, backup keys for members).
- [Anza: Solana's post-quantum path (PQ Key Registry, Falcon-512, March 2027 target)](https://www.anza.xyz/blog/solanas-post-quantum-path-in-the-ai-era)

## OK: Hash syscalls: sol_sha256, sol_sha512

`QR-HASHES` · threat: not affected · confidence: high

**Evidence**

- `sol_sha256 used`
- `sol_sha512 used`

---
Read-only scan of deployed bytecode and/or source. A call site in the bytecode shows a dependency; it does not prove the code path is reachable. Check the evidence before acting.
