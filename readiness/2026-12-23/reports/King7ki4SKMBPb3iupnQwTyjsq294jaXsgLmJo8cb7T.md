# Quantum readiness report: `King7ki4SKMBPb3iupnQwTyjsq294jaXsgLmJo8cb7T`

**Verdict: NEEDS A PLAN.** No breakable cryptography found in the code, but a quantum-breakable key controls upgrades.

| | |
|---|---|
| cluster rpc | https://api.mainnet-beta.solana.com |
| loader | upgradeable (BPFLoaderUpgradeable) |
| upgrade authority | JNhq65QPh3xVvW9HK4Usk8WJW34JEEXyhQKes7AMYf3 |
| authority kind | ed25519 key |
| programdata | 79mYxxF5XMKcQChAzpy4tC1qNYzf8yetDN3Zj9m3B5Ht |
| last deploy slot | 483046387 |
| elf bytes | 1199152 |
| elf sha256 | f0954dcb4cc64cc9e837c7891269245e5db9affe06c0376ff1b5e24396636f4a |
| sbpf version | v3 |
| syscalls imported | none |
| syscall call sites | 100 |
| security txt | none |
| reachability | none |
| scanned | 2026-12-23T10:31:43Z (qready 0.1.0) |

## MEDIUM: Upgrade authority is a single Ed25519 key

`QR-UPGRADE-KEY` · threat: quantum, future · confidence: high

**Evidence**

- `upgrade authority: JNhq65QPh3xVvW9HK4Usk8WJW34JEEXyhQKes7AMYf3 (on the Ed25519 curve, so a normal keypair)`
- `loader: upgradeable (BPFLoaderUpgradeable)`

**Why it matters.** Whoever controls this one key can replace the program's code. Its public key is on-chain, so once a quantum computer can derive Ed25519 private keys, this key is the program's single point of failure.

**Migration path**

- Move the authority to a multisig, and register a post-quantum backup key for it when Solana's PQ Key Registry goes live (target 2027-03-31). Make the program immutable once no more upgrades are planned.
- [Anza: Solana's post-quantum path (PQ Key Registry, Falcon-512, March 2027 target)](https://www.anza.xyz/blog/solanas-post-quantum-path-in-the-ai-era)

## INFO: Reads other instructions in the transaction (instruction introspection)

`QR-INTROSPECTION` · threat: quantum, future · confidence: low

**Evidence**

- `Instructions sysvar id found as raw bytes at file offset 0x3128`

**Why it matters.** Introspection is how Solana programs usually check a signature-verify precompile or a native proof program in the same transaction. No precompile id was found in the bytecode, so this may be harmless (for example flash-loan or CPI guards). Review what it checks.

**Migration path**

- Review which instructions are inspected; if a signature or proof program is checked, list its scheme in your migration plan.

## OK: Hash syscalls: sol_sha256

`QR-HASHES` · threat: not affected · confidence: high

**Evidence**

- `sol_sha256 used`

---
Read-only scan of deployed bytecode and/or source. A call site in the bytecode shows a dependency; it does not prove the code path is reachable. Check the evidence before acting.
