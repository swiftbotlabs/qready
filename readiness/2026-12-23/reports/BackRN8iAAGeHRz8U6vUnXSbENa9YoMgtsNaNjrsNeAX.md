# Quantum readiness report: `BackRN8iAAGeHRz8U6vUnXSbENa9YoMgtsNaNjrsNeAX`

**Verdict: NEEDS A PLAN.** No breakable cryptography found in the code, but a quantum-breakable key controls upgrades.

| | |
|---|---|
| cluster rpc | https://api.mainnet-beta.solana.com |
| loader | upgradeable (BPFLoaderUpgradeable) |
| upgrade authority | rootxdXb45RtCNAkAGxDwB9oHHhq7CKJEKyQs8LQwhm |
| authority kind | ed25519 key |
| programdata | 6CGuhbeBqQTzQCvfwzWj2v3jfezJk74enQD987CocoD3 |
| last deploy slot | 484479829 |
| elf bytes | 1137736 |
| elf sha256 | 99ffc119380124896053747841b6b39502d8ba6f21f2197a6b0f8d07aea17c66 |
| sbpf version | v3 |
| syscalls imported | none |
| syscall call sites | 100 |
| security txt | none |
| reachability | none |
| scanned | 2026-12-23T10:31:42Z (qready 0.1.0) |

## MEDIUM: Upgrade authority is a single Ed25519 key

`QR-UPGRADE-KEY` · threat: quantum, future · confidence: high

**Evidence**

- `upgrade authority: rootxdXb45RtCNAkAGxDwB9oHHhq7CKJEKyQs8LQwhm (on the Ed25519 curve, so a normal keypair)`
- `loader: upgradeable (BPFLoaderUpgradeable)`

**Why it matters.** Whoever controls this one key can replace the program's code. Its public key is on-chain, so once a quantum computer can derive Ed25519 private keys, this key is the program's single point of failure.

**Migration path**

- Move the authority to a multisig, and register a post-quantum backup key for it when Solana's PQ Key Registry goes live (target 2027-03-31). Make the program immutable once no more upgrades are planned.
- [Anza: Solana's post-quantum path (PQ Key Registry, Falcon-512, March 2027 target)](https://www.anza.xyz/blog/solanas-post-quantum-path-in-the-ai-era)

## INFO: Reads other instructions in the transaction (instruction introspection)

`QR-INTROSPECTION` · threat: quantum, future · confidence: low

**Evidence**

- `Instructions sysvar id found as raw bytes at file offset 0x658`

**Why it matters.** Introspection is how Solana programs usually check a signature-verify precompile or a native proof program in the same transaction. No precompile id was found in the bytecode, so this may be harmless (for example flash-loan or CPI guards). Review what it checks.

**Migration path**

- Review which instructions are inspected; if a signature or proof program is checked, list its scheme in your migration plan.

## OK: Hash syscalls: sol_sha256

`QR-HASHES` · threat: not affected · confidence: high

**Evidence**

- `sol_sha256 used`

---
Read-only scan of deployed bytecode and/or source. A call site in the bytecode shows a dependency; it does not prove the code path is reachable. Check the evidence before acting.
