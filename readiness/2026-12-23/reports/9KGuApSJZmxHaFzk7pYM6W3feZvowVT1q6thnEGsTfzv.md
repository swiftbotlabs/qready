# Quantum readiness report: `9KGuApSJZmxHaFzk7pYM6W3feZvowVT1q6thnEGsTfzv`

**Verdict: NEEDS A PLAN.** No breakable cryptography found in the code, but a quantum-breakable key controls upgrades.

| | |
|---|---|
| cluster rpc | https://api.mainnet-beta.solana.com |
| loader | upgradeable (BPFLoaderUpgradeable) |
| upgrade authority | 7pz4gH5PU1WZWsUxU8ULH6sTum9HhAkWDqg3GvAUot6Y |
| authority kind | ed25519 key |
| programdata | 8SYWwhmZZTyYBgTtN293XA5CYjZdK7i7TmFKQbJEPmKD |
| last deploy slot | 479926082 |
| elf bytes | 57968 |
| elf sha256 | 72f390a48810d3c6149445f20427f275e1ff22fe493ccf0554d600d0d2fc84bf |
| sbpf version | v3 |
| syscalls imported | none |
| syscall call sites | 13 |
| security txt | none |
| reachability | none |
| scanned | 2026-12-23T10:31:24Z (qready 0.1.0) |

## MEDIUM: Upgrade authority is a single Ed25519 key

`QR-UPGRADE-KEY` · threat: quantum, future · confidence: high

**Evidence**

- `upgrade authority: 7pz4gH5PU1WZWsUxU8ULH6sTum9HhAkWDqg3GvAUot6Y (on the Ed25519 curve, so a normal keypair)`
- `loader: upgradeable (BPFLoaderUpgradeable)`

**Why it matters.** Whoever controls this one key can replace the program's code. Its public key is on-chain, so once a quantum computer can derive Ed25519 private keys, this key is the program's single point of failure.

**Migration path**

- Move the authority to a multisig, and register a post-quantum backup key for it when Solana's PQ Key Registry goes live (target 2027-03-31). Make the program immutable once no more upgrades are planned.
- [Anza: Solana's post-quantum path (PQ Key Registry, Falcon-512, March 2027 target)](https://www.anza.xyz/blog/solanas-post-quantum-path-in-the-ai-era)

## OK: Hash syscalls: sol_sha256

`QR-HASHES` · threat: not affected · confidence: high

**Evidence**

- `sol_sha256 used`

---
Read-only scan of deployed bytecode and/or source. A call site in the bytecode shows a dependency; it does not prove the code path is reachable. Check the evidence before acting.
