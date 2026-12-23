# Quantum readiness report: `5yCoHFhyQhFVNc1gV21JAqfY9uuo8EitaB9QwboKz1Fy`

**Verdict: NEEDS A PLAN.** No breakable cryptography found in the code, but a quantum-breakable key controls upgrades.

| | |
|---|---|
| cluster rpc | https://api.mainnet-beta.solana.com |
| loader | upgradeable (BPFLoaderUpgradeable) |
| upgrade authority | CK2o29pwoE76nuDWdo6jWLisk9XDoXtcFfScV6ZGTixs |
| authority kind | ed25519 key |
| programdata | HrSituucXS6siXznBHu4wYMmPWYseJFUPg6HUcW445Qx |
| last deploy slot | 480430419 |
| elf bytes | 30224 |
| elf sha256 | 15f7f567870e0ca7e9dbc061968fbe842c30727dfb78925633063363ca4ae980 |
| sbpf version | v3 |
| syscalls imported | none |
| syscall call sites | 12 |
| security txt | none |
| reachability | none |
| scanned | 2026-12-23T10:31:52Z (qready 0.1.0) |

## MEDIUM: Upgrade authority is a single Ed25519 key

`QR-UPGRADE-KEY` · threat: quantum, future · confidence: high

**Evidence**

- `upgrade authority: CK2o29pwoE76nuDWdo6jWLisk9XDoXtcFfScV6ZGTixs (on the Ed25519 curve, so a normal keypair)`
- `loader: upgradeable (BPFLoaderUpgradeable)`

**Why it matters.** Whoever controls this one key can replace the program's code. Its public key is on-chain, so once a quantum computer can derive Ed25519 private keys, this key is the program's single point of failure.

**Migration path**

- Move the authority to a multisig, and register a post-quantum backup key for it when Solana's PQ Key Registry goes live (target 2027-03-31). Make the program immutable once no more upgrades are planned.
- [Anza: Solana's post-quantum path (PQ Key Registry, Falcon-512, March 2027 target)](https://www.anza.xyz/blog/solanas-post-quantum-path-in-the-ai-era)

---
Read-only scan of deployed bytecode and/or source. A call site in the bytecode shows a dependency; it does not prove the code path is reachable. Check the evidence before acting.
