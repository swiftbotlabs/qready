# Quantum readiness report: `dijkbkCAKfFTCxQg3u1pg82gVU1jJGHBBRcteD11mBu`

**Verdict: LOW EXPOSURE.** No quantum-breakable cryptography found in the bytecode.

| | |
|---|---|
| cluster rpc | https://api.mainnet-beta.solana.com |
| loader | upgradeable (BPFLoaderUpgradeable) |
| upgrade authority | BBvfpKqYovhzEjS4Ch1xZXFdxkaoUiXsujR9kgN1t8iR |
| authority kind | program-derived address |
| programdata | 7btzN5NEjnZqdQECwT88XhixeGnZjz5YKqjYGYKxKE5z |
| last deploy slot | 466119099 |
| elf bytes | 512 |
| elf sha256 | 007ada99ea0ea86c867cffa038a282e9b9bb96749f9de645883c02ac355db49a |
| sbpf version | v0 (legacy) |
| syscalls imported | none |
| syscall call sites | 0 |
| security txt | none |
| reachability | none |
| scanned | 2026-12-23T10:31:07Z (qready 0.1.0) |

## INFO: Upgrade authority is a program-derived address (multisig or governance)

`QR-UPGRADE-PDA` · threat: quantum, future · confidence: high

**Evidence**

- `upgrade authority: BBvfpKqYovhzEjS4Ch1xZXFdxkaoUiXsujR9kgN1t8iR (a system-owned address, as multisig vaults usually are), not on the Ed25519 curve`

**Why it matters.** A program controls upgrades, which is better than a single key. The members who approve upgrades still sign with Ed25519 keys, so the governing program's own post-quantum plan matters.

**Migration path**

- Check the multisig or governance program's post-quantum plan (post-quantum voting, backup keys for members).
- [Anza: Solana's post-quantum path (PQ Key Registry, Falcon-512, March 2027 target)](https://www.anza.xyz/blog/solanas-post-quantum-path-in-the-ai-era)

---
Read-only scan of deployed bytecode and/or source. A call site in the bytecode shows a dependency; it does not prove the code path is reachable. Check the evidence before acting.
