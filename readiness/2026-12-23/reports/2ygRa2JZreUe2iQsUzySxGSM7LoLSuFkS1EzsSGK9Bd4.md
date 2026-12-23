# Quantum readiness report: `2ygRa2JZreUe2iQsUzySxGSM7LoLSuFkS1EzsSGK9Bd4`

**Verdict: NEEDS A PLAN.** No breakable cryptography found in the code, but a quantum-breakable key controls upgrades.

| | |
|---|---|
| cluster rpc | https://api.mainnet-beta.solana.com |
| loader | upgradeable (BPFLoaderUpgradeable) |
| upgrade authority | AugRRWGeFBBiSc2VQQdF1Fgqe4d9co9dFnaZZmERFMYB |
| authority kind | ed25519 key |
| programdata | BmfgL1jsXet7aARCszy8s5Eckz123o6AnNHoasJnLWBu |
| last deploy slot | 483323661 |
| elf bytes | 875296 |
| elf sha256 | 79a43d40f4a67a196fd6f35f0140ffc5a8d37279c114becf166c66bbc25baa56 |
| sbpf version | v3 |
| syscalls imported | none |
| syscall call sites | 44 |
| security txt | none |
| reachability | none |
| scanned | 2026-12-23T10:31:54Z (qready 0.1.0) |

## MEDIUM: Upgrade authority is a single Ed25519 key

`QR-UPGRADE-KEY` · threat: quantum, future · confidence: high

**Evidence**

- `upgrade authority: AugRRWGeFBBiSc2VQQdF1Fgqe4d9co9dFnaZZmERFMYB (on the Ed25519 curve, so a normal keypair)`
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
