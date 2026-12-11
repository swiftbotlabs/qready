# Quantum readiness report: `8Tww5R7ZqEH1YNULRsPfhodvpePaeWSj7LiQnSiQ413y`

**Verdict: NEEDS A PLAN.** No breakable cryptography found in the code, but a quantum-breakable key controls upgrades.

| | |
|---|---|
| cluster rpc | https://api.mainnet-beta.solana.com |
| loader | upgradeable (BPFLoaderUpgradeable) |
| upgrade authority | G9PvVCC9SDb2rKmN7scaH9B5UDFKggJeAL9NZRRzsk4F |
| authority kind | ed25519 key |
| programdata | 9ZK4kapXSe2C2M9wqNa63EFMboEE4dmTRyrqqzawm2XP |
| last deploy slot | 479608724 |
| elf bytes | 298176 |
| elf sha256 | bd15a64d1b6eae8c06ae06d44522f9583214182afdcd080d1e0c4134713d4e55 |
| sbpf version | v0 (legacy) |
| syscalls imported | `abort`, `sol_get_clock_sysvar`, `sol_get_rent_sysvar`, `sol_invoke_signed_rust`, `sol_log_`, `sol_memcpy_`, `sol_memset_`, `sol_sha256`, `sol_try_find_program_address` |
| syscall call sites | 22 |
| security txt | none |
| scanned | 2026-12-11T10:48:15Z (qready 0.1.0) |

## MEDIUM: Upgrade authority is a single Ed25519 key

`QR-UPGRADE-KEY` · threat: quantum, future · confidence: high

**Evidence**

- `upgrade authority: G9PvVCC9SDb2rKmN7scaH9B5UDFKggJeAL9NZRRzsk4F (on the Ed25519 curve, so a normal keypair)`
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
