# Quantum readiness report: `pAMMBay6oceH9fJKBRHGP5D4bD4sWpmSwMn52FMfXEA`

**Verdict: LOW EXPOSURE.** No quantum-breakable cryptography found in the bytecode.

| | |
|---|---|
| cluster rpc | https://api.mainnet-beta.solana.com |
| loader | upgradeable (BPFLoaderUpgradeable) |
| upgrade authority | 7gZufwwAo17y5kg8FMyJy2phgpvv9RSdzWtdXiWHjFr8 |
| authority kind | program-derived address |
| programdata | 6naEzKeUuFh1Jeeu51NXQgr5qkXgXtc9WKNct4xynVJc |
| last deploy slot | 477469907 |
| elf bytes | 10485715 |
| elf sha256 | f805e0e4f4af4113e4b131b845de63d4c3562c0c7dc26a7d92b1717253e2f47e |
| sbpf version | v0 (legacy) |
| syscalls imported | `abort`, `sol_create_program_address`, `sol_get_clock_sysvar`, `sol_get_rent_sysvar`, `sol_get_return_data`, `sol_invoke_signed_rust`, `sol_log_`, `sol_log_data`, `sol_log_pubkey`, `sol_memcmp_`, `sol_memcpy_`, `sol_memset_`, `sol_sha256`, `sol_try_find_program_address` |
| syscall call sites | 173 |
| security txt | none |
| reachability | none |
| scanned | 2026-12-23T10:30:52Z (qready 0.1.0) |

## INFO: Upgrade authority is a program-derived address (multisig or governance)

`QR-UPGRADE-PDA` · threat: quantum, future · confidence: high

**Evidence**

- `upgrade authority: 7gZufwwAo17y5kg8FMyJy2phgpvv9RSdzWtdXiWHjFr8 (a system-owned address, as multisig vaults usually are), not on the Ed25519 curve`

**Why it matters.** A program controls upgrades, which is better than a single key. The members who approve upgrades still sign with Ed25519 keys, so the governing program's own post-quantum plan matters.

**Migration path**

- Check the multisig or governance program's post-quantum plan (post-quantum voting, backup keys for members).
- [Anza: Solana's post-quantum path (PQ Key Registry, Falcon-512, March 2027 target)](https://www.anza.xyz/blog/solanas-post-quantum-path-in-the-ai-era)

## OK: Hash syscalls: sol_sha256

`QR-HASHES` · threat: not affected · confidence: high

**Evidence**

- `sol_sha256 used`

---
Read-only scan of deployed bytecode and/or source. A call site in the bytecode shows a dependency; it does not prove the code path is reachable. Check the evidence before acting.
