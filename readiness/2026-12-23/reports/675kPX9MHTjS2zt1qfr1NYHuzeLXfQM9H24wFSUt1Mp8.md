# Quantum readiness report: `675kPX9MHTjS2zt1qfr1NYHuzeLXfQM9H24wFSUt1Mp8`

**Verdict: LOW EXPOSURE.** No quantum-breakable cryptography found in the bytecode.

| | |
|---|---|
| cluster rpc | https://api.mainnet-beta.solana.com |
| loader | upgradeable (BPFLoaderUpgradeable) |
| upgrade authority | FytDrVzDybM1TwFQPGb8qaxZR7dBCzNeqT3vtQsceZQK |
| authority kind | program-derived address |
| programdata | A7ZG7ByDi8DpzT9Ab7CiXhvgYTJQmaDPJkMDoPitaCQV |
| last deploy slot | 445763204 |
| elf bytes | 1406384 |
| elf sha256 | 3bcf0828cf38e5f703adbf31dc1bf81f0a1254dcb176ca950ae52231c20e6d14 |
| sbpf version | v0 (legacy) |
| syscalls imported | `abort`, `sol_create_program_address`, `sol_get_clock_sysvar`, `sol_get_rent_sysvar`, `sol_invoke_signed_rust`, `sol_log_`, `sol_log_pubkey`, `sol_memcpy_`, `sol_memset_`, `sol_panic_`, `sol_try_find_program_address` |
| syscall call sites | 53 |
| security txt | name: raydium-amm; project_url: https://raydium.io; contacts: link:https://immunefi.com/bounty/raydium; policy: https://immunefi.com/bounty/raydium; source_code: https://github.com/raydium-io/raydium-amm; preferred_languages: en; auditors: https://github.com/raydium-io/raydium-docs/blob/master/audit/MadSheild%20Q2%202023/Raydium%20updated%20orderbook%20AMM%20program%20%26%20OpenBook%20migration.pdf |
| reachability | none |
| scanned | 2026-12-23T10:31:29Z (qready 0.1.0) |

## INFO: Upgrade authority is a program-derived address (multisig or governance)

`QR-UPGRADE-PDA` · threat: quantum, future · confidence: high

**Evidence**

- `upgrade authority: FytDrVzDybM1TwFQPGb8qaxZR7dBCzNeqT3vtQsceZQK (a system-owned address, as multisig vaults usually are), not on the Ed25519 curve`

**Why it matters.** A program controls upgrades, which is better than a single key. The members who approve upgrades still sign with Ed25519 keys, so the governing program's own post-quantum plan matters.

**Migration path**

- Check the multisig or governance program's post-quantum plan (post-quantum voting, backup keys for members).
- [Anza: Solana's post-quantum path (PQ Key Registry, Falcon-512, March 2027 target)](https://www.anza.xyz/blog/solanas-post-quantum-path-in-the-ai-era)

---
Read-only scan of deployed bytecode and/or source. A call site in the bytecode shows a dependency; it does not prove the code path is reachable. Check the evidence before acting.
