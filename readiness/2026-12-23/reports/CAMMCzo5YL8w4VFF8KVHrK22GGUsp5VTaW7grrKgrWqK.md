# Quantum readiness report: `CAMMCzo5YL8w4VFF8KVHrK22GGUsp5VTaW7grrKgrWqK`

**Verdict: LOW EXPOSURE.** No quantum-breakable cryptography found in the bytecode.

| | |
|---|---|
| cluster rpc | https://api.mainnet-beta.solana.com |
| loader | upgradeable (BPFLoaderUpgradeable) |
| upgrade authority | FytDrVzDybM1TwFQPGb8qaxZR7dBCzNeqT3vtQsceZQK |
| authority kind | program-derived address |
| programdata | HzD2cCXXT3UQNjMMY6kDv9w6gZ9qquSdfoGXrLL3LXx |
| last deploy slot | 459932378 |
| elf bytes | 1700160 |
| elf sha256 | e9ae00f7bdfa3b104595e68b3e328d108029e16af3ba4fb1f3968210178ffc5c |
| sbpf version | v0 (legacy) |
| syscalls imported | `abort`, `sol_create_program_address`, `sol_get_clock_sysvar`, `sol_get_rent_sysvar`, `sol_get_return_data`, `sol_invoke_signed_rust`, `sol_log_`, `sol_log_data`, `sol_log_pubkey`, `sol_memcmp_`, `sol_memcpy_`, `sol_memmove_`, `sol_memset_`, `sol_panic_`, `sol_try_find_program_address` |
| syscall call sites | 194 |
| security txt | name: raydium-clmm; project_url: https://raydium.io; contacts: link:https://immunefi.com/bounty/raydium; policy: https://immunefi.com/bounty/raydium; source_code: https://github.com/raydium-io/raydium-clmm; preferred_languages: en; auditors: https://github.com/raydium-io/raydium-docs/blob/master/audit/OtterSec%20Q3%202022/Raydium%20concentrated%20liquidity%20(CLMM)%20program.pdf |
| reachability | none |
| scanned | 2026-12-23T10:31:18Z (qready 0.1.0) |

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
