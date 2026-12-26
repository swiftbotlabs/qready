# Quantum readiness report: `SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf`

**Verdict: LOW EXPOSURE.** No quantum-breakable cryptography found in the bytecode.

Each finding is split three ways: the cryptographic dependency in the code, whether it was observed to run (default: not observed), and the security risk (exploitability not assessed).

| | |
|---|---|
| cluster rpc | https://api.mainnet-beta.solana.com |
| loader | upgradeable (BPFLoaderUpgradeable) |
| upgrade authority | none |
| authority kind | none |
| programdata | Fy3YMJCvwbAXUgUM5b91ucUVA3jYzwWLHL3MwBqKsh8n |
| last deploy slot | 302582236 |
| elf bytes | 1470416 |
| elf sha256 | dec8d3e0fae58c7c8f2416e5f67c25e673f047afd6dd2bba4a47e0b29a01d34c |
| sbpf version | v0 (legacy) |
| syscalls imported | `abort`, `sol_create_program_address`, `sol_get_clock_sysvar`, `sol_get_rent_sysvar`, `sol_invoke_signed_rust`, `sol_log_`, `sol_log_pubkey`, `sol_memcmp_`, `sol_memcpy_`, `sol_memmove_`, `sol_memset_`, `sol_sha256`, `sol_try_find_program_address` |
| syscall call sites | 736 |
| security txt | name: Squads Multisig Program; project_url: https://squads.so; contacts: email:security@sqds.io,email:contact@osec.io; policy: https://github.com/Squads-Protocol/v4/blob/main/SECURITY.md; preferred_languages: en; source_code: https://github.com/squads-protocol/v4; auditors: OtterSec, Neodyme |
| reachability | none |
| provenance | input: deployed bytecode; rpc_method: getAccountInfo; rpc_url: https://api.mainnet-beta.solana.com; read_slot: 486234740; last_deploy_slot: 302582236; fetched_at: 2026-12-26T14:44:04Z; elf_sha256: dec8d3e0fae58c7c8f2416e5f67c25e673f047afd6dd2bba4a47e0b29a01d34c |
| scanned | 2026-12-26T14:44:04Z (qready 0.1.0) |

## INFO: Program is immutable (no upgrade authority)

`QR-IMMUTABLE` · threat: quantum, future · confidence: high

**Dependency — what the code contains**

- `loader: upgradeable (BPFLoaderUpgradeable)`
- `upgrade authority: none`

*Source: deployed bytecode of SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf, read at slot 486234740 via getAccountInfo (2026-12-26T14:44:04Z)*

**Runtime usage.** Not observed by this scan (a static read of the bytecode does not show whether or when the code runs).

**Security risk.** No key can replace this program, so there is no upgrade-key risk. It also means any cryptography listed above cannot be fixed in place: the fix is a new program and a migration of users and state.

Exploitability: not assessed (we did not test whether this can be exploited).

**Migration path**

- If a finding above applies, plan the replacement program and the state migration now.

## OK: Hash syscalls: sol_sha256

`QR-HASHES` · threat: not affected · confidence: high

**Dependency — what the code contains**

- `sol_sha256 used`

*Source: deployed bytecode of SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf, read at slot 486234740 via getAccountInfo (2026-12-26T14:44:04Z)*

---
Read-only scan of deployed bytecode and/or source. A call site in the bytecode shows a dependency; it does not prove the code path is reachable. Check the evidence and the "Not confirmed" list before acting.
