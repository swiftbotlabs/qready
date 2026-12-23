# Quantum readiness report: `L2TExMFKdjpN9kozasaurPirfHy9P8sbXoAN1qA3S95`

**Verdict: LOW EXPOSURE.** No quantum-breakable cryptography found in the bytecode.

| | |
|---|---|
| cluster rpc | https://api.mainnet-beta.solana.com |
| loader | upgradeable (BPFLoaderUpgradeable) |
| upgrade authority | none |
| authority kind | none |
| programdata | CJ5WEjifs4d77pEA9DpewppByFjHcAkNv3YYSuSoDk7c |
| last deploy slot | 294179293 |
| elf bytes | 424248 |
| elf sha256 | a89179ae024ac36aa5fc308251caa84cd0a3390ae66d8523514004a86d5148bb |
| sbpf version | v0 (legacy) |
| syscalls imported | `abort`, `sol_create_program_address`, `sol_get_clock_sysvar`, `sol_get_rent_sysvar`, `sol_get_stack_height`, `sol_invoke_signed_rust`, `sol_keccak256`, `sol_log_`, `sol_log_data`, `sol_log_pubkey`, `sol_memcmp_`, `sol_memcpy_`, `sol_memset_`, `sol_try_find_program_address` |
| syscall call sites | 399 |
| security txt | name: Lighthouse Protocol; project_url: https://github.com/Jac0xb/lighthouse; contacts: email:security@rektdefi.net; policy: https://github.com/Jac0xb/lighthouse/blob/main/SECURITY.md; preferred_languages: en; source_code: https://github.com/Jac0xb/lighthouse |
| reachability | none |
| scanned | 2026-12-23T10:31:03Z (qready 0.1.0) |

## INFO: Program is immutable (no upgrade authority)

`QR-IMMUTABLE` · threat: quantum, future · confidence: high

**Evidence**

- `loader: upgradeable (BPFLoaderUpgradeable)`
- `upgrade authority: none`

**Why it matters.** No key can replace this program, so there is no upgrade-key risk. It also means any cryptography listed above cannot be fixed in place: the fix is a new program and a migration of users and state.

**Migration path**

- If a finding above applies, plan the replacement program and the state migration now.

## OK: Hash syscalls: sol_keccak256

`QR-HASHES` · threat: not affected · confidence: high

**Evidence**

- `sol_keccak256 used`

---
Read-only scan of deployed bytecode and/or source. A call site in the bytecode shows a dependency; it does not prove the code path is reachable. Check the evidence before acting.
