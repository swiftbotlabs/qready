# Quantum readiness report: `metaqbxxUerdq28cj1RbAWkYQm3ybzjb6a8bt518x1s`

**Verdict: LOW EXPOSURE.** No quantum-breakable cryptography found in the bytecode.

| | |
|---|---|
| cluster rpc | https://api.mainnet-beta.solana.com |
| loader | upgradeable (BPFLoaderUpgradeable) |
| upgrade authority | none |
| authority kind | none |
| programdata | PwDiXFxQsGra4sFFTT8r1QWRMd4vfumiWC1jfWNfdYT |
| last deploy slot | 380725176 |
| elf bytes | 793991 |
| elf sha256 | 31f0a627dba051a938de650464e55cc5397a4be0fd496929c1f9cf02fe5e9011 |
| sbpf version | v0 (legacy) |
| syscalls imported | `abort`, `sol_create_program_address`, `sol_get_rent_sysvar`, `sol_invoke_signed_rust`, `sol_log_`, `sol_memcmp_`, `sol_memcpy_`, `sol_memmove_`, `sol_memset_`, `sol_try_find_program_address` |
| syscall call sites | 322 |
| security txt | none |
| reachability | none |
| scanned | 2026-12-23T10:31:30Z (qready 0.1.0) |

## INFO: Program is immutable (no upgrade authority)

`QR-IMMUTABLE` · threat: quantum, future · confidence: high

**Evidence**

- `loader: upgradeable (BPFLoaderUpgradeable)`
- `upgrade authority: none`

**Why it matters.** No key can replace this program, so there is no upgrade-key risk. It also means any cryptography listed above cannot be fixed in place: the fix is a new program and a migration of users and state.

**Migration path**

- If a finding above applies, plan the replacement program and the state migration now.

## INFO: Reads other instructions in the transaction (instruction introspection)

`QR-INTROSPECTION` · threat: quantum, future · confidence: low

**Evidence**

- `Instructions sysvar id found as raw bytes at file offset 0x99ac8`

**Why it matters.** Introspection is how Solana programs usually check a signature-verify precompile or a native proof program in the same transaction. No precompile id was found in the bytecode, so this may be harmless (for example flash-loan or CPI guards). Review what it checks.

**Migration path**

- Review which instructions are inspected; if a signature or proof program is checked, list its scheme in your migration plan.

---
Read-only scan of deployed bytecode and/or source. A call site in the bytecode shows a dependency; it does not prove the code path is reachable. Check the evidence before acting.
