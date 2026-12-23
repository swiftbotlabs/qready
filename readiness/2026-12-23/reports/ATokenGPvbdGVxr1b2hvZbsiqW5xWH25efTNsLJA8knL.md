# Quantum readiness report: `ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL`

**Verdict: LOW EXPOSURE.** No quantum-breakable cryptography found in the bytecode.

| | |
|---|---|
| cluster rpc | https://api.mainnet-beta.solana.com |
| loader | non-upgradeable (BPFLoader2) |
| upgrade authority | none |
| authority kind | none |
| programdata | none |
| last deploy slot | none |
| elf bytes | 105032 |
| elf sha256 | 6804554e69fd3a58caa191dc4a58f4c67223d30ca28ab8987f39fc18d2f7374d |
| sbpf version | v0 (legacy) |
| syscalls imported | `abort`, `sol_get_rent_sysvar`, `sol_get_return_data`, `sol_invoke_signed_rust`, `sol_log_`, `sol_memcmp_`, `sol_memcpy_`, `sol_memset_`, `sol_try_find_program_address` |
| syscall call sites | 114 |
| security txt | none |
| reachability | none |
| scanned | 2026-12-23T10:30:50Z (qready 0.1.0) |

## INFO: Program is immutable (no upgrade authority)

`QR-IMMUTABLE` · threat: quantum, future · confidence: high

**Evidence**

- `loader: non-upgradeable (BPFLoader2)`
- `upgrade authority: none`

**Why it matters.** No key can replace this program, so there is no upgrade-key risk. It also means any cryptography listed above cannot be fixed in place: the fix is a new program and a migration of users and state.

**Migration path**

- If a finding above applies, plan the replacement program and the state migration now.

---
Read-only scan of deployed bytecode and/or source. A call site in the bytecode shows a dependency; it does not prove the code path is reachable. Check the evidence before acting.
