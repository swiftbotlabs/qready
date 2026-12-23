# Quantum readiness report: `TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA`

**Verdict: LOW EXPOSURE.** No quantum-breakable cryptography found in the bytecode.

| | |
|---|---|
| cluster rpc | https://api.mainnet-beta.solana.com |
| loader | upgradeable (BPFLoaderUpgradeable) |
| upgrade authority | none |
| authority kind | none |
| programdata | 3gvYRKWyXRR9xKWe1ZjPhLY5ZJRN7KDB4rFZFGoJfFk2 |
| last deploy slot | 419472000 |
| elf bytes | 108600 |
| elf sha256 | 8190d3f7ceb6cb7a7a8d8924bff89f9f611e15ce1f806f2b6237f3311a98f697 |
| sbpf version | v0 (legacy) |
| syscalls imported | `sol_get_sysvar`, `sol_log_`, `sol_memcmp_`, `sol_memcpy_`, `sol_memset_`, `sol_panic_`, `sol_set_return_data` |
| syscall call sites | 17 |
| security txt | none |
| reachability | none |
| scanned | 2026-12-23T10:30:48Z (qready 0.1.0) |

## INFO: Program is immutable (no upgrade authority)

`QR-IMMUTABLE` · threat: quantum, future · confidence: high

**Evidence**

- `loader: upgradeable (BPFLoaderUpgradeable)`
- `upgrade authority: none`

**Why it matters.** No key can replace this program, so there is no upgrade-key risk. It also means any cryptography listed above cannot be fixed in place: the fix is a new program and a migration of users and state.

**Migration path**

- If a finding above applies, plan the replacement program and the state migration now.

---
Read-only scan of deployed bytecode and/or source. A call site in the bytecode shows a dependency; it does not prove the code path is reachable. Check the evidence before acting.
