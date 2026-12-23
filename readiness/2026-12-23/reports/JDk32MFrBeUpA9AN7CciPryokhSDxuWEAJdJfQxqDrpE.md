# Quantum readiness report: `JDk32MFrBeUpA9AN7CciPryokhSDxuWEAJdJfQxqDrpE`

**Verdict: LOW EXPOSURE.** No quantum-breakable cryptography found in the bytecode.

| | |
|---|---|
| cluster rpc | https://api.mainnet-beta.solana.com |
| loader | upgradeable (BPFLoaderUpgradeable) |
| upgrade authority | none |
| authority kind | none |
| programdata | 3KBoBXXCPrpumiVobgkHRwkkpnQJhayKsGTufiBuhfGf |
| last deploy slot | 469781032 |
| elf bytes | 20512 |
| elf sha256 | 39c3a84da527b0bac1a8c3400d16f691c6b200520e3554bf51d459e4988ca741 |
| sbpf version | v0 (legacy) |
| syscalls imported | `sol_get_clock_sysvar`, `sol_invoke_signed_c` |
| syscall call sites | 2 |
| security txt | none |
| reachability | none |
| scanned | 2026-12-23T10:31:44Z (qready 0.1.0) |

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
