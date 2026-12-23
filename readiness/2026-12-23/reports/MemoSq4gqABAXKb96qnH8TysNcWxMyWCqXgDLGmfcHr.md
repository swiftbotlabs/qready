# Quantum readiness report: `MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr`

**Verdict: LOW EXPOSURE.** No quantum-breakable cryptography found in the bytecode.

| | |
|---|---|
| cluster rpc | https://api.mainnet-beta.solana.com |
| loader | non-upgradeable (BPFLoader2) |
| upgrade authority | none |
| authority kind | none |
| programdata | none |
| last deploy slot | none |
| elf bytes | 74800 |
| elf sha256 | f520eaf096361abbb9639ea4dc3e5388a87b9330e121f476607b87c46ef67954 |
| sbpf version | v0 (legacy) |
| syscalls imported | `abort`, `sol_log_` |
| syscall call sites | 72 |
| security txt | none |
| reachability | none |
| scanned | 2026-12-23T10:31:18Z (qready 0.1.0) |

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
