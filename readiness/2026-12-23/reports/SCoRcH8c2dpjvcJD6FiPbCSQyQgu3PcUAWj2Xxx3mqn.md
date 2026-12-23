# Quantum readiness report: `SCoRcH8c2dpjvcJD6FiPbCSQyQgu3PcUAWj2Xxx3mqn`

**Verdict: NEEDS A PLAN.** No breakable cryptography found in the code, but a quantum-breakable key controls upgrades.

| | |
|---|---|
| cluster rpc | https://api.mainnet-beta.solana.com |
| loader | upgradeable (BPFLoaderUpgradeable) |
| upgrade authority | 6km771wAtWmH16R8fsRp8zEUduDFPF1vtEXWTx4buiWZ |
| authority kind | ed25519 key |
| programdata | 5TXQj77qXxFR4USAwkR3A5LQVnXyPxWCSUutj8R1fwdp |
| last deploy slot | 464463313 |
| elf bytes | 221704 |
| elf sha256 | 2e47715a1cc73496d6c613eacbb63e4a993d8993bd6147fe8fda8c02558436c8 |
| sbpf version | v0 (legacy) |
| syscalls imported | `abort`, `sol_get_return_data`, `sol_get_sysvar`, `sol_invoke_signed_rust`, `sol_log_`, `sol_memcmp_`, `sol_memcpy_`, `sol_memset_`, `sol_panic_`, `sol_try_find_program_address` |
| syscall call sites | 19 |
| security txt | none |
| reachability | none |
| scanned | 2026-12-23T10:31:53Z (qready 0.1.0) |

## MEDIUM: Upgrade authority is a single Ed25519 key

`QR-UPGRADE-KEY` · threat: quantum, future · confidence: high

**Evidence**

- `upgrade authority: 6km771wAtWmH16R8fsRp8zEUduDFPF1vtEXWTx4buiWZ (on the Ed25519 curve, so a normal keypair)`
- `loader: upgradeable (BPFLoaderUpgradeable)`

**Why it matters.** Whoever controls this one key can replace the program's code. Its public key is on-chain, so once a quantum computer can derive Ed25519 private keys, this key is the program's single point of failure.

**Migration path**

- Move the authority to a multisig, and register a post-quantum backup key for it when Solana's PQ Key Registry goes live (target 2027-03-31). Make the program immutable once no more upgrades are planned.
- [Anza: Solana's post-quantum path (PQ Key Registry, Falcon-512, March 2027 target)](https://www.anza.xyz/blog/solanas-post-quantum-path-in-the-ai-era)

---
Read-only scan of deployed bytecode and/or source. A call site in the bytecode shows a dependency; it does not prove the code path is reachable. Check the evidence before acting.
