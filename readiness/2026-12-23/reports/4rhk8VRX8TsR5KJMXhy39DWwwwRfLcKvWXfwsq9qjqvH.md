# Quantum readiness report: `4rhk8VRX8TsR5KJMXhy39DWwwwRfLcKvWXfwsq9qjqvH`

**Verdict: NEEDS A PLAN.** No breakable cryptography found in the code, but a quantum-breakable key controls upgrades.

| | |
|---|---|
| cluster rpc | https://api.mainnet-beta.solana.com |
| loader | upgradeable (BPFLoaderUpgradeable) |
| upgrade authority | BDDFugQZzEouZSBpsdvJ1HLXLM4L1HAai4sh8xwqMNR |
| authority kind | ed25519 key |
| programdata | HynCrCgG4SWF7XjMrMiLZJZ6cjv6AbRC9bi7sjD3kQ5t |
| last deploy slot | 461615712 |
| elf bytes | 133968 |
| elf sha256 | 46025918b67e357a302bbe3b15d1a2d27560ca14999b7e85d5f373ebbff7f7d3 |
| sbpf version | v0 (legacy) |
| syscalls imported | `abort`, `sol_get_sysvar`, `sol_invoke_signed_c`, `sol_log_`, `sol_memcpy_`, `sol_memset_`, `sol_panic_`, `sol_sha256` |
| syscall call sites | 13 |
| security txt | none |
| reachability | none |
| scanned | 2026-12-23T10:31:35Z (qready 0.1.0) |

## MEDIUM: Upgrade authority is a single Ed25519 key

`QR-UPGRADE-KEY` · threat: quantum, future · confidence: high

**Evidence**

- `upgrade authority: BDDFugQZzEouZSBpsdvJ1HLXLM4L1HAai4sh8xwqMNR (on the Ed25519 curve, so a normal keypair)`
- `loader: upgradeable (BPFLoaderUpgradeable)`

**Why it matters.** Whoever controls this one key can replace the program's code. Its public key is on-chain, so once a quantum computer can derive Ed25519 private keys, this key is the program's single point of failure.

**Migration path**

- Move the authority to a multisig, and register a post-quantum backup key for it when Solana's PQ Key Registry goes live (target 2027-03-31). Make the program immutable once no more upgrades are planned.
- [Anza: Solana's post-quantum path (PQ Key Registry, Falcon-512, March 2027 target)](https://www.anza.xyz/blog/solanas-post-quantum-path-in-the-ai-era)

## OK: Hash syscalls: sol_sha256

`QR-HASHES` · threat: not affected · confidence: high

**Evidence**

- `sol_sha256 used`

---
Read-only scan of deployed bytecode and/or source. A call site in the bytecode shows a dependency; it does not prove the code path is reachable. Check the evidence before acting.
