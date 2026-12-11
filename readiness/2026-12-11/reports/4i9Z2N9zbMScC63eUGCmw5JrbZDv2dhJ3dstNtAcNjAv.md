# Quantum readiness report: `4i9Z2N9zbMScC63eUGCmw5JrbZDv2dhJ3dstNtAcNjAv`

**Verdict: NEEDS A PLAN.** No breakable cryptography found in the code, but a quantum-breakable key controls upgrades.

| | |
|---|---|
| cluster rpc | https://api.mainnet-beta.solana.com |
| loader | upgradeable (BPFLoaderUpgradeable) |
| upgrade authority | FJFceGkBg6ATd8sBKT5duygzV6tcaNehf5KHnXmd1y9A |
| authority kind | ed25519 key |
| programdata | CTWTH8Q3ad35zXgBGHyYm1XKfobDxogcvz27Fgi4rH8S |
| last deploy slot | 479841933 |
| elf bytes | 404432 |
| elf sha256 | 6d025c58694c782599dbb91e1e52a33e1388b745f1f89e12a3f1deff9bfc49e7 |
| sbpf version | v0 (legacy) |
| syscalls imported | `abort`, `sol_create_program_address`, `sol_get_clock_sysvar`, `sol_invoke_signed_rust`, `sol_log_`, `sol_log_64_`, `sol_memcmp_`, `sol_memcpy_`, `sol_memmove_`, `sol_memset_`, `sol_panic_`, `sol_try_find_program_address` |
| syscall call sites | 62 |
| security txt | none |
| scanned | 2026-12-11T10:48:15Z (qready 0.1.0) |

## MEDIUM: Upgrade authority is a single Ed25519 key

`QR-UPGRADE-KEY` · threat: quantum, future · confidence: high

**Evidence**

- `upgrade authority: FJFceGkBg6ATd8sBKT5duygzV6tcaNehf5KHnXmd1y9A (on the Ed25519 curve, so a normal keypair)`
- `loader: upgradeable (BPFLoaderUpgradeable)`

**Why it matters.** Whoever controls this one key can replace the program's code. Its public key is on-chain, so once a quantum computer can derive Ed25519 private keys, this key is the program's single point of failure.

**Migration path**

- Move the authority to a multisig, and register a post-quantum backup key for it when Solana's PQ Key Registry goes live (target 2027-03-31). Make the program immutable once no more upgrades are planned.
- [Anza: Solana's post-quantum path (PQ Key Registry, Falcon-512, March 2027 target)](https://www.anza.xyz/blog/solanas-post-quantum-path-in-the-ai-era)

---
Read-only scan of deployed bytecode and/or source. A call site in the bytecode shows a dependency; it does not prove the code path is reachable. Check the evidence before acting.
