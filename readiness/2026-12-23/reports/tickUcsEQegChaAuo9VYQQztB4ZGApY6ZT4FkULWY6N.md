# Quantum readiness report: `tickUcsEQegChaAuo9VYQQztB4ZGApY6ZT4FkULWY6N`

**Verdict: NEEDS A PLAN.** No breakable cryptography found in the code, but a quantum-breakable key controls upgrades.

| | |
|---|---|
| cluster rpc | https://api.mainnet-beta.solana.com |
| loader | upgradeable (BPFLoaderUpgradeable) |
| upgrade authority | DzxY3eGHb8qVfxSAmeqkTQEFiQ5XVmEfejNqZtdWyL2x |
| authority kind | ed25519 key |
| programdata | 6odXMcFnMa6j2FAzGh6kSsh6rtYvFvuZ4tYvkjU9U1dS |
| last deploy slot | 437433498 |
| elf bytes | 148368 |
| elf sha256 | 5175c37ac9bd55bfb71492953f3085c76bfc0353e35c33fc5621f146a1cc7ff6 |
| sbpf version | v0 (legacy) |
| syscalls imported | `abort`, `sol_get_clock_sysvar`, `sol_get_rent_sysvar`, `sol_invoke_signed_rust`, `sol_log_`, `sol_log_pubkey`, `sol_memcpy_`, `sol_memmove_`, `sol_memset_`, `sol_panic_`, `sol_try_find_program_address` |
| syscall call sites | 28 |
| security txt | none |
| reachability | none |
| scanned | 2026-12-23T10:31:21Z (qready 0.1.0) |

## MEDIUM: Upgrade authority is a single Ed25519 key

`QR-UPGRADE-KEY` · threat: quantum, future · confidence: high

**Evidence**

- `upgrade authority: DzxY3eGHb8qVfxSAmeqkTQEFiQ5XVmEfejNqZtdWyL2x (on the Ed25519 curve, so a normal keypair)`
- `loader: upgradeable (BPFLoaderUpgradeable)`

**Why it matters.** Whoever controls this one key can replace the program's code. Its public key is on-chain, so once a quantum computer can derive Ed25519 private keys, this key is the program's single point of failure.

**Migration path**

- Move the authority to a multisig, and register a post-quantum backup key for it when Solana's PQ Key Registry goes live (target 2027-03-31). Make the program immutable once no more upgrades are planned.
- [Anza: Solana's post-quantum path (PQ Key Registry, Falcon-512, March 2027 target)](https://www.anza.xyz/blog/solanas-post-quantum-path-in-the-ai-era)

---
Read-only scan of deployed bytecode and/or source. A call site in the bytecode shows a dependency; it does not prove the code path is reachable. Check the evidence before acting.
