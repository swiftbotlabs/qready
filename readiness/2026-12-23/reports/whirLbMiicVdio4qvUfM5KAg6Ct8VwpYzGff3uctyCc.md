# Quantum readiness report: `whirLbMiicVdio4qvUfM5KAg6Ct8VwpYzGff3uctyCc`

**Verdict: LOW EXPOSURE.** No quantum-breakable cryptography found in the bytecode.

| | |
|---|---|
| cluster rpc | https://api.mainnet-beta.solana.com |
| loader | upgradeable (BPFLoaderUpgradeable) |
| upgrade authority | GwH3Hiv5mACLX3ufTw1pFsrhSPon5tdw252DBs4Rx4PV |
| authority kind | program-derived address |
| programdata | CtXfPzz36dH5Ws4UYKZvrQ1Xqzn42ecDW6y8NKuiN8nD |
| last deploy slot | 457152296 |
| elf bytes | 10485715 |
| elf sha256 | c422b22f3eefe86dd55878a4f505b9c68c26e241dc96af1573ca032b24b8ee3f |
| sbpf version | v0 (legacy) |
| syscalls imported | `abort`, `sol_get_clock_sysvar`, `sol_get_rent_sysvar`, `sol_get_return_data`, `sol_invoke_signed_c`, `sol_invoke_signed_rust`, `sol_log_`, `sol_log_data`, `sol_log_pubkey`, `sol_memcmp_`, `sol_memcpy_`, `sol_memmove_`, `sol_memset_`, `sol_sha256`, `sol_try_find_program_address` |
| syscall call sites | 201 |
| security txt | name: Orca Whirlpool program; project_url: https://orca.so; contacts: discord:https://discord.orca.so/,twitter:https://twitter.com/orca_so; policy: https://immunefi.com/bounty/orca/; source_code: https://github.com/orca-so/whirlpools |
| reachability | none |
| scanned | 2026-12-23T10:31:14Z (qready 0.1.0) |

## INFO: Upgrade authority is a program-derived address (multisig or governance)

`QR-UPGRADE-PDA` · threat: quantum, future · confidence: high

**Evidence**

- `upgrade authority: GwH3Hiv5mACLX3ufTw1pFsrhSPon5tdw252DBs4Rx4PV (a system-owned address, as multisig vaults usually are), not on the Ed25519 curve`

**Why it matters.** A program controls upgrades, which is better than a single key. The members who approve upgrades still sign with Ed25519 keys, so the governing program's own post-quantum plan matters.

**Migration path**

- Check the multisig or governance program's post-quantum plan (post-quantum voting, backup keys for members).
- [Anza: Solana's post-quantum path (PQ Key Registry, Falcon-512, March 2027 target)](https://www.anza.xyz/blog/solanas-post-quantum-path-in-the-ai-era)

## OK: Hash syscalls: sol_sha256

`QR-HASHES` · threat: not affected · confidence: high

**Evidence**

- `sol_sha256 used`

---
Read-only scan of deployed bytecode and/or source. A call site in the bytecode shows a dependency; it does not prove the code path is reachable. Check the evidence before acting.
