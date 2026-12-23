# Quantum readiness report: `EtrnLzgbS7nMMy5fbD42kXiUzGg8XQzJ972Xtk1cjWih`

**Verdict: LOW EXPOSURE.** No quantum-breakable cryptography found in the bytecode.

| | |
|---|---|
| cluster rpc | https://api.mainnet-beta.solana.com |
| loader | upgradeable (BPFLoaderUpgradeable) |
| upgrade authority | GPgADQrhzGoUgLqxsZMKvSpwcLaJFVTq6gEixKhmcwpm |
| authority kind | program-derived address |
| programdata | B5ayDaz9HegiNZqYeBtcFqfZBVSGwjB2CJgHshoSfMQg |
| last deploy slot | 484351797 |
| elf bytes | 3591592 |
| elf sha256 | ffcf5d626794344a0775d1d26df120b5fc6229a156c456f90b290e3efb96f470 |
| sbpf version | v3 |
| syscalls imported | none |
| syscall call sites | 3134 |
| security txt | name: Phoenix: Eternal; project_url: https://phoenix.trade/; contacts: link:https://bounty.phoenix.trade/,email:maintainers@ellipsislabs.xyz; policy: https://bounty.phoenix.trade/; preferred_languages: en; source_code: https://github.com/Ellipsis-Labs/phoenix; auditors: contact@asymmetric.re |
| reachability | none |
| scanned | 2026-12-23T10:30:55Z (qready 0.1.0) |

## INFO: Upgrade authority is a program-derived address (multisig or governance)

`QR-UPGRADE-PDA` · threat: quantum, future · confidence: high

**Evidence**

- `upgrade authority: GPgADQrhzGoUgLqxsZMKvSpwcLaJFVTq6gEixKhmcwpm (a system-owned address, as multisig vaults usually are), not on the Ed25519 curve`

**Why it matters.** A program controls upgrades, which is better than a single key. The members who approve upgrades still sign with Ed25519 keys, so the governing program's own post-quantum plan matters.

**Migration path**

- Check the multisig or governance program's post-quantum plan (post-quantum voting, backup keys for members).
- [Anza: Solana's post-quantum path (PQ Key Registry, Falcon-512, March 2027 target)](https://www.anza.xyz/blog/solanas-post-quantum-path-in-the-ai-era)

---
Read-only scan of deployed bytecode and/or source. A call site in the bytecode shows a dependency; it does not prove the code path is reachable. Check the evidence before acting.
