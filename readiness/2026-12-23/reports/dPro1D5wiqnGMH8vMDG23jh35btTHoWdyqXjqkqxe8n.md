# Quantum readiness report: `dPro1D5wiqnGMH8vMDG23jh35btTHoWdyqXjqkqxe8n`

**Verdict: LOW EXPOSURE.** No quantum-breakable cryptography found in the bytecode.

| | |
|---|---|
| cluster rpc | https://api.mainnet-beta.solana.com |
| loader | upgradeable (BPFLoaderUpgradeable) |
| upgrade authority | JADaUV8kvDpDbJr55wxXJHVaBS3VCj8thZZHjfeuCVLd |
| authority kind | program-derived address |
| programdata | 2DWGYwAUkcKYKNiHcoH17ZA3VcYDrwUHd6LYeDXdTcNz |
| last deploy slot | 482848103 |
| elf bytes | 1594944 |
| elf sha256 | f5772ba1320cb9aa633c2f73081d7650656443d1f3773b5ac0e7125e97153a95 |
| sbpf version | v3 |
| syscalls imported | none |
| syscall call sites | 206 |
| security txt | none |
| reachability | none |
| scanned | 2026-12-23T10:31:15Z (qready 0.1.0) |

## INFO: Upgrade authority is a program-derived address (multisig or governance)

`QR-UPGRADE-PDA` · threat: quantum, future · confidence: high

**Evidence**

- `upgrade authority: JADaUV8kvDpDbJr55wxXJHVaBS3VCj8thZZHjfeuCVLd (a system-owned address, as multisig vaults usually are), not on the Ed25519 curve`

**Why it matters.** A program controls upgrades, which is better than a single key. The members who approve upgrades still sign with Ed25519 keys, so the governing program's own post-quantum plan matters.

**Migration path**

- Check the multisig or governance program's post-quantum plan (post-quantum voting, backup keys for members).
- [Anza: Solana's post-quantum path (PQ Key Registry, Falcon-512, March 2027 target)](https://www.anza.xyz/blog/solanas-post-quantum-path-in-the-ai-era)

---
Read-only scan of deployed bytecode and/or source. A call site in the bytecode shows a dependency; it does not prove the code path is reachable. Check the evidence before acting.
