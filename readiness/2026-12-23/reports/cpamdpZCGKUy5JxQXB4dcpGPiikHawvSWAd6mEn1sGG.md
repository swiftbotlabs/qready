# Quantum readiness report: `cpamdpZCGKUy5JxQXB4dcpGPiikHawvSWAd6mEn1sGG`

**Verdict: LOW EXPOSURE.** No quantum-breakable cryptography found in the bytecode.

| | |
|---|---|
| cluster rpc | https://api.mainnet-beta.solana.com |
| loader | upgradeable (BPFLoaderUpgradeable) |
| upgrade authority | JADaUV8kvDpDbJr55wxXJHVaBS3VCj8thZZHjfeuCVLd |
| authority kind | program-derived address |
| programdata | AUh8bm2XsMfex3KjYGcM3G4uBqUNSDw6HEhWaWMYnyPH |
| last deploy slot | 484841442 |
| elf bytes | 1253848 |
| elf sha256 | d4fc8fcaab6d71d1515be7350324d5b767ccc3a68d16fd272809503b79e3c72f |
| sbpf version | v3 |
| syscalls imported | none |
| syscall call sites | 188 |
| security txt | none |
| reachability | none |
| scanned | 2026-12-23T10:31:23Z (qready 0.1.0) |

## INFO: Upgrade authority is a program-derived address (multisig or governance)

`QR-UPGRADE-PDA` · threat: quantum, future · confidence: high

**Evidence**

- `upgrade authority: JADaUV8kvDpDbJr55wxXJHVaBS3VCj8thZZHjfeuCVLd (a system-owned address, as multisig vaults usually are), not on the Ed25519 curve`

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
