# Quantum readiness report: `cpamdpZCGKUy5JxQXB4dcpGPiikHawvSWAd6mEn1sGG`

**Verdict: LOW EXPOSURE.** No quantum-breakable cryptography found in the bytecode.

| | |
|---|---|
| cluster rpc | https://api.mainnet-beta.solana.com |
| loader | upgradeable (BPFLoaderUpgradeable) |
| upgrade authority | JADaUV8kvDpDbJr55wxXJHVaBS3VCj8thZZHjfeuCVLd |
| authority kind | program-derived address |
| programdata | AUh8bm2XsMfex3KjYGcM3G4uBqUNSDw6HEhWaWMYnyPH |
| last deploy slot | 457080014 |
| elf bytes | 2174352 |
| elf sha256 | 967ff9fb161eec2e62f66d2c899100739fb747c445f697b8625c86b31b9a2022 |
| sbpf version | v0 (legacy) |
| syscalls imported | `abort`, `sol_get_clock_sysvar`, `sol_get_processed_sibling_instruction`, `sol_get_rent_sysvar`, `sol_get_stack_height`, `sol_invoke_signed_c`, `sol_invoke_signed_rust`, `sol_log_`, `sol_log_data`, `sol_log_pubkey`, `sol_memcmp_`, `sol_memcpy_`, `sol_memmove_`, `sol_memset_`, `sol_panic_`, `sol_try_find_program_address` |
| syscall call sites | 274 |
| security txt | none |
| scanned | 2026-12-11T10:48:16Z (qready 0.1.0) |

## INFO: Reads other instructions in the transaction (instruction introspection)

`QR-INTROSPECTION` · threat: quantum, future · confidence: low

**Evidence**

- `Instructions sysvar id found as four 64-bit constants in code`
- `sol_get_processed_sibling_instruction call at file offset 0x134478 (relocation)`
- `sol_get_processed_sibling_instruction call at file offset 0x134530 (relocation)`

**Why it matters.** Introspection is how Solana programs usually check a signature-verify precompile or a native proof program in the same transaction. No precompile id was found in the bytecode, so this may be harmless (for example flash-loan or CPI guards). Review what it checks.

**Migration path**

- Review which instructions are inspected; if a signature or proof program is checked, list its scheme in your migration plan.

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
