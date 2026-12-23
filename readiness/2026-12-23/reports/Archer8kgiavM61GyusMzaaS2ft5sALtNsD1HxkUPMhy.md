# Quantum readiness report: `Archer8kgiavM61GyusMzaaS2ft5sALtNsD1HxkUPMhy`

**Verdict: LOW EXPOSURE.** No quantum-breakable cryptography found in the bytecode.

| | |
|---|---|
| cluster rpc | https://api.mainnet-beta.solana.com |
| loader | upgradeable (BPFLoaderUpgradeable) |
| upgrade authority | Hfj4HDxLqdj4k9FB3eZeURf4sZtu3w9aJMRfctmXR66P |
| authority kind | program-derived address |
| programdata | 6iDEEhGGMoj9J2h6re66g14T3fvAKRT7tm4VXGPP9HKY |
| last deploy slot | 473788104 |
| elf bytes | 379304 |
| elf sha256 | 62d6673f66a3bdc580e5923183e403d1b68fa74423cb97fd3c0850bfa734a300 |
| sbpf version | v0 (legacy) |
| syscalls imported | `abort`, `sol_create_program_address`, `sol_get_clock_sysvar`, `sol_get_last_restart_slot`, `sol_get_rent_sysvar`, `sol_invoke_signed_rust`, `sol_log_`, `sol_log_data`, `sol_memcmp_`, `sol_memcpy_`, `sol_memmove_`, `sol_memset_`, `sol_sha256`, `sol_try_find_program_address` |
| syscall call sites | 41 |
| security txt | name: Archer Exchange; project_url: https://archer.exchange; contacts: email:dhrumil@archer.exchange; policy: https://github.com/ballista-tech/archer-sdk/blob/master/SECURITY.md; preferred_languages: en,de; source_code: https://github.com/ballista-tech/archer-sdk; auditors: contact@osec.io |
| reachability | none |
| scanned | 2026-12-23T10:31:39Z (qready 0.1.0) |

## INFO: Reads other instructions in the transaction (instruction introspection)

`QR-INTROSPECTION` · threat: quantum, future · confidence: low

**Evidence**

- `Instructions sysvar id found as four 64-bit constants in code`

**Why it matters.** Introspection is how Solana programs usually check a signature-verify precompile or a native proof program in the same transaction. No precompile id was found in the bytecode, so this may be harmless (for example flash-loan or CPI guards). Review what it checks.

**Migration path**

- Review which instructions are inspected; if a signature or proof program is checked, list its scheme in your migration plan.

## INFO: Upgrade authority is a program-derived address (multisig or governance)

`QR-UPGRADE-PDA` · threat: quantum, future · confidence: high

**Evidence**

- `upgrade authority: Hfj4HDxLqdj4k9FB3eZeURf4sZtu3w9aJMRfctmXR66P (a system-owned address, as multisig vaults usually are), not on the Ed25519 curve`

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
