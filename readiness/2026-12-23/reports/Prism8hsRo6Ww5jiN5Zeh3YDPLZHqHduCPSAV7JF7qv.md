# Quantum readiness report: `Prism8hsRo6Ww5jiN5Zeh3YDPLZHqHduCPSAV7JF7qv`

**Verdict: LOW EXPOSURE.** No quantum-breakable cryptography found in the bytecode.

| | |
|---|---|
| cluster rpc | https://api.mainnet-beta.solana.com |
| loader | upgradeable (BPFLoaderUpgradeable) |
| upgrade authority | CD8tBPUTZwoLb9G1KBZ4X4Q7zgrVpnc6hpX5dp8uBGjH |
| authority kind | program-derived address |
| programdata | A7Ba222c5hmYMMi2kYkq1SFswLpN55YQEMFCcpXq1DBq |
| last deploy slot | 480391024 |
| elf bytes | 3996512 |
| elf sha256 | cb33b6a68dd964682be2028fe2e3ea88fb4d88ae0d68d61841b8cb45acf995ab |
| sbpf version | v3 |
| syscalls imported | none |
| syscall call sites | 116 |
| security txt | none |
| reachability | 0x3abb0: direct; 0x3ae10: direct |
| scanned | 2026-12-23T10:31:28Z (qready 0.1.0) |

## INFO: Only validates Curve25519 points (no curve arithmetic)

`QR-CURVE-CHECK` · threat: not affected · confidence: high

**Evidence**

- `sol_curve_validate_point call at file offset 0x3abb0 (static hash) — reached from the program's entrypoint (a path of direct calls exists)`
- `sol_curve_validate_point call at file offset 0x3ae10 (static hash) — reached from the program's entrypoint (a path of direct calls exists)`
- `curves resolved from the call arguments: Curve25519 Edwards`

**Why it matters.** sol_curve_validate_point only tells whether 32 bytes are a valid curve point, which programs often use to tell a wallet key from a program-derived address. No signature, secret or proof rests on this call, so a quantum computer gains nothing from it.

**Migration path**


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

- `upgrade authority: CD8tBPUTZwoLb9G1KBZ4X4Q7zgrVpnc6hpX5dp8uBGjH (a system-owned address, as multisig vaults usually are), not on the Ed25519 curve`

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
