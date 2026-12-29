# Quantum readiness report: `DELeGGvXpWV2fqJUhqcF5ZSYMS4JTLjteaAMARRSaeSh`

**Verdict: LOW EXPOSURE.** No quantum-breakable cryptography found in the bytecode.

Each finding is split three ways: the cryptographic dependency in the code, whether it was observed to run (default: not observed), and the security risk (exploitability not assessed).

| | |
|---|---|
| cluster rpc | https://api.mainnet-beta.solana.com |
| loader | upgradeable (BPFLoaderUpgradeable) |
| upgrade authority | Dsjad1Bs9aoE6nH6sg8kdNX22XMvnGiKcRJeeeTGW7zJ |
| authority kind | program-derived address |
| programdata | Ew1j4p6jU82qmLFLJe2SVp5ZKoNokMP6J1Bf5LaZ6GyE |
| last deploy slot | 479342698 |
| elf bytes | 479896 |
| elf sha256 | 9ac4b88f76ce30e088ec2dfb3f2fcc449a7c88a730186a07640f471c838368ce |
| sbpf version | v3 |
| syscalls imported | none |
| syscall call sites | 113 |
| security txt | name: MagicBlock Delegation Program; project_url: https://magicblock.xyz; contacts: email:dev@magicblock.gg,twitter:@magicblock; policy: https://github.com/magicblock-labs/delegation-program/blob/master/LICENSE.md; preferred_languages: en; source_code: https://github.com/magicblock-labs/delegation-program |
| reachability | 0x12e78: direct; 0x2cd58: direct; 0x31350: direct |
| provenance | input: deployed bytecode; rpc_method: getAccountInfo; rpc_url: https://api.mainnet-beta.solana.com; read_slot: 487311875; last_deploy_slot: 479342698; fetched_at: 2026-12-29T07:43:21Z; elf_sha256: 9ac4b88f76ce30e088ec2dfb3f2fcc449a7c88a730186a07640f471c838368ce |
| source tree | label: https://github.com/magicblock-labs/delegation-program@b4594955a339; program_crate: .; linked_crates: ['.', 'dlp-api']; files_read: 108; matches_deployed: True; why: the registry's build of https://github.com/magicblock-labs/delegation-program at b4594955a339 has the same sha256 as the bytes read from the chain; repo: https://github.com/magicblock-labs/delegation-program; commit: b4594955a3395c201c124b0fe2fff193a4aa4acb; verified_at: 2026-12-09 |
| scanned | 2026-12-29T07:43:21Z (qready 0.3.0) |

## INFO: Only validates Curve25519 points (no curve arithmetic)

`QR-CURVE-CHECK` · threat: not affected · confidence: high

**Dependency — what the code contains**

- `sol_curve_validate_point call at file offset 0x12e78 (static hash) — reached from the program's entrypoint (a path of direct calls exists); the program checks its own id on the way, which is not specific to this call`
- `sol_curve_validate_point call at file offset 0x2cd58 (static hash) — reached from the program's entrypoint (a path of direct calls exists); the program checks its own id on the way, which is not specific to this call`
- `sol_curve_validate_point call at file offset 0x31350 (static hash) — reached from the program's entrypoint (a path of direct calls exists); the program checks its own id on the way, which is not specific to this call`
- `curves resolved from the call arguments: Curve25519 Edwards`

*Source: deployed bytecode of DELeGGvXpWV2fqJUhqcF5ZSYMS4JTLjteaAMARRSaeSh, read at slot 487311875 via getAccountInfo (2026-12-29T07:43:21Z)*

**Where to change it**

- bytecode: sol_curve_validate_point call at file offset 0x12e78, inside the function at 0xff70, 1 call(s) below the entrypoint
- bytecode: sol_curve_validate_point call at file offset 0x2cd58, inside the function at 0x2b010, 2 call(s) below the entrypoint
- bytecode: sol_curve_validate_point call at file offset 0x31350, inside the function at 0x30110, 2 call(s) below the entrypoint
- source: src/processor/utils/curve.rs:19 in fn is_on_curve_fast, called from process_delegate_inner <- process_delegate <- fast_process_instruction (callers matched by name)
  `pinocchio::syscalls::sol_curve_validate_point(`
- dependency: Cargo.toml:54 declares solana-curve25519 3.0.0 (Cargo.lock)
- (source matches the deployed bytecode: https://github.com/magicblock-labs/delegation-program@b4594955a339 (program crate .))

**Runtime usage.** Not observed by this scan (a static read does not show whether or when the code runs).

**Security risk.** sol_curve_validate_point only tells whether 32 bytes are a valid curve point, which programs often use to tell a wallet key from a program-derived address. No signature, secret or proof rests on this call, so a quantum computer gains nothing from it.

Exploitability: not assessed (we did not test whether this can be exploited).

**Migration path**


## INFO: Upgrade authority is a program-derived address (multisig or governance)

`QR-UPGRADE-PDA` · threat: quantum, future · confidence: high

**Dependency — what the code contains**

- `upgrade authority: Dsjad1Bs9aoE6nH6sg8kdNX22XMvnGiKcRJeeeTGW7zJ (a system-owned address, as multisig vaults usually are), not on the Ed25519 curve`

*Source: deployed bytecode of DELeGGvXpWV2fqJUhqcF5ZSYMS4JTLjteaAMARRSaeSh, read at slot 487311875 via getAccountInfo (2026-12-29T07:43:21Z)*

**Runtime usage.** Not observed by this scan (a static read does not show whether or when the code runs).

**Security risk.** A program controls upgrades, which is better than a single key. The members who approve upgrades still sign with Ed25519 keys, so the governing program's own post-quantum plan matters.

Exploitability: not assessed (we did not test whether this can be exploited).

**Migration path**

- Check the multisig or governance program's post-quantum plan (post-quantum voting, backup keys for members).
- [Anza: Solana's post-quantum path (PQ Key Registry, Falcon-512, March 2027 target)](https://www.anza.xyz/blog/solanas-post-quantum-path-in-the-ai-era)

**What to consider for the migration**

1. Ask the team behind the multisig or governance program what its plan is for its members' Ed25519 keys; your upgrades are only as safe as theirs.

## OK: Hash syscalls: sol_sha256

`QR-HASHES` · threat: not affected · confidence: high

**Dependency — what the code contains**

- `sol_sha256 used`

*Source: deployed bytecode of DELeGGvXpWV2fqJUhqcF5ZSYMS4JTLjteaAMARRSaeSh, read at slot 487311875 via getAccountInfo (2026-12-29T07:43:21Z)*

## Not confirmed

What this scan did **not** verify:

- Reachability is a call-graph result. "Reached from the entrypoint" means a path exists in the code, not that mainnet transactions take that path.
- Who controls upgrades. The upgrade authority is a program-derived address owned by 11111111111111111111111111111111; qready does not identify the people or keys that approve upgrades through it.

---
Read-only scan of deployed bytecode. A call site in the bytecode shows a dependency; it does not prove the code path is reachable. Check the evidence and the "Not confirmed" list before acting.
