# Quantum readiness report: `TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb`

**Verdict: QUANTUM-EXPOSED.** Its code relies on elliptic-curve cryptography a quantum computer would break; it needs its own migration plan.

Each finding is split three ways: the cryptographic dependency in the code, whether it was observed to run (default: not observed), and the security risk (exploitability not assessed).

| | |
|---|---|
| cluster rpc | https://api.mainnet-beta.solana.com |
| loader | upgradeable (BPFLoaderUpgradeable) |
| upgrade authority | AeLmXCbPaQHGWRLr2saFsEVfmMNuKnxRAbWCT9P5twgz |
| authority kind | program-derived address |
| programdata | DoU57AYuPFu2QU514RktNPG22QhApEjnKxnBcu4BHDTY |
| last deploy slot | 460497271 |
| elf bytes | 1382016 |
| elf sha256 | 15a2e615a42e20f31714bbaaee43002ae6f1cda2e8d7118243117ab3c1342e2d |
| sbpf version | v0 (legacy) |
| syscalls imported | `abort`, `sol_curve_group_op`, `sol_get_clock_sysvar`, `sol_get_processed_sibling_instruction`, `sol_get_rent_sysvar`, `sol_get_stack_height`, `sol_invoke_signed_rust`, `sol_log_`, `sol_memcmp_`, `sol_memcpy_`, `sol_memmove_`, `sol_memset_`, `sol_panic_`, `sol_set_return_data`, `sol_try_find_program_address` |
| syscall call sites | 196 |
| security txt | name: SPL Token-2022; project_url: https://www.solana-program.com/docs/token-2022; contacts: link:https://github.com/solana-program/token-2022/security/advisories/new,email:security@anza.xyz,discord:https://discord.gg/solana; policy: https://github.com/solana-program/token-2022/blob/main/SECURITY.md; preferred_languages: en; source_code: https://github.com/solana-program/token-2022/tree/main/program; source_release: program@v11.1.0; auditors: https://github.com/anza-xyz/security-audits#token-2022 |
| reachability | 0x64e80: direct; 0x64f40: direct; 0x65008: direct |
| provenance | input: deployed bytecode; rpc_method: getAccountInfo; rpc_url: https://api.mainnet-beta.solana.com; read_slot: 487311722; last_deploy_slot: 460497271; fetched_at: 2026-12-29T07:43:06Z; elf_sha256: 15a2e615a42e20f31714bbaaee43002ae6f1cda2e8d7118243117ab3c1342e2d |
| source tree | label: https://github.com/solana-program/token-2022@8867f751c0f6; program_crate: program; linked_crates: ['program', 'confidential/elgamal-registry-interface', 'interface', 'confidential/ciphertext-arithmetic', 'confidential/proof-extraction']; files_read: 128; matches_deployed: True; why: the registry's build of https://github.com/solana-program/token-2022 at 8867f751c0f6 has the same sha256 as the bytes read from the chain; repo: https://github.com/solana-program/token-2022; commit: 8867f751c0f69367ba03af4f85510b5611989491; verified_at: 2026-10-23 |
| scanned | 2026-12-29T07:43:08Z (qready 0.3.0) |

## MEDIUM: Elliptic-curve arithmetic on Curve25519 Ristretto

`QR-CURVE-OPS` · threat: quantum, future · confidence: high

**Dependency — what the code contains**

- `sol_curve_group_op call at file offset 0x64e80 (relocation) — reached from the program's entrypoint (a path of direct calls exists)`
- `sol_curve_group_op call at file offset 0x64f40 (relocation) — reached from the program's entrypoint (a path of direct calls exists)`
- `sol_curve_group_op call at file offset 0x65008 (relocation) — reached from the program's entrypoint (a path of direct calls exists)`
- `curves resolved from the call arguments: Curve25519 Ristretto`

*Source: deployed bytecode of TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb, read at slot 487311722 via getAccountInfo (2026-12-29T07:43:06Z)*

**Where to change it**

- bytecode: sol_curve_group_op call at file offset 0x64e80, inside the function at 0x64e20, 4 call(s) below the entrypoint
- bytecode: sol_curve_group_op call at file offset 0x64f40, inside the function at 0x64ee8, 4 call(s) below the entrypoint
- bytecode: sol_curve_group_op call at file offset 0x65008, inside the function at 0x64fb0, 5 call(s) below the entrypoint
- source: confidential/ciphertext-arithmetic/src/lib.rs:39 in fn add, called from process_confidential_mint <- process_instruction <- _process_inner (callers matched by name)
  `let result_commitment = add_ristretto(&left_commitment, &right_commitment)?;`
  from `use solana_curve25519::ristretto::add_ristretto;`
- source: confidential/ciphertext-arithmetic/src/lib.rs:55 in fn multiply
  `let result_commitment = multiply_ristretto(scalar, &commitment)?;`
  from `use solana_curve25519::ristretto::multiply_ristretto;`
- source: confidential/ciphertext-arithmetic/src/lib.rs:77 in fn add_with_lo_hi, called from process_confidential_mint <- process_instruction <- _process_inner (callers matched by name)
  `let hi_commitment_shifted = multiply_ristretto(&shift_scalar, &hi_commitment)?;`
  from `use solana_curve25519::ristretto::multiply_ristretto;`
- source: confidential/ciphertext-arithmetic/src/lib.rs:100 in fn subtract, called from process_apply_pending_burn <- process_instruction <- _process_inner (callers matched by name)
  `let result_commitment = subtract_ristretto(&left_commitment, &right_commitment)?;`
  from `use solana_curve25519::ristretto::subtract_ristretto;`
- source: 7 more place(s) in the code
- dependency: confidential/ciphertext-arithmetic/Cargo.toml:13 declares solana-curve25519 3.1.4, 4.0.1 (Cargo.lock)
- dependency: confidential/proof-extraction/Cargo.toml:15 declares solana-curve25519 3.1.4, 4.0.1 (Cargo.lock)
- (source matches the deployed bytecode: https://github.com/solana-program/token-2022@8867f751c0f6 (program crate program))

**Runtime usage.** Not observed by this scan (a static read does not show whether or when the code runs).

**Security risk.** Elliptic-curve group operations rest on the discrete-log problem, which Shor's algorithm solves. Whatever these operations protect fails against a large quantum computer. On Curve25519/Ristretto this is typically ElGamal encryption or Pedersen commitments with sigma or range proofs (for example confidential balances): ciphertexts stored on-chain today could be decrypted later ('harvest now, decrypt later'), and proofs could be forged.

Exploitability: not assessed (we did not test whether this can be exploited).

**Migration path**

- Solana has no post-quantum replacement for these syscalls yet. Keep long-lived secrets out of on-chain ciphertexts, keep the program upgradeable, and track the network's post-quantum roadmap.
- [Anza: securing Solana against a powerful quantum adversary](https://www.anza.xyz/blog/securing-solana-against-a-powerful-quantum-adversary)

**What to consider for the migration**

1. First name what the curve arithmetic protects: an in-program signature or VRF proof, encrypted amounts (ElGamal), or commitments. That answer decides the fix.
2. Encrypted data stored on-chain today under this curve can be read once the curve falls ('harvest now, decrypt later'), so keep long-lived secrets out of it. Signatures and VRF proofs need a post-quantum replacement; keep the program upgradeable until there is one.
3. Solana has no post-quantum replacement for these curve syscalls yet; follow Anza's roadmap (link above) before building one yourself.

## INFO: Reads other instructions in the transaction (instruction introspection)

`QR-INTROSPECTION` · threat: quantum, future · confidence: low

**Dependency — what the code contains**

- `Instructions sysvar id found as four 64-bit constants in code`
- `sol_get_processed_sibling_instruction call at file offset 0x66ea8 (relocation)`

*Source: deployed bytecode of TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb, read at slot 487311722 via getAccountInfo (2026-12-29T07:43:06Z)*

**Where to change it**

- source: confidential/proof-extraction/src/instruction.rs:99 in fn verify_and_extract_context, called from verify_mint_proof <- process_confidential_mint <- process_instruction (callers matched by name)
  `get_instruction_relative(proof_instruction_offset, sysvar_account_info)?;`
  from `use solana_instructions_sysvar::get_instruction_relative;`
- (source matches the deployed bytecode: https://github.com/solana-program/token-2022@8867f751c0f6 (program crate program))

**Runtime usage.** Not observed by this scan (a static read does not show whether or when the code runs).

**Security risk.** Introspection is how Solana programs usually check a signature-verify precompile or a native proof program in the same transaction. No precompile id was found in the bytecode, so this may be harmless (for example flash-loan or CPI guards). Review what it checks.

Exploitability: not assessed (we did not test whether this can be exploited).

**Migration path**

- Review which instructions are inspected; if a signature or proof program is checked, list its scheme in your migration plan.

## INFO: Looks like a privacy or proof system: part of its cryptography runs off-chain

`QR-PRIVATE-STATE` · threat: quantum, future · confidence: medium

**Dependency — what the code contains**

- `Ristretto arithmetic (ElGamal-style encrypted amounts) found`

*Source: deployed bytecode of TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb, read at slot 487311722 via getAccountInfo (2026-12-29T07:43:06Z)*

**Runtime usage.** Not observed by this scan (a static read does not show whether or when the code runs).

**Security risk.** Private balances and notes are usually encrypted by the wallet and stored or served as ciphertext; the wallet fetches that state and decrypts it locally. The scheme that encrypts it, and any key exchange with an RPC provider, is not in this bytecode, so qready cannot rate it. A quantum computer that later breaks that scheme reads every stored ciphertext.

Exploitability: not assessed (we did not test whether this can be exploited).

**Migration path**

- Ask the team which scheme encrypts the private state and the keys that open it, and whether a post-quantum key exchange (ML-KEM) is planned. Rate the on-chain verifier and the off-chain encryption separately.
- [Anza: securing Solana against a powerful quantum adversary](https://www.anza.xyz/blog/securing-solana-against-a-powerful-quantum-adversary)

**What to consider for the migration**

1. Ask (or check) which scheme encrypts the private state off-chain and how wallets get the keys; if it is an elliptic-curve key exchange (ECDH, X25519), plan ML-KEM for it. Rate it separately from the on-chain verifier.

## INFO: Upgrade authority is a program-derived address (multisig or governance)

`QR-UPGRADE-PDA` · threat: quantum, future · confidence: high

**Dependency — what the code contains**

- `upgrade authority: AeLmXCbPaQHGWRLr2saFsEVfmMNuKnxRAbWCT9P5twgz (a system-owned address, as multisig vaults usually are), not on the Ed25519 curve`

*Source: deployed bytecode of TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb, read at slot 487311722 via getAccountInfo (2026-12-29T07:43:06Z)*

**Runtime usage.** Not observed by this scan (a static read does not show whether or when the code runs).

**Security risk.** A program controls upgrades, which is better than a single key. The members who approve upgrades still sign with Ed25519 keys, so the governing program's own post-quantum plan matters.

Exploitability: not assessed (we did not test whether this can be exploited).

**Migration path**

- Check the multisig or governance program's post-quantum plan (post-quantum voting, backup keys for members).
- [Anza: Solana's post-quantum path (PQ Key Registry, Falcon-512, March 2027 target)](https://www.anza.xyz/blog/solanas-post-quantum-path-in-the-ai-era)

**What to consider for the migration**

1. Ask the team behind the multisig or governance program what its plan is for its members' Ed25519 keys; your upgrades are only as safe as theirs.

## Not confirmed

What this scan did **not** verify:

- Live use. A call site in the bytecode is a dependency, not proof that mainnet transactions reach it. Whether real traffic exercises it needs transaction replay, which this scan does not do.
- Reachability is a call-graph result. "Reached from the entrypoint" means a path exists in the code, not that mainnet transactions take that path.
- Who controls upgrades. The upgrade authority is a program-derived address owned by 11111111111111111111111111111111; qready does not identify the people or keys that approve upgrades through it.
- Off-chain cryptography. Anything a program does off-chain (encryption, key exchange, the signer set's own keys) is not in this bytecode and is not rated here.

---
Read-only scan of deployed bytecode. A call site in the bytecode shows a dependency; it does not prove the code path is reachable. Check the evidence and the "Not confirmed" list before acting.
