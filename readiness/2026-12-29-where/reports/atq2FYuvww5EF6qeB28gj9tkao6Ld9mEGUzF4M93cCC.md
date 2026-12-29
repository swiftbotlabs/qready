# Quantum readiness report: `atq2FYuvww5EF6qeB28gj9tkao6Ld9mEGUzF4M93cCC`

**Verdict: QUANTUM-EXPOSED.** Its code relies on elliptic-curve cryptography a quantum computer would break; it needs its own migration plan.

Each finding is split three ways: the cryptographic dependency in the code, whether it was observed to run (default: not observed), and the security risk (exploitability not assessed).

| | |
|---|---|
| cluster rpc | https://api.mainnet-beta.solana.com |
| loader | upgradeable (BPFLoaderUpgradeable) |
| upgrade authority | none |
| authority kind | none |
| programdata | GsmAiJu25Q5W3P75VFExhwGvPwQJQwRs7vgtVReYn1ui |
| last deploy slot | 424325841 |
| elf bytes | 500000 |
| elf sha256 | d3bef91460796f27ad11b2199e2b8e9c36fce63542143222e2730fccb577f0b4 |
| sbpf version | v0 (legacy) |
| syscalls imported | `abort`, `sol_create_program_address`, `sol_get_clock_sysvar`, `sol_get_rent_sysvar`, `sol_invoke_signed_rust`, `sol_log_`, `sol_log_data`, `sol_log_pubkey`, `sol_memcmp_`, `sol_memcpy_`, `sol_memset_`, `sol_sha256`, `sol_try_find_program_address` |
| syscall call sites | 447 |
| security txt | none |
| reachability | none |
| provenance | input: deployed bytecode; rpc_method: getAccountInfo; rpc_url: https://api.mainnet-beta.solana.com; read_slot: 487311769; last_deploy_slot: 424325841; fetched_at: 2026-12-29T07:43:02Z; elf_sha256: d3bef91460796f27ad11b2199e2b8e9c36fce63542143222e2730fccb577f0b4 |
| source tree | label: https://github.com/atomiqlabs/atomiq-contracts-solana@fa3f14606014; program_crate: swaps/programs/swap-program; linked_crates: ['swaps/programs/swap-program']; files_read: 15; matches_deployed: True; why: the registry's build of https://github.com/atomiqlabs/atomiq-contracts-solana at fa3f14606014 has the same sha256 as the bytes read from the chain; repo: https://github.com/atomiqlabs/atomiq-contracts-solana; commit: fa3f14606014f467ee231b2588fd2829c275ce42; verified_at: 2026-06-04 |
| scanned | 2026-12-29T07:43:02Z (qready 0.3.0) |

## HIGH: Verifies Ed25519 signatures itself through the Ed25519 signature-verify precompile

`QR-PRECOMPILE-ED25519` · threat: quantum, future · confidence: high

**Dependency — what the code contains**

- `Ed25519 program id Ed25519SigVerify111111111111111111111111111 found as raw bytes at file offset 0x61400`
- `Instructions sysvar id found as raw bytes at file offset 0x613e0 (instruction introspection)`

*Source: deployed bytecode of atq2FYuvww5EF6qeB28gj9tkao6Ld9mEGUzF4M93cCC, read at slot 487311769 via getAccountInfo (2026-12-29T07:43:02Z)*

**Where to change it**

- bytecode: the precompile's program id Ed25519SigVerify111111111111111111111111111, found as raw bytes at file offset 0x61400; the code that compares an instruction's program id with it is the check to change
- source: swaps/programs/swap-program/src/utils/signature.rs:18 in fn verify_ed25519_ix, called from verify_signature <- process_refund <- offerer_refund (callers matched by name)
  `if  ix.program_id       != ED25519_ID`
  from `use anchor_lang::solana_program::ed25519_program::ID as ED25519_ID;`
- source: swaps/programs/swap-program/src/ixs/claim.rs:143 in fn check_claim_chain, called from check_claim <- process_claim <- claimer_claim (callers matched by name) [reads another instruction of the transaction]
  `let ix: Instruction = load_instruction_at_checked(0, ix_sysvar)?;`
  from `use anchor_lang::solana_program::sysvar::instructions::load_instruction_at_checked;`
- source: swaps/programs/swap-program/src/ixs/refund.rs:67 in fn verify_signature, called from process_refund <- offerer_refund (callers matched by name) [reads another instruction of the transaction]
  `let ix: Instruction = load_instruction_at_checked(0, ix_sysvar)?;`
  from `use anchor_lang::solana_program::sysvar::instructions::load_instruction_at_checked;`
- source: swaps/programs/swap-program/src/ixs/refund.rs:94 in fn verify_timeout, called from process_refund <- offerer_refund (callers matched by name) [reads another instruction of the transaction]
  `let ix: Instruction = load_instruction_at_checked(0, ix_sysvar.as_ref().unwrap())?;`
  from `use anchor_lang::solana_program::sysvar::instructions::load_instruction_at_checked;`
- (source matches the deployed bytecode: https://github.com/atomiqlabs/atomiq-contracts-solana@fa3f14606014 (program crate swaps/programs/swap-program))

**Runtime usage.** Not observed by this scan (a static read does not show whether or when the code runs).

**Security risk.** This program reads the transaction's instructions to accept a signature checked by the Ed25519 signature-verify precompile. Solana's own post-quantum upgrade covers wallets and validators; Anza names the exception: 'programs that check signatures themselves, such as bridges, which will need their own upgrade path'. A quantum computer that recovers the signer's private key from its public key could produce signatures this program accepts.

Exploitability: not assessed (we did not test whether this can be exploited).

**Migration path**

- Plan a second, post-quantum signature check this program can switch to: Falcon-512 verification on Solana (Anza prototype), or a hash-based scheme (Winternitz 0.2+, cheaper with the Keccak-p1600 syscall). Keep the signer set's key rotation upgradeable.
- [Anza: Solana's post-quantum path (PQ Key Registry, Falcon-512, March 2027 target)](https://www.anza.xyz/blog/solanas-post-quantum-path-in-the-ai-era)
- [SIMD-0579: Keccak-p1600 syscall (cheaper hash-based signatures)](https://github.com/solana-foundation/solana-improvement-documents/blob/main/proposals/0579-keccak-p1600-syscall.md)

**What to consider for the migration**

1. What changes is the instruction-introspection check shown below, which requires a signature-precompile instruction (Ed25519) earlier in the transaction, and whoever produces those signatures (your backend, a relayer, an outside signer set or the user's wallet).
2. Solana's planned upgrade covers wallets and validators; Anza names programs that check signatures themselves as needing their own path. Solana has no post-quantum signature precompile yet, so plan an in-program verifier or a future syscall, behind a version flag so both schemes verify during the switch.
3. Plan for size: a Falcon-512 signature is 666 bytes and its public key 897 bytes, against 65 and 64 for secp256k1 (64 and 32 for Ed25519). A few such signatures do not fit one 1,232-byte transaction, so plan a buffer account (post the signatures first, verify after) and larger signer-set accounts.
4. This program is immutable: the change ships as a new program, with users and state moved to it.

## INFO: Program is immutable (no upgrade authority)

`QR-IMMUTABLE` · threat: quantum, future · confidence: high

**Dependency — what the code contains**

- `loader: upgradeable (BPFLoaderUpgradeable)`
- `upgrade authority: none`

*Source: deployed bytecode of atq2FYuvww5EF6qeB28gj9tkao6Ld9mEGUzF4M93cCC, read at slot 487311769 via getAccountInfo (2026-12-29T07:43:02Z)*

**Runtime usage.** Not observed by this scan (a static read does not show whether or when the code runs).

**Security risk.** No key can replace this program, so there is no upgrade-key risk. It also means any cryptography listed above cannot be fixed in place: the fix is a new program and a migration of users and state.

Exploitability: not assessed (we did not test whether this can be exploited).

**Migration path**

- If a finding above applies, plan the replacement program and the state migration now.

## OK: Hash syscalls: sol_sha256

`QR-HASHES` · threat: not affected · confidence: high

**Dependency — what the code contains**

- `sol_sha256 used`

*Source: deployed bytecode of atq2FYuvww5EF6qeB28gj9tkao6Ld9mEGUzF4M93cCC, read at slot 487311769 via getAccountInfo (2026-12-29T07:43:02Z)*

## Not confirmed

What this scan did **not** verify:

- Live use. A call site in the bytecode is a dependency, not proof that mainnet transactions reach it. Whether real traffic exercises it needs transaction replay, which this scan does not do.
- Off-chain cryptography. Anything a program does off-chain (encryption, key exchange, the signer set's own keys) is not in this bytecode and is not rated here.

---
Read-only scan of deployed bytecode. A call site in the bytecode shows a dependency; it does not prove the code path is reachable. Check the evidence and the "Not confirmed" list before acting.
