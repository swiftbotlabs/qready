# Quantum readiness report: `TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb`

**Verdict: QUANTUM-EXPOSED.** Its code relies on elliptic-curve cryptography a quantum computer would break; it needs its own migration plan.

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
| scanned | 2026-12-23T10:30:49Z (qready 0.1.0) |

## MEDIUM: Elliptic-curve arithmetic on Curve25519 Ristretto

`QR-CURVE-OPS` · threat: quantum, future · confidence: high

**Evidence**

- `sol_curve_group_op call at file offset 0x64e80 (relocation) — reached from the program's entrypoint (a path of direct calls exists)`
- `sol_curve_group_op call at file offset 0x64f40 (relocation) — reached from the program's entrypoint (a path of direct calls exists)`
- `sol_curve_group_op call at file offset 0x65008 (relocation) — reached from the program's entrypoint (a path of direct calls exists)`
- `curves resolved from the call arguments: Curve25519 Ristretto`

**Why it matters.** Elliptic-curve group operations rest on the discrete-log problem, which Shor's algorithm solves. Whatever these operations protect fails against a large quantum computer. On Curve25519/Ristretto this is typically ElGamal encryption or Pedersen commitments with sigma or range proofs (for example confidential balances): ciphertexts stored on-chain today could be decrypted later ('harvest now, decrypt later'), and proofs could be forged.

**Migration path**

- Solana has no post-quantum replacement for these syscalls yet. Keep long-lived secrets out of on-chain ciphertexts, keep the program upgradeable, and track the network's post-quantum roadmap.
- [Anza: securing Solana against a powerful quantum adversary](https://www.anza.xyz/blog/securing-solana-against-a-powerful-quantum-adversary)

## INFO: Reads other instructions in the transaction (instruction introspection)

`QR-INTROSPECTION` · threat: quantum, future · confidence: low

**Evidence**

- `Instructions sysvar id found as four 64-bit constants in code`
- `sol_get_processed_sibling_instruction call at file offset 0x66ea8 (relocation)`

**Why it matters.** Introspection is how Solana programs usually check a signature-verify precompile or a native proof program in the same transaction. No precompile id was found in the bytecode, so this may be harmless (for example flash-loan or CPI guards). Review what it checks.

**Migration path**

- Review which instructions are inspected; if a signature or proof program is checked, list its scheme in your migration plan.

## INFO: Looks like a privacy or proof system: part of its cryptography runs off-chain

`QR-PRIVATE-STATE` · threat: quantum, future · confidence: medium

**Evidence**

- `Ristretto arithmetic (ElGamal-style encrypted amounts) found`

**Why it matters.** Private balances and notes are usually encrypted by the wallet and stored or served as ciphertext; the wallet fetches that state and decrypts it locally. The scheme that encrypts it, and any key exchange with an RPC provider, is not in this bytecode, so qready cannot rate it. A quantum computer that later breaks that scheme reads every stored ciphertext.

**Migration path**

- Ask the team which scheme encrypts the private state and the keys that open it, and whether a post-quantum key exchange (ML-KEM) is planned. Rate the on-chain verifier and the off-chain encryption separately.
- [Anza: securing Solana against a powerful quantum adversary](https://www.anza.xyz/blog/securing-solana-against-a-powerful-quantum-adversary)

## INFO: Upgrade authority is a program-derived address (multisig or governance)

`QR-UPGRADE-PDA` · threat: quantum, future · confidence: high

**Evidence**

- `upgrade authority: AeLmXCbPaQHGWRLr2saFsEVfmMNuKnxRAbWCT9P5twgz (a system-owned address, as multisig vaults usually are), not on the Ed25519 curve`

**Why it matters.** A program controls upgrades, which is better than a single key. The members who approve upgrades still sign with Ed25519 keys, so the governing program's own post-quantum plan matters.

**Migration path**

- Check the multisig or governance program's post-quantum plan (post-quantum voting, backup keys for members).
- [Anza: Solana's post-quantum path (PQ Key Registry, Falcon-512, March 2027 target)](https://www.anza.xyz/blog/solanas-post-quantum-path-in-the-ai-era)

---
Read-only scan of deployed bytecode and/or source. A call site in the bytecode shows a dependency; it does not prove the code path is reachable. Check the evidence before acting.
