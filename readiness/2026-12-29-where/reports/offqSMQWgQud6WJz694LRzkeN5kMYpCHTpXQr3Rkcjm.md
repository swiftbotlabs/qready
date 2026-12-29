# Quantum readiness report: `offqSMQWgQud6WJz694LRzkeN5kMYpCHTpXQr3Rkcjm`

**Verdict: QUANTUM-EXPOSED.** Its code relies on elliptic-curve cryptography a quantum computer would break; it needs its own migration plan.

Each finding is split three ways: the cryptographic dependency in the code, whether it was observed to run (default: not observed), and the security risk (exploitability not assessed).

| | |
|---|---|
| cluster rpc | https://api.mainnet-beta.solana.com |
| loader | upgradeable (BPFLoaderUpgradeable) |
| upgrade authority | GoFoFfEDgALWRTw5dSY3VZQSwbFpvBEhDv1sFAWzYpbf |
| authority kind | program-derived address |
| programdata | CQXcbRShpZz2eLqLLr5ShBc4Cw9VdQRSchFTcF7JBv3y |
| last deploy slot | 424444714 |
| elf bytes | 1572864 |
| elf sha256 | 8f7a596846e557e8a354d616d32667216799bb081e06e63d7821b8b942f10999 |
| sbpf version | v0 (legacy) |
| syscalls imported | `abort`, `sol_get_clock_sysvar`, `sol_get_rent_sysvar`, `sol_get_return_data`, `sol_invoke_signed_rust`, `sol_keccak256`, `sol_log_`, `sol_log_data`, `sol_log_pubkey`, `sol_memcmp_`, `sol_memcpy_`, `sol_memmove_`, `sol_memset_`, `sol_secp256k1_recover`, `sol_set_return_data`, `sol_sha256`, `sol_try_find_program_address` |
| syscall call sites | 769 |
| security txt | none |
| reachability | 0xa0fd8: direct |
| provenance | input: deployed bytecode; rpc_method: getAccountInfo; rpc_url: https://api.mainnet-beta.solana.com; read_slot: 487311754; last_deploy_slot: 424444714; fetched_at: 2026-12-29T07:42:56Z; elf_sha256: 8f7a596846e557e8a354d616d32667216799bb081e06e63d7821b8b942f10999 |
| source tree | label: https://github.com/smartcontractkit/chainlink-ccip@1f9fb0b2d9e5; program_crate: chains/solana/contracts/programs/ccip-offramp; linked_crates: ['chains/solana/contracts/programs/ccip-offramp', 'chains/solana/contracts/programs/fee-quoter', 'chains/solana/contracts/programs/rmn-remote', 'chains/solana/contracts/programs/ccip-common']; files_read: 52; matches_deployed: True; why: the registry's build of https://github.com/smartcontractkit/chainlink-ccip at 1f9fb0b2d9e5 has the same sha256 as the bytes read from the chain; repo: https://github.com/smartcontractkit/chainlink-ccip; commit: 1f9fb0b2d9e57626d5bb2d5c64840415228be732; verified_at: 2026-12-02 |
| scanned | 2026-12-29T07:42:56Z (qready 0.3.0) |

## HIGH: Recovers secp256k1 (Ethereum-style) signers with sol_secp256k1_recover

`QR-SECP256K1-RECOVER` · threat: quantum, future · confidence: high

**Dependency — what the code contains**

- `sol_secp256k1_recover call at file offset 0xa0fd8 (relocation) — reached from the program's entrypoint (a path of direct calls exists)`

*Source: deployed bytecode of offqSMQWgQud6WJz694LRzkeN5kMYpCHTpXQr3Rkcjm, read at slot 487311754 via getAccountInfo (2026-12-29T07:42:56Z)*

**Where to change it**

- bytecode: sol_secp256k1_recover call at file offset 0xa0fd8, inside the function at 0xa0f60, 4 call(s) below the entrypoint
- source: chains/solana/contracts/programs/ccip-offramp/src/instructions/v1/ocr3base.rs:234 in fn verify_signatures, called from ocr3_transmit <- commit <- commit_price_only (callers matched by name)
  `let signer = secp256k1_recover(`
  from `use anchor_lang::solana_program::{keccak, secp256k1_recover::*};`
- (source matches the deployed bytecode: https://github.com/smartcontractkit/chainlink-ccip@1f9fb0b2d9e5 (program crate chains/solana/contracts/programs/ccip-offramp))

**Runtime usage.** Not observed by this scan (a static read does not show whether or when the code runs).

**Security risk.** ECDSA over secp256k1 is broken by Shor's algorithm. Programs use this to verify signatures from Ethereum keys, bridge guardians or oracles. The evidence line says whether this call site is reachable from the program's entrypoint.

Exploitability: not assessed (we did not test whether this can be exploited).

**Migration path**

- The signer set must move to a post-quantum scheme off-chain as well; on Solana, verify Falcon-512 or a hash-based signature instead. Coordinate with the bridge or oracle that signs these messages.
- [Anza: Solana's post-quantum path (PQ Key Registry, Falcon-512, March 2027 target)](https://www.anza.xyz/blog/solanas-post-quantum-path-in-the-ai-era)

**What to consider for the migration**

1. Start with the signers, not the call: list whose secp256k1 keys this check accepts (guardians, a verifier set, oracle nodes, an Ethereum key). Those signers need post-quantum keys first; the on-chain check follows.
2. Add a second verification path instead of editing this one in place: a post-quantum scheme (Falcon-512, as in Anza's prototype, or a hash-based signature, which the Keccak-p1600 syscall proposed in SIMD-0579 makes cheaper), chosen by a version byte in the signed message, so old and new signatures both verify during the switch.
3. Plan for size: a Falcon-512 signature is 666 bytes and its public key 897 bytes, against 65 and 64 for secp256k1 (64 and 32 for Ed25519). A few such signatures do not fit one 1,232-byte transaction, so plan a buffer account (post the signatures first, verify after) and larger signer-set accounts.

## INFO: Reads other instructions in the transaction (instruction introspection)

`QR-INTROSPECTION` · threat: quantum, future · confidence: low

**Dependency — what the code contains**

- `Instructions sysvar id found as raw bytes at file offset 0xbf530`

*Source: deployed bytecode of offqSMQWgQud6WJz694LRzkeN5kMYpCHTpXQr3Rkcjm, read at slot 487311754 via getAccountInfo (2026-12-29T07:42:56Z)*

**Where to change it**

- source: chains/solana/contracts/programs/ccip-offramp/src/instructions/v1/ocr3base.rs:171 in fn ocr3_transmit, called from commit <- commit_price_only (callers matched by name)
  `let instruction_index = sysvar::instructions::load_current_index_checked(instruction_sysvar)?;`
  from `use anchor_lang::solana_program::sysvar;`
- (source matches the deployed bytecode: https://github.com/smartcontractkit/chainlink-ccip@1f9fb0b2d9e5 (program crate chains/solana/contracts/programs/ccip-offramp))

**Runtime usage.** Not observed by this scan (a static read does not show whether or when the code runs).

**Security risk.** Introspection is how Solana programs usually check a signature-verify precompile or a native proof program in the same transaction. No precompile id was found in the bytecode, so this may be harmless (for example flash-loan or CPI guards). Review what it checks.

Exploitability: not assessed (we did not test whether this can be exploited).

**Migration path**

- Review which instructions are inspected; if a signature or proof program is checked, list its scheme in your migration plan.

## INFO: Upgrade authority is a program-derived address (multisig or governance)

`QR-UPGRADE-PDA` · threat: quantum, future · confidence: high

**Dependency — what the code contains**

- `upgrade authority: GoFoFfEDgALWRTw5dSY3VZQSwbFpvBEhDv1sFAWzYpbf (a system-owned address, as multisig vaults usually are), not on the Ed25519 curve`

*Source: deployed bytecode of offqSMQWgQud6WJz694LRzkeN5kMYpCHTpXQr3Rkcjm, read at slot 487311754 via getAccountInfo (2026-12-29T07:42:56Z)*

**Runtime usage.** Not observed by this scan (a static read does not show whether or when the code runs).

**Security risk.** A program controls upgrades, which is better than a single key. The members who approve upgrades still sign with Ed25519 keys, so the governing program's own post-quantum plan matters.

Exploitability: not assessed (we did not test whether this can be exploited).

**Migration path**

- Check the multisig or governance program's post-quantum plan (post-quantum voting, backup keys for members).
- [Anza: Solana's post-quantum path (PQ Key Registry, Falcon-512, March 2027 target)](https://www.anza.xyz/blog/solanas-post-quantum-path-in-the-ai-era)

**What to consider for the migration**

1. Ask the team behind the multisig or governance program what its plan is for its members' Ed25519 keys; your upgrades are only as safe as theirs.

## OK: Hash syscalls: sol_keccak256, sol_sha256

`QR-HASHES` · threat: not affected · confidence: high

**Dependency — what the code contains**

- `sol_keccak256 used`
- `sol_sha256 used`

*Source: deployed bytecode of offqSMQWgQud6WJz694LRzkeN5kMYpCHTpXQr3Rkcjm, read at slot 487311754 via getAccountInfo (2026-12-29T07:42:56Z)*

## Not confirmed

What this scan did **not** verify:

- Live use. A call site in the bytecode is a dependency, not proof that mainnet transactions reach it. Whether real traffic exercises it needs transaction replay, which this scan does not do.
- Reachability is a call-graph result. "Reached from the entrypoint" means a path exists in the code, not that mainnet transactions take that path.
- Who controls upgrades. The upgrade authority is a program-derived address owned by 11111111111111111111111111111111; qready does not identify the people or keys that approve upgrades through it.
- Off-chain cryptography. Anything a program does off-chain (encryption, key exchange, the signer set's own keys) is not in this bytecode and is not rated here.

---
Read-only scan of deployed bytecode. A call site in the bytecode shows a dependency; it does not prove the code path is reachable. Check the evidence and the "Not confirmed" list before acting.
