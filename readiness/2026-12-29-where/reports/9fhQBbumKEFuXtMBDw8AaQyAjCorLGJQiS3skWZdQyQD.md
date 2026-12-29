# Quantum readiness report: `9fhQBbumKEFuXtMBDw8AaQyAjCorLGJQiS3skWZdQyQD`

**Verdict: TREAT AS INSECURE (BN254).** Our reading: BN254 should be treated as insecure now, before any quantum computer (Ethereum Foundation, 2026-12-06).

Each finding is split three ways: the cryptographic dependency in the code, whether it was observed to run (default: not observed), and the security risk (exploitability not assessed).

| | |
|---|---|
| cluster rpc | https://api.mainnet-beta.solana.com |
| loader | upgradeable (BPFLoaderUpgradeable) |
| upgrade authority | AWexibGxNFKTa1b5R5MN4PJr9HWnWRwf8EW9g8cLx3dM |
| authority kind | program-derived address |
| programdata | 863Rd7vyk2vGoME8rh7t92K5X4czFY4WDCS9LYwZbvsV |
| last deploy slot | 427378345 |
| elf bytes | 513112 |
| elf sha256 | 0ddf9b025742178bfc8d2e34aa4eab1bcfb6cef3f8d9602a074fc0523305ac9b |
| sbpf version | v0 (legacy) |
| syscalls imported | `abort`, `sol_alt_bn128_group_op`, `sol_create_program_address`, `sol_get_rent_sysvar`, `sol_invoke_signed_rust`, `sol_log_`, `sol_log_data`, `sol_log_pubkey`, `sol_memcpy_`, `sol_memmove_`, `sol_memset_`, `sol_poseidon`, `sol_sha256`, `sol_try_find_program_address` |
| syscall call sites | 73 |
| security txt | none |
| reachability | 0x48c00: direct; 0x48d90: direct; 0x48ef8: direct; 0x4ca40: direct |
| provenance | input: deployed bytecode; rpc_method: getAccountInfo; rpc_url: https://api.mainnet-beta.solana.com; read_slot: 487311823; last_deploy_slot: 427378345; fetched_at: 2026-12-29T07:43:04Z; elf_sha256: 0ddf9b025742178bfc8d2e34aa4eab1bcfb6cef3f8d9602a074fc0523305ac9b |
| source tree | label: https://github.com/Privacy-Cash/privacy-cash@06ce337de4c6; program_crate: anchor/programs/zkcash; linked_crates: ['anchor/programs/zkcash']; files_read: 5; matches_deployed: True; why: the registry's build of https://github.com/Privacy-Cash/privacy-cash at 06ce337de4c6 has the same sha256 as the bytes read from the chain; repo: https://github.com/Privacy-Cash/privacy-cash; commit: 06ce337de4c62b8f559c3beb544d9ba383376fca; verified_at: 2026-09-30 |
| scanned | 2026-12-29T07:43:04Z (qready 0.3.0) |

## HIGH: Uses the BN254 (alt_bn128) curve, including pairings (a Groth16-style proof verifier)

`QR-BN254` · threat: classical (EF: treat as insecure now) · confidence: high

**Dependency — what the code contains**

- `sol_alt_bn128_group_op call at file offset 0x48c00 (relocation) — reached from the program's entrypoint (a path of direct calls exists)`
- `sol_alt_bn128_group_op call at file offset 0x48d90 (relocation) — reached from the program's entrypoint (a path of direct calls exists)`
- `sol_alt_bn128_group_op call at file offset 0x48ef8 (relocation) — reached from the program's entrypoint (a path of direct calls exists)`
- `BN254 operations resolved from the call arguments: G1 add, G1 mul, pairing`

*Source: deployed bytecode of 9fhQBbumKEFuXtMBDw8AaQyAjCorLGJQiS3skWZdQyQD, read at slot 487311823 via getAccountInfo (2026-12-29T07:43:04Z)*

**Where to change it**

- bytecode: sol_alt_bn128_group_op call at file offset 0x48c00, inside the function at 0x48b90, 5 call(s) below the entrypoint
- bytecode: sol_alt_bn128_group_op call at file offset 0x48d90, inside the function at 0x48d20, 5 call(s) below the entrypoint
- bytecode: sol_alt_bn128_group_op call at file offset 0x48ef8, inside the function at 0x48eb0, 5 call(s) below the entrypoint
- source: anchor/programs/zkcash/src/groth16.rs:96 in fn prepare_inputs, called from verify_common <- verify (callers matched by name)
  `let mul_res = alt_bn128_multiplication(`
  from `use solana_bn254::prelude::alt_bn128_multiplication;`
- source: anchor/programs/zkcash/src/groth16.rs:139 in fn verify_common, called from verify (callers matched by name)
  `let pairing_res = alt_bn128_pairing(pairing_input.as_slice())`
  from `use solana_bn254::prelude::alt_bn128_pairing;`
- source: anchor/programs/zkcash/src/utils.rs:256 in fn verify_proof, called from transact (callers matched by name)
  `let mut verifier = match Groth16Verifier::new(`
  from `use crate::groth16::Groth16Verifier;`
- dependency: anchor/programs/zkcash/Cargo.toml:34 declares ark-bn254 0.4.0, 0.5.0 (Cargo.lock)
- dependency: anchor/programs/zkcash/Cargo.toml:38 declares solana-bn254 2.2.2 (Cargo.lock)
- (source matches the deployed bytecode: https://github.com/Privacy-Cash/privacy-cash@06ce337de4c6 (program crate anchor/programs/zkcash))

**Runtime usage.** Not observed by this scan (a static read does not show whether or when the code runs).

**Security risk.** BN254 is the curve behind most Groth16 zero-knowledge verifiers on Solana. On 2026-12-06 the Ethereum Foundation wrote that BN254 'should now be treated as insecure, including against classical, non-quantum attackers' (blog.ethereum.org/2026/12/06/bn254-security-warning). We found no specific attack described in the post. Our reading: if BN254 were broken, a forged proof could pass whatever this verifier protects, and BN254 is in any case broken by a quantum computer. qready reports whether the call site is reachable from the entrypoint (see the evidence).

Exploitability: not assessed (we did not test whether this can be exploited).

**Migration path**

- Move the verifier and circuit to BLS12-381 (new trusted setup; proofs grow from 256 to 384 bytes). This is the near-term CLASSICAL fix the EF's warning calls for — and only that: BLS12-381 is still broken by a large quantum computer.
- For post-quantum security no pairing curve helps: BN254 and BLS12-381 alike fall to Shor. A quantum-safe verifier needs a hash-based proof system (for example a STARK), whose security rests on the hash and not on an elliptic curve. Plan BLS12-381 now for the classical risk and the hash-based move for the quantum one.
- [Solana Foundation: BN254 to BLS12-381 migration examples](https://github.com/solana-foundation/program-examples/tree/main/cryptography/bn254-to-bls12-381)
- [Anza: Solana's post-quantum path (PQ Key Registry, Falcon-512, March 2027 target)](https://www.anza.xyz/blog/solanas-post-quantum-path-in-the-ai-era)
- [SIMD-0388: BLS12-381 syscalls (active on mainnet)](https://github.com/solana-foundation/solana-improvement-documents/blob/main/proposals/0388-bls12-381-syscalls.md)

**What to consider for the migration**

1. Two moves, in this order: BLS12-381 now for the classical warning (its syscalls are live, SIMD-0388; it needs a new trusted setup, and proofs grow from 256 to 384 bytes), then a hash-based proof system (for example a STARK) for the quantum threat. BLS12-381 alone is not post-quantum.
2. Everything tied to the old setup moves with it: the verifying key in the program, the prover in your client or SDK, and any state that earlier proofs vouched for.
3. Keep the verifier upgradeable and choose between a window where both proof types verify and a hard cut-over slot; write the choice down before changing the code.

## MEDIUM: Hashes with Poseidon over the BN254 field

`QR-POSEIDON-BN254` · threat: classical (EF: treat as insecure now) · confidence: high

**Dependency — what the code contains**

- `sol_poseidon call at file offset 0x4ca40 (relocation)`
- `Poseidon parameter set(s): 0 = BN254 x^5`

*Source: deployed bytecode of 9fhQBbumKEFuXtMBDw8AaQyAjCorLGJQiS3skWZdQyQD, read at slot 487311823 via getAccountInfo (2026-12-29T07:43:04Z)*

**Where to change it**

- bytecode: sol_poseidon call at file offset 0x4ca40, inside the function at 0x4c9e8, 5 call(s) below the entrypoint
- source: anchor/programs/zkcash/src/lib.rs:84 in fn initialize, called from initialize_tree_account_for_spl_token (callers matched by name)
  `MerkleTree::initialize::<Poseidon>(tree_account)?;`
  from `use light_hasher::Poseidon;`
- source: anchor/programs/zkcash/src/lib.rs:176 in fn initialize_tree_account_for_spl_token
  `MerkleTree::initialize::<Poseidon>(tree_account)?;`
  from `use light_hasher::Poseidon;`
- source: anchor/programs/zkcash/src/lib.rs:347 in fn transact
  `MerkleTree::append::<Poseidon>(proof.output_commitments[0], tree_account)?;`
  from `use light_hasher::Poseidon;`
- source: anchor/programs/zkcash/src/lib.rs:501 in fn transact_spl
  `MerkleTree::append::<Poseidon>(proof.output_commitments[0], tree_account)?;`
  from `use light_hasher::Poseidon;`
- dependency: anchor/programs/zkcash/Cargo.toml:31 declares light-poseidon 0.3.0, 0.4.0 (Cargo.lock)
- dependency: anchor/programs/zkcash/Cargo.toml:32 declares light-hasher 4.0.0 (Cargo.lock)
- (source matches the deployed bytecode: https://github.com/Privacy-Cash/privacy-cash@06ce337de4c6 (program crate anchor/programs/zkcash))

**Runtime usage.** Not observed by this scan (a static read does not show whether or when the code runs).

**Security risk.** The Poseidon hash itself is not what was broken, but Solana's sol_poseidon only supports the BN254 field. Values it produces (Merkle roots, commitments) only fit BN254 circuits, so they must be recomputed when the proofs move to BLS12-381.

Exploitability: not assessed (we did not test whether this can be exploited).

**Migration path**

- If the hash feeds a ZK proof: hash inside the new BLS12-381 circuit and recompute stored roots — but BLS12-381 is only the classical fix (see the BN254 finding); a post-quantum verifier would be hash-based (for example a STARK). If it is used on-chain with no proof: switch to SHA-256 or Keccak (about 117 CU for two inputs), which are already hash-based and post-quantum.
- [Solana Foundation: BN254 to BLS12-381 migration examples](https://github.com/solana-foundation/program-examples/tree/main/cryptography/bn254-to-bls12-381)
- [Anza: Solana's post-quantum path (PQ Key Registry, Falcon-512, March 2027 target)](https://www.anza.xyz/blog/solanas-post-quantum-path-in-the-ai-era)

**What to consider for the migration**

1. Values already stored with this hash (Merkle roots, commitments, nullifiers) only fit BN254 circuits: moving the proofs means recomputing them, or starting a new tree and migrating balances into it.
2. Off-chain code that computes the same hash (SDK, indexer, prover) has to change in the same release.

## INFO: Looks like a privacy or proof system: part of its cryptography runs off-chain

`QR-PRIVATE-STATE` · threat: quantum, future · confidence: medium

**Dependency — what the code contains**

- `BN254 pairing (a proof verifier) found`

*Source: deployed bytecode of 9fhQBbumKEFuXtMBDw8AaQyAjCorLGJQiS3skWZdQyQD, read at slot 487311823 via getAccountInfo (2026-12-29T07:43:04Z)*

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

- `upgrade authority: AWexibGxNFKTa1b5R5MN4PJr9HWnWRwf8EW9g8cLx3dM (a system-owned address, as multisig vaults usually are), not on the Ed25519 curve`

*Source: deployed bytecode of 9fhQBbumKEFuXtMBDw8AaQyAjCorLGJQiS3skWZdQyQD, read at slot 487311823 via getAccountInfo (2026-12-29T07:43:04Z)*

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

*Source: deployed bytecode of 9fhQBbumKEFuXtMBDw8AaQyAjCorLGJQiS3skWZdQyQD, read at slot 487311823 via getAccountInfo (2026-12-29T07:43:04Z)*

## Not confirmed

What this scan did **not** verify:

- Live use. A call site in the bytecode is a dependency, not proof that mainnet transactions reach it. Whether real traffic exercises it needs transaction replay, which this scan does not do.
- Reachability is a call-graph result. "Reached from the entrypoint" means a path exists in the code, not that mainnet transactions take that path.
- Who controls upgrades. The upgrade authority is a program-derived address owned by 11111111111111111111111111111111; qready does not identify the people or keys that approve upgrades through it.
- Off-chain cryptography. Anything a program does off-chain (encryption, key exchange, the signer set's own keys) is not in this bytecode and is not rated here.

---
Read-only scan of deployed bytecode. A call site in the bytecode shows a dependency; it does not prove the code path is reachable. Check the evidence and the "Not confirmed" list before acting.
