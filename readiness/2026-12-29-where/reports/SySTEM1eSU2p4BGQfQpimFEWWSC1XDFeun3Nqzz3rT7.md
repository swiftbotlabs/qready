# Quantum readiness report: `SySTEM1eSU2p4BGQfQpimFEWWSC1XDFeun3Nqzz3rT7`

**Verdict: TREAT AS INSECURE (BN254).** Our reading: BN254 should be treated as insecure now, before any quantum computer (Ethereum Foundation, 2026-12-06).

Each finding is split three ways: the cryptographic dependency in the code, whether it was observed to run (default: not observed), and the security risk (exploitability not assessed).

| | |
|---|---|
| cluster rpc | https://api.mainnet-beta.solana.com |
| loader | upgradeable (BPFLoaderUpgradeable) |
| upgrade authority | 7PeqkcCXeqgsp5Mi15gjJh8qvSLk7n3dgNuyfPhJJgqY |
| authority kind | program-derived address |
| programdata | Hohi6858RKfUZaS3BGTgKyX2Qt2wEDNey2aPZTXUChQz |
| last deploy slot | 482833996 |
| elf bytes | 579464 |
| elf sha256 | 1b9ebc5a93ffea16912ce876b4fc657cdd160dc503043ce21195373286c9ed29 |
| sbpf version | v3 |
| syscalls imported | none |
| syscall call sites | 226 |
| security txt | name: light_system_program; project_url: lightprotocol.com; contacts: email:security@lightprotocol.com; policy: https://github.com/Lightprotocol/light-protocol/blob/main/SECURITY.md; source_code: https://github.com/Lightprotocol/light-protocol |
| reachability | 0x70db8: direct; 0x70eb8: direct; 0x71180: direct; 0x71638: direct; 0x71780: direct; 0x71a60: direct; 0x71ee8: direct; 0x72038: direct; 0x72258: direct; 0x72368: direct; 0x725b8: direct; 0x72b30: direct; 0x72c30: direct; 0x72ef8: direct; 0x734b0: direct; 0x735b0: direct; 0x73878: direct; 0x73e30: direct; 0x73f30: direct; 0x741f8: direct; 0x747b0: direct; 0x748b0: direct; 0x74b78: direct; 0x75130: direct; 0x75230: direct; 0x754f8: direct; 0x78c80: direct; 0x78d10: direct; 0x823c0: direct; 0x82608: direct; 0x829a8: direct; 0x82d28: direct; 0x83518: direct |
| provenance | input: deployed bytecode; rpc_method: getAccountInfo; rpc_url: https://api.mainnet-beta.solana.com; read_slot: 487311740; last_deploy_slot: 482833996; fetched_at: 2026-12-29T07:43:12Z; elf_sha256: 1b9ebc5a93ffea16912ce876b4fc657cdd160dc503043ce21195373286c9ed29 |
| source tree | matches_deployed: False; why: the registry's build hash differs from the deployed bytes: the program was redeployed after its last verified build, so these source lines may not be the code that runs |
| scanned | 2026-12-29T07:43:12Z (qready 0.3.0) |

## HIGH: Uses the BN254 (alt_bn128) curve, including pairings (a Groth16-style proof verifier)

`QR-BN254` · threat: classical (EF: treat as insecure now) · confidence: high

**Dependency — what the code contains**

- `sol_alt_bn128_group_op call at file offset 0x70db8 (static hash) — reached from the program's entrypoint (a path of direct calls exists); the program checks its own id on the way, which is not specific to this call`
- `sol_alt_bn128_group_op call at file offset 0x70eb8 (static hash) — reached from the program's entrypoint (a path of direct calls exists); the program checks its own id on the way, which is not specific to this call`
- `sol_alt_bn128_group_op call at file offset 0x71180 (static hash) — reached from the program's entrypoint (a path of direct calls exists); the program checks its own id on the way, which is not specific to this call`
- `sol_alt_bn128_group_op call at file offset 0x71638 (static hash) — reached from the program's entrypoint (a path of direct calls exists); the program checks its own id on the way, which is not specific to this call`
- `... 24 more call sites`
- `BN254 operations resolved from the call arguments: G1 add, G1 mul, pairing`
- `point compression modes: G1 decompress, G2 decompress`

*Source: deployed bytecode of SySTEM1eSU2p4BGQfQpimFEWWSC1XDFeun3Nqzz3rT7, read at slot 487311740 via getAccountInfo (2026-12-29T07:43:12Z)*

**Where to change it**

- bytecode: sol_alt_bn128_group_op call at file offset 0x70db8, inside the function at 0x70970, 4 call(s) below the entrypoint
- bytecode: sol_alt_bn128_group_op call at file offset 0x70eb8, inside the function at 0x70970, 4 call(s) below the entrypoint
- bytecode: sol_alt_bn128_group_op call at file offset 0x71180, inside the function at 0x70970, 4 call(s) below the entrypoint
- bytecode: sol_alt_bn128_group_op call at file offset 0x71638, inside the function at 0x712f0, 3 call(s) below the entrypoint
- bytecode: sol_alt_bn128_group_op call at file offset 0x71780, inside the function at 0x712f0, 3 call(s) below the entrypoint
- bytecode: sol_alt_bn128_group_op call at file offset 0x71a60, inside the function at 0x712f0, 3 call(s) below the entrypoint
- bytecode: sol_alt_bn128_group_op call at file offset 0x71ee8, inside the function at 0x71b90, 4 call(s) below the entrypoint
- bytecode: sol_alt_bn128_group_op call at file offset 0x72038, inside the function at 0x71b90, 4 call(s) below the entrypoint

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

- `sol_poseidon call at file offset 0x823c0 (static hash)`
- `sol_poseidon call at file offset 0x82608 (static hash)`
- `sol_poseidon call at file offset 0x829a8 (static hash)`
- `sol_poseidon call at file offset 0x82d28 (static hash)`
- `... 1 more call sites`
- `Poseidon parameter set(s): 0 = BN254 x^5`

*Source: deployed bytecode of SySTEM1eSU2p4BGQfQpimFEWWSC1XDFeun3Nqzz3rT7, read at slot 487311740 via getAccountInfo (2026-12-29T07:43:12Z)*

**Where to change it**

- bytecode: sol_poseidon call at file offset 0x823c0, inside the function at 0x82238, 3 call(s) below the entrypoint
- bytecode: sol_poseidon call at file offset 0x82608, inside the function at 0x82238, 3 call(s) below the entrypoint
- bytecode: sol_poseidon call at file offset 0x829a8, inside the function at 0x82900, 3 call(s) below the entrypoint
- bytecode: sol_poseidon call at file offset 0x82d28, inside the function at 0x82900, 3 call(s) below the entrypoint
- bytecode: sol_poseidon call at file offset 0x83518, inside the function at 0x83470, 7 call(s) below the entrypoint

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

*Source: deployed bytecode of SySTEM1eSU2p4BGQfQpimFEWWSC1XDFeun3Nqzz3rT7, read at slot 487311740 via getAccountInfo (2026-12-29T07:43:12Z)*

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

- `upgrade authority: 7PeqkcCXeqgsp5Mi15gjJh8qvSLk7n3dgNuyfPhJJgqY (a system-owned address, as multisig vaults usually are), not on the Ed25519 curve`

*Source: deployed bytecode of SySTEM1eSU2p4BGQfQpimFEWWSC1XDFeun3Nqzz3rT7, read at slot 487311740 via getAccountInfo (2026-12-29T07:43:12Z)*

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

*Source: deployed bytecode of SySTEM1eSU2p4BGQfQpimFEWWSC1XDFeun3Nqzz3rT7, read at slot 487311740 via getAccountInfo (2026-12-29T07:43:12Z)*

## Not confirmed

What this scan did **not** verify:

- Live use. A call site in the bytecode is a dependency, not proof that mainnet transactions reach it. Whether real traffic exercises it needs transaction replay, which this scan does not do.
- Reachability is a call-graph result. "Reached from the entrypoint" means a path exists in the code, not that mainnet transactions take that path.
- Who controls upgrades. The upgrade authority is a program-derived address owned by 11111111111111111111111111111111; qready does not identify the people or keys that approve upgrades through it.
- Off-chain cryptography. Anything a program does off-chain (encryption, key exchange, the signer set's own keys) is not in this bytecode and is not rated here.

---
Read-only scan of deployed bytecode. A call site in the bytecode shows a dependency; it does not prove the code path is reachable. Check the evidence and the "Not confirmed" list before acting.
