# Quantum readiness report: `SySTEM1eSU2p4BGQfQpimFEWWSC1XDFeun3Nqzz3rT7`

**Verdict: TREAT AS INSECURE (BN254).** Our reading: BN254 should be treated as insecure now, before any quantum computer (Ethereum Foundation, 2026-12-06).

| | |
|---|---|
| cluster rpc | https://api.mainnet-beta.solana.com |
| loader | upgradeable (BPFLoaderUpgradeable) |
| upgrade authority | 7PeqkcCXeqgsp5Mi15gjJh8qvSLk7n3dgNuyfPhJJgqY |
| authority kind | program-derived address |
| programdata | Hohi6858RKfUZaS3BGTgKyX2Qt2wEDNey2aPZTXUChQz |
| last deploy slot | 405925653 |
| elf bytes | 766824 |
| elf sha256 | b3a53d6e4f4bb59cda6c677112ce2810242cddf98bc9851d05971c92e3c11885 |
| sbpf version | v0 (legacy) |
| syscalls imported | `abort`, `sol_alt_bn128_compression`, `sol_alt_bn128_group_op`, `sol_create_program_address`, `sol_get_clock_sysvar`, `sol_invoke_signed_c`, `sol_keccak256`, `sol_log_`, `sol_memcmp_`, `sol_memcpy_`, `sol_memmove_`, `sol_memset_`, `sol_poseidon`, `sol_sha256`, `sol_try_find_program_address` |
| syscall call sites | 199 |
| scanned | 2026-12-11T10:23:03Z (qready 0.1.0) |

## HIGH: Uses the BN254 (alt_bn128) curve, including pairings (a Groth16-style proof verifier)

`QR-BN254` · threat: classical (EF: treat as insecure now) · confidence: high

**Evidence**

- `sol_alt_bn128_group_op call at file offset 0x73fe0 (relocation)`
- `sol_alt_bn128_group_op call at file offset 0x74170 (relocation)`
- `sol_alt_bn128_group_op call at file offset 0x742d8 (relocation)`
- `sol_alt_bn128_compression call at file offset 0x73e40 (relocation)`
- `... 1 more call sites`
- `BN254 operations resolved from the call arguments: G1 add, G1 mul, pairing`
- `point compression modes: G1 decompress, G2 decompress`

**Why it matters.** BN254 is the curve behind most Groth16 zero-knowledge verifiers on Solana. On 2026-12-06 the Ethereum Foundation wrote that BN254 'should now be treated as insecure, including against classical, non-quantum attackers' (blog.ethereum.org/2026/12/06/bn254-security-warning). We found no specific attack described in the post. Our reading: if BN254 were broken, a forged proof could pass whatever this verifier protects, and BN254 is in any case broken by a quantum computer. qready reports whether the call site is reachable from the entrypoint (see the evidence).

**Migration path**

- Move the verifier and circuit to BLS12-381 (new trusted setup; proofs grow from 256 to 384 bytes). BLS12-381 fixes the classical problem only: it is still breakable by a quantum computer.
- [Solana Foundation: BN254 to BLS12-381 migration examples](https://github.com/solana-foundation/program-examples/tree/main/cryptography/bn254-to-bls12-381)
- [SIMD-0388: BLS12-381 syscalls (active on mainnet)](https://github.com/solana-foundation/solana-improvement-documents/blob/main/proposals/0388-bls12-381-syscalls.md)

## MEDIUM: Hashes with Poseidon over the BN254 field

`QR-POSEIDON-BN254` · threat: classical (EF: treat as insecure now) · confidence: high

**Evidence**

- `sol_poseidon call at file offset 0x802f0 (relocation)`
- `sol_poseidon call at file offset 0x80690 (relocation)`
- `sol_poseidon call at file offset 0x808e8 (relocation)`
- `sol_poseidon call at file offset 0x80bb8 (relocation)`
- `... 1 more call sites`
- `Poseidon parameter set(s): 0 = BN254 x^5`

**Why it matters.** The Poseidon hash itself is not what was broken, but Solana's sol_poseidon only supports the BN254 field. Values it produces (Merkle roots, commitments) only fit BN254 circuits, so they must be recomputed when the proofs move to BLS12-381.

**Migration path**

- If the hash feeds a ZK proof: hash inside the new BLS12-381 circuit and recompute stored roots. If it is used on-chain with no proof: switch to SHA-256 or Keccak (about 117 CU for two inputs).
- [Solana Foundation: BN254 to BLS12-381 migration examples](https://github.com/solana-foundation/program-examples/tree/main/cryptography/bn254-to-bls12-381)

## INFO: Upgrade authority is a program-derived address (multisig or governance)

`QR-UPGRADE-PDA` · threat: quantum, future · confidence: high

**Evidence**

- `upgrade authority: 7PeqkcCXeqgsp5Mi15gjJh8qvSLk7n3dgNuyfPhJJgqY (a system-owned address, as multisig vaults usually are), not on the Ed25519 curve`

**Why it matters.** A program controls upgrades, which is better than a single key. The members who approve upgrades still sign with Ed25519 keys, so the governing program's own post-quantum plan matters.

**Migration path**

- Check the multisig or governance program's post-quantum plan (post-quantum voting, backup keys for members).
- [Anza: Solana's post-quantum path (PQ Key Registry, Falcon-512, March 2027 target)](https://www.anza.xyz/blog/solanas-post-quantum-path-in-the-ai-era)

## OK: Hash syscalls: sol_keccak256, sol_sha256

`QR-HASHES` · threat: not affected · confidence: high

**Evidence**

- `sol_keccak256 used`
- `sol_sha256 used`

---
Read-only scan of deployed bytecode and/or source. A call site in the bytecode shows a dependency; it does not prove the code path is reachable. Check the evidence before acting.
