# Quantum readiness report: `https://github.com/Lightprotocol/groth16-solana`

**Verdict: TREAT AS INSECURE (BN254).** Our reading: BN254 should be treated as insecure now, before any quantum computer (Ethereum Foundation, 2026-12-06).

| | |
|---|---|
| files scanned | 25 |
| cargo locks | 2 |
| scanned | 2026-12-11T10:05:00Z (qready 0.1.0) |

## HIGH: BN254 arithmetic (ark-bn254)

`SRC-BN254` · threat: classical (EF: treat as insecure now) · confidence: high

**Evidence**

- `Cargo.toml:29  [dependencies] ark-bn254`

**Why it matters.** On 2026-12-06 the Ethereum Foundation wrote that BN254 'should now be treated as insecure, including against classical, non-quantum attackers' (blog.ethereum.org/2026/12/06/bn254-security-warning). Our reading: if BN254 were broken, proofs this code checks or produces could be forged.

**Migration path**

- [Solana Foundation: BN254 to BLS12-381 migration examples](https://github.com/solana-foundation/program-examples/tree/main/cryptography/bn254-to-bls12-381)

## HIGH: BN254 syscalls (solana-bn254)

`SRC-BN254` · threat: classical (EF: treat as insecure now) · confidence: high

**Evidence**

- `Cargo.toml:39  [target dependencies] solana-bn254`

**Why it matters.** On 2026-12-06 the Ethereum Foundation wrote that BN254 'should now be treated as insecure, including against classical, non-quantum attackers' (blog.ethereum.org/2026/12/06/bn254-security-warning). Our reading: if BN254 were broken, proofs this code checks or produces could be forged.

**Migration path**

- [Solana Foundation: BN254 to BLS12-381 migration examples](https://github.com/solana-foundation/program-examples/tree/main/cryptography/bn254-to-bls12-381)

## HIGH: BN254 / Groth16 call in code

`SRC-BN254` · threat: classical (EF: treat as insecure now) · confidence: medium

**Evidence**

- `src/syscalls.rs:6  use pinocchio::syscalls::{sol_alt_bn128_compression, sol_alt_bn128_group_op};`
- `src/syscalls.rs:17  sol_alt_bn128_group_op(`
- `src/syscalls.rs:33  sol_alt_bn128_group_op(`
- `src/syscalls.rs:49  sol_alt_bn128_group_op(`
- `src/syscalls.rs:65  sol_alt_bn128_compression(`
- `src/syscalls.rs:81  sol_alt_bn128_compression(`
- `... more locations`

**Why it matters.** On 2026-12-06 the Ethereum Foundation wrote that BN254 'should now be treated as insecure, including against classical, non-quantum attackers' (blog.ethereum.org/2026/12/06/bn254-security-warning). Our reading: if BN254 were broken, proofs this code checks or produces could be forged.

**Migration path**

- [Solana Foundation: BN254 to BLS12-381 migration examples](https://github.com/solana-foundation/program-examples/tree/main/cryptography/bn254-to-bls12-381)

## INFO: BN254 arithmetic (ark-bn254) (dev-dependency)

`SRC-BN254` · threat: classical (EF: treat as insecure now) · confidence: high

**Evidence**

- `Cargo.toml:51  [dev-dependencies] ark-bn254`

**Why it matters.** On 2026-12-06 the Ethereum Foundation wrote that BN254 'should now be treated as insecure, including against classical, non-quantum attackers' (blog.ethereum.org/2026/12/06/bn254-security-warning). Our reading: if BN254 were broken, proofs this code checks or produces could be forged.

**Migration path**

- [Solana Foundation: BN254 to BLS12-381 migration examples](https://github.com/solana-foundation/program-examples/tree/main/cryptography/bn254-to-bls12-381)

## INFO: snarkjs (Groth16/PLONK, usually on BN254)

`SRC-BN254` · threat: classical (EF: treat as insecure now) · confidence: high

**Evidence**

- `tests/rust-vk/package.json:18  devDependencies snarkjs`

**Why it matters.** On 2026-12-06 the Ethereum Foundation wrote that BN254 'should now be treated as insecure, including against classical, non-quantum attackers' (blog.ethereum.org/2026/12/06/bn254-security-warning). Our reading: if BN254 were broken, proofs this code checks or produces could be forged.

**Migration path**

- [Solana Foundation: BN254 to BLS12-381 migration examples](https://github.com/solana-foundation/program-examples/tree/main/cryptography/bn254-to-bls12-381)

## INFO: Groth16 verifier on BN254 (groth16-solana) (tests/examples only)

`SRC-BN254` · threat: classical (EF: treat as insecure now) · confidence: high

**Evidence**

- `tests/rust-vk/Cargo.toml:8  [dependencies] groth16-solana`
- `tests/program/Cargo.toml:48  [dependencies] groth16-solana`
- `tests/gnark-ffi/Cargo.toml:24  [dependencies] groth16-solana`

**Why it matters.** On 2026-12-06 the Ethereum Foundation wrote that BN254 'should now be treated as insecure, including against classical, non-quantum attackers' (blog.ethereum.org/2026/12/06/bn254-security-warning). Our reading: if BN254 were broken, proofs this code checks or produces could be forged.

**Migration path**

- [Solana Foundation: BN254 to BLS12-381 migration examples](https://github.com/solana-foundation/program-examples/tree/main/cryptography/bn254-to-bls12-381)

## INFO: Groth16 verifier on BN254 (groth16-solana) (dev-dependency)

`SRC-BN254` · threat: classical (EF: treat as insecure now) · confidence: high

**Evidence**

- `tests/rust-vk/Cargo.toml:26  [dev-dependencies] groth16-solana`
- `tests/program/Cargo.toml:66  [dev-dependencies] groth16-solana`

**Why it matters.** On 2026-12-06 the Ethereum Foundation wrote that BN254 'should now be treated as insecure, including against classical, non-quantum attackers' (blog.ethereum.org/2026/12/06/bn254-security-warning). Our reading: if BN254 were broken, proofs this code checks or produces could be forged.

**Migration path**

- [Solana Foundation: BN254 to BLS12-381 migration examples](https://github.com/solana-foundation/program-examples/tree/main/cryptography/bn254-to-bls12-381)

## INFO: BN254 / Groth16 call in code (tests/examples only)

`SRC-BN254` · threat: classical (EF: treat as insecure now) · confidence: medium

**Evidence**

- `tests/rust-vk/src/lib.rs:3  use groth16_solana::groth16::Groth16Verifier;`
- `tests/rust-vk/src/lib.rs:176  Groth16Verifier::new(&proof_a, &proof_b, &proof_c, &public_inputs, &VERIFYINGKEY)`
- `tests/program/tests/bench_cu.rs:47  covers plain Groth16 ('Groth16Verifier::new') and BSB22 single-commitment proofs \`
- `tests/program/tests/bench_cu.rs:48  ('Groth16Verifier::new_with_commitment', gnark lookup circuits), each verified \`
- `tests/program/tests/bench_cu.rs:52  proof parsing plus Groth16Verifier construction plus 'verify()'."`
- `tests/program/src/lib.rs:29  use groth16_solana::groth16::{Groth16Verifier, Groth16Verifyingkey};`
- `... more locations`

**Why it matters.** On 2026-12-06 the Ethereum Foundation wrote that BN254 'should now be treated as insecure, including against classical, non-quantum attackers' (blog.ethereum.org/2026/12/06/bn254-security-warning). Our reading: if BN254 were broken, proofs this code checks or produces could be forged.

**Migration path**

- [Solana Foundation: BN254 to BLS12-381 migration examples](https://github.com/solana-foundation/program-examples/tree/main/cryptography/bn254-to-bls12-381)

---
Read-only scan of deployed bytecode and/or source. A call site in the bytecode shows a dependency; it does not prove the code path is reachable. Check the evidence before acting.
