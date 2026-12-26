# Threat model: what qready's labels mean, and what they do not

qready reports two different kinds of risk. They have different timelines, so they are kept apart.

## 1. Treat as insecure now: BN254

On 6 December 2026 the Ethereum Foundation said BN254 "should now be treated as insecure, including against classical,
non-quantum attackers". On Solana, BN254 is reached through the `sol_alt_bn128_*` syscalls (Groth16 verifiers, BN254
signatures) and `sol_poseidon` (Poseidon hashing over the BN254 field). A program that relies on these for soundness
should be assessed now, with ordinary computers in mind. qready labels these programs **TREAT AS INSECURE (BN254)**.

What we do not know yet: the cost of an attack in practice, and whether a given program's use of BN254 is the part an
attacker would target. The Solana Foundation has published migration examples (BLS12-381, Groth16 re-setup, Poseidon
alternatives); qready links them in every BN254 finding.

## 2. Quantum, future: elliptic-curve signatures and curve maths

Ed25519, secp256k1, secp256r1, Ristretto and BLS12-381 all rest on the elliptic-curve discrete-log problem. A large,
fault-tolerant quantum computer running Shor's algorithm would solve it. **No such machine exists today.** Anza's own
estimate (April 2026) is a 3 to 5 percent chance of a break of 256-bit elliptic-curve discrete logs within five years.

So "quantum-exposed" in qready means: *if* that machine arrives, this program has a dependency that the network-wide
upgrade will not fix by itself. It does not mean the program is unsafe today.

Why programs matter even though Solana has a plan: the Solana Foundation and Anza plan to secure user assets with
pre-registered post-quantum backup keys (Phase 1, by 31 March 2027) and to move consensus to hash-based signatures
(Phase 2, end of 2027). Anza notes the exception: "programs that check signatures themselves, such as bridges, which
will need their own upgrade path. We are still working through which programs and features are affected." qready is
an attempt to list those programs from their deployed bytecode.

Three program-level patterns qready looks for:

| Pattern | What a quantum attacker could do | Label |
|---|---|---|
| Signature checks inside the program (Ed25519 / secp256k1 / secp256r1 precompile plus instruction introspection, or `sol_secp256k1_recover`) | Forge the signer the program trusts (a bridge guardian, an oracle, an off-chain authority) | QUANTUM-EXPOSED |
| Curve arithmetic (`sol_curve_group_op`, `sol_curve_multiscalar_mul`, pairings) | Decrypt ElGamal ciphertexts stored on-chain today ("harvest now, decrypt later"), forge proofs | QUANTUM-EXPOSED |
| A single Ed25519 key as upgrade authority | Derive the key and replace the program | NEEDS A PLAN |

A point-validation call alone (`sol_curve_validate_point`, often used to tell a wallet key from a program-derived
address) is reported as information only: nothing a quantum computer breaks rests on it.

## 3. What qready cannot tell you

- **Reachability.** A call site proves the code is linked in. qready runs a static call-graph check from the
  entrypoint and marks each curve/secp256k1 call site `direct`, `indirect` or `not reached`, with the instruction
  discriminator that gates it. That is still a statement about the code, not about live traffic: a `direct` path may
  guard the call behind an instruction that no real transaction sends. Confirming live use needs evidence from real
  transactions: `tools/recover_census.py` measures it from on-chain compute units where one call dominates an
  invocation's cost, and the replay harness (`qready.replay`) is bounded by the signer context it can reproduce.
  Read the evidence before quoting a finding.
- **Who controls a program-derived upgrade authority.** A PDA might belong to a multisig, a DAO or a timelock, each
  with its own keys. qready says "program-derived address" and stops there for now.
- **Off-chain parts.** Bridges, oracles and relayers sign off-chain. Fixing the on-chain verifier does nothing until
  the signers move too. Privacy systems are the same: the wallet encrypts private balances or notes and later fetches
  the encrypted state (often from an RPC provider) to decrypt it locally, so the encryption scheme and its key exchange
  never appear in the program's bytecode. qready marks these programs `QR-PRIVATE-STATE` and does not rate the
  off-chain part; ask the team which scheme it is and whether a post-quantum key exchange (ML-KEM) is planned.
- **User keys.** Every Solana address is an Ed25519 public key. That exposure is network-wide and is handled by the
  network plan above, so qready does not count it per program.
- **Intent and economics.** qready does not know what value a program protects or how hard an attack would be. A
  label is a prompt to look, not a severity rating for an exploit.
- **Accuracy limits.** Curve ids and BN254 operations are recovered by a short backward scan for constants; when that
  fails the finding says so. Labels in the readiness table come from the program's own security.txt or a short list of
  published ids; many programs are unlabelled because they publish neither.

## 4. How to read a verdict

| Verdict | Meaning | Suggested next step |
|---|---|---|
| TREAT AS INSECURE (BN254) | Uses BN254 | Our reading: treat as insecure now; follow the BLS12-381 migration examples |
| QUANTUM-EXPOSED | Program-level signature checks or curve maths | Plan a second, post-quantum check the program can switch to; coordinate with off-chain signers |
| NEEDS A PLAN | Only the upgrade key is a single Ed25519 key | Move upgrades to a multisig that can adopt post-quantum signing, or plan to freeze the program |
| LOW EXPOSURE | Nothing found in the bytecode | Re-scan after upgrades; check off-chain dependencies yourself |

## Sources

- Anza, "Securing Solana against a powerful quantum adversary" (27 April 2026): https://www.anza.xyz/blog/securing-solana-against-a-powerful-quantum-adversary
- Anza, "Solana's post-quantum path in the AI era" (3 December 2026): https://www.anza.xyz/blog/solanas-post-quantum-path-in-the-ai-era
- Solana Foundation, BN254 to BLS12-381 migration examples: https://github.com/solana-foundation/program-examples/tree/main/cryptography/bn254-to-bls12-381
