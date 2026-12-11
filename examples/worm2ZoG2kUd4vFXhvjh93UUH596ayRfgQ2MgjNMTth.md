# Quantum readiness report: `worm2ZoG2kUd4vFXhvjh93UUH596ayRfgQ2MgjNMTth`

**Verdict: QUANTUM-EXPOSED.** Its code relies on elliptic-curve cryptography a quantum computer would break; it needs its own migration plan.

| | |
|---|---|
| cluster rpc | https://api.mainnet-beta.solana.com |
| loader | upgradeable (BPFLoaderUpgradeable) |
| upgrade authority | 2rCAC1VKz5YP1jZTHcVfWDhHMs2iEruUaATdeZe5Fjk5 |
| authority kind | program-derived address |
| programdata | DUw5YjHpxeTVP5UZu39eoScMWDN5QnNnSrrBj68pFLHt |
| last deploy slot | 425583168 |
| elf bytes | 973360 |
| elf sha256 | a9ce97f30d37f905ee55c7e72d3777c9fc6c5108a501d9e790526a9ffb3a5af1 |
| sbpf version | v0 (legacy) |
| syscalls imported | `abort`, `sol_get_rent_sysvar`, `sol_invoke_signed_rust`, `sol_log_`, `sol_memcmp_`, `sol_memcpy_`, `sol_memset_`, `sol_try_find_program_address` |
| syscall call sites | 380 |
| scanned | 2026-12-11T10:23:06Z (qready 0.1.0) |

## HIGH: Verifies secp256k1 signatures itself through the secp256k1 (Ethereum-style) signature precompile

`QR-PRECOMPILE-SECP256K1` · threat: quantum, future · confidence: high

**Evidence**

- `secp256k1 program id KeccakSecp256k11111111111111111111111111111 found as four 64-bit constants in code`
- `Instructions sysvar id found as raw bytes at file offset 0x4cf18 (instruction introspection)`

**Why it matters.** This program reads the transaction's instructions to accept a signature checked by the secp256k1 (Ethereum-style) signature precompile. Solana's own post-quantum upgrade covers wallets and validators; Anza names the exception: 'programs that check signatures themselves, such as bridges, which will need their own upgrade path'. A quantum computer that recovers the signer's private key from its public key could produce signatures this program accepts.

**Migration path**

- Plan a second, post-quantum signature check this program can switch to: Falcon-512 verification on Solana (Anza prototype), or a hash-based scheme (Winternitz 0.2+, cheaper with the Keccak-p1600 syscall). Keep the signer set's key rotation upgradeable.
- [Anza: Solana's post-quantum path (PQ Key Registry, Falcon-512, March 2027 target)](https://www.anza.xyz/blog/solanas-post-quantum-path-in-the-ai-era)
- [SIMD-0579: Keccak-p1600 syscall (cheaper hash-based signatures)](https://github.com/solana-foundation/solana-improvement-documents/blob/main/proposals/0579-keccak-p1600-syscall.md)

## INFO: Upgrade authority is a program-derived address (multisig or governance)

`QR-UPGRADE-PDA` · threat: quantum, future · confidence: high

**Evidence**

- `upgrade authority: 2rCAC1VKz5YP1jZTHcVfWDhHMs2iEruUaATdeZe5Fjk5 (no account stored at this address: a signing-only PDA), not on the Ed25519 curve`

**Why it matters.** A program controls upgrades, which is better than a single key. The members who approve upgrades still sign with Ed25519 keys, so the governing program's own post-quantum plan matters.

**Migration path**

- Check the multisig or governance program's post-quantum plan (post-quantum voting, backup keys for members).
- [Anza: Solana's post-quantum path (PQ Key Registry, Falcon-512, March 2027 target)](https://www.anza.xyz/blog/solanas-post-quantum-path-in-the-ai-era)

---
Read-only scan of deployed bytecode and/or source. A call site in the bytecode shows a dependency; it does not prove the code path is reachable. Check the evidence before acting.
