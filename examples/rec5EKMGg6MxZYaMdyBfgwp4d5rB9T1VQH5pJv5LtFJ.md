# Quantum readiness report: `rec5EKMGg6MxZYaMdyBfgwp4d5rB9T1VQH5pJv5LtFJ`

**Verdict: QUANTUM-EXPOSED.** Its code relies on elliptic-curve cryptography a quantum computer would break; it needs its own migration plan.

| | |
|---|---|
| cluster rpc | https://api.mainnet-beta.solana.com |
| loader | upgradeable (BPFLoaderUpgradeable) |
| upgrade authority | 6oXTdojyfDS8m5VtTaYB9xRCxpKGSvKJFndLUPV3V3wT |
| authority kind | program-derived address |
| programdata | 96QrNCjmh32H9quY9DX4NEH81nECVsbkATBDZeoVbvLV |
| last deploy slot | 327047637 |
| elf bytes | 1355920 |
| elf sha256 | 0d6bf9142c2eb1fdb8ead48054491369bed3a8d6846c5887e362844155599ab2 |
| sbpf version | v0 (legacy) |
| syscalls imported | `abort`, `sol_get_clock_sysvar`, `sol_get_rent_sysvar`, `sol_invoke_signed_rust`, `sol_keccak256`, `sol_log_`, `sol_log_pubkey`, `sol_memcmp_`, `sol_memcpy_`, `sol_memmove_`, `sol_memset_`, `sol_secp256k1_recover`, `sol_sha256`, `sol_try_find_program_address` |
| syscall call sites | 385 |
| scanned | 2026-12-11T10:23:08Z (qready 0.1.0) |

## HIGH: Recovers secp256k1 (Ethereum-style) signers with sol_secp256k1_recover

`QR-SECP256K1-RECOVER` · threat: quantum, future · confidence: high

**Evidence**

- `sol_secp256k1_recover call at file offset 0x56a28 (relocation)`

**Why it matters.** ECDSA over secp256k1 is broken by Shor's algorithm. Programs use this to verify signatures from Ethereum keys, bridge guardians or oracles. The call appears in the bytecode; reachability is not analysed, so confirm it is used.

**Migration path**

- The signer set must move to a post-quantum scheme off-chain as well; on Solana, verify Falcon-512 or a hash-based signature instead. Coordinate with the bridge or oracle that signs these messages.
- [Anza: Solana's post-quantum path (PQ Key Registry, Falcon-512, March 2027 target)](https://www.anza.xyz/blog/solanas-post-quantum-path-in-the-ai-era)

## INFO: Upgrade authority is a program-derived address (multisig or governance)

`QR-UPGRADE-PDA` · threat: quantum, future · confidence: high

**Evidence**

- `upgrade authority: 6oXTdojyfDS8m5VtTaYB9xRCxpKGSvKJFndLUPV3V3wT (a system-owned address, as multisig vaults usually are), not on the Ed25519 curve`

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
