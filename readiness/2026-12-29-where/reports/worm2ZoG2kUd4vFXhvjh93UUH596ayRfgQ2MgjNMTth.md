# Quantum readiness report: `worm2ZoG2kUd4vFXhvjh93UUH596ayRfgQ2MgjNMTth`

**Verdict: QUANTUM-EXPOSED.** Its code relies on elliptic-curve cryptography a quantum computer would break; it needs its own migration plan.

Each finding is split three ways: the cryptographic dependency in the code, whether it was observed to run (default: not observed), and the security risk (exploitability not assessed).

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
| security txt | none |
| reachability | none |
| provenance | input: deployed bytecode; rpc_method: getAccountInfo; rpc_url: https://api.mainnet-beta.solana.com; read_slot: 487311709; last_deploy_slot: 425583168; fetched_at: 2026-12-29T07:43:11Z; elf_sha256: a9ce97f30d37f905ee55c7e72d3777c9fc6c5108a501d9e790526a9ffb3a5af1 |
| source tree | matches_deployed: False; why: no verified build is published for this program |
| scanned | 2026-12-29T07:43:11Z (qready 0.3.0) |

## HIGH: Verifies secp256k1 signatures itself through the secp256k1 (Ethereum-style) signature precompile

`QR-PRECOMPILE-SECP256K1` · threat: quantum, future · confidence: high

**Dependency — what the code contains**

- `secp256k1 program id KeccakSecp256k11111111111111111111111111111 found as four 64-bit constants in code`
- `Instructions sysvar id found as raw bytes at file offset 0x4cf18 (instruction introspection)`

*Source: deployed bytecode of worm2ZoG2kUd4vFXhvjh93UUH596ayRfgQ2MgjNMTth, read at slot 487311709 via getAccountInfo (2026-12-29T07:43:11Z)*

**Where to change it**

- bytecode: the precompile's program id KeccakSecp256k11111111111111111111111111111, found as four 64-bit constants in code; the code that compares an instruction's program id with it is the check to change

**Runtime usage.** Not observed by this scan (a static read does not show whether or when the code runs).

**Security risk.** This program reads the transaction's instructions to accept a signature checked by the secp256k1 (Ethereum-style) signature precompile. Solana's own post-quantum upgrade covers wallets and validators; Anza names the exception: 'programs that check signatures themselves, such as bridges, which will need their own upgrade path'. A quantum computer that recovers the signer's private key from its public key could produce signatures this program accepts.

Exploitability: not assessed (we did not test whether this can be exploited).

**Migration path**

- Plan a second, post-quantum signature check this program can switch to: Falcon-512 verification on Solana (Anza prototype), or a hash-based scheme (Winternitz 0.2+, cheaper with the Keccak-p1600 syscall). Keep the signer set's key rotation upgradeable.
- [Anza: Solana's post-quantum path (PQ Key Registry, Falcon-512, March 2027 target)](https://www.anza.xyz/blog/solanas-post-quantum-path-in-the-ai-era)
- [SIMD-0579: Keccak-p1600 syscall (cheaper hash-based signatures)](https://github.com/solana-foundation/solana-improvement-documents/blob/main/proposals/0579-keccak-p1600-syscall.md)

**What to consider for the migration**

1. What changes is the instruction-introspection check shown below, which requires a signature-precompile instruction (secp256k1) earlier in the transaction, and whoever produces those signatures (your backend, a relayer, an outside signer set or the user's wallet).
2. Solana's planned upgrade covers wallets and validators; Anza names programs that check signatures themselves as needing their own path. Solana has no post-quantum signature precompile yet, so plan an in-program verifier or a future syscall, behind a version flag so both schemes verify during the switch.
3. Plan for size: a Falcon-512 signature is 666 bytes and its public key 897 bytes, against 65 and 64 for secp256k1 (64 and 32 for Ed25519). A few such signatures do not fit one 1,232-byte transaction, so plan a buffer account (post the signatures first, verify after) and larger signer-set accounts.

## INFO: Upgrade authority is a program-derived address (multisig or governance)

`QR-UPGRADE-PDA` · threat: quantum, future · confidence: high

**Dependency — what the code contains**

- `upgrade authority: 2rCAC1VKz5YP1jZTHcVfWDhHMs2iEruUaATdeZe5Fjk5 (no account stored at this address: a signing-only PDA), not on the Ed25519 curve`

*Source: deployed bytecode of worm2ZoG2kUd4vFXhvjh93UUH596ayRfgQ2MgjNMTth, read at slot 487311709 via getAccountInfo (2026-12-29T07:43:11Z)*

**Runtime usage.** Not observed by this scan (a static read does not show whether or when the code runs).

**Security risk.** A program controls upgrades, which is better than a single key. The members who approve upgrades still sign with Ed25519 keys, so the governing program's own post-quantum plan matters.

Exploitability: not assessed (we did not test whether this can be exploited).

**Migration path**

- Check the multisig or governance program's post-quantum plan (post-quantum voting, backup keys for members).
- [Anza: Solana's post-quantum path (PQ Key Registry, Falcon-512, March 2027 target)](https://www.anza.xyz/blog/solanas-post-quantum-path-in-the-ai-era)

**What to consider for the migration**

1. Ask the team behind the multisig or governance program what its plan is for its members' Ed25519 keys; your upgrades are only as safe as theirs.

## Not confirmed

What this scan did **not** verify:

- Live use. A call site in the bytecode is a dependency, not proof that mainnet transactions reach it. Whether real traffic exercises it needs transaction replay, which this scan does not do.
- Who controls upgrades. The upgrade authority is a program-derived address owned by a program; qready does not identify the people or keys that approve upgrades through it.
- Off-chain cryptography. Anything a program does off-chain (encryption, key exchange, the signer set's own keys) is not in this bytecode and is not rated here.

---
Read-only scan of deployed bytecode. A call site in the bytecode shows a dependency; it does not prove the code path is reachable. Check the evidence and the "Not confirmed" list before acting.
