# Quantum readiness report: `4Zmi8rE6TYbS2fVb5TS9yLFoAvHGwySRYPssvV9sNJqb`

**Verdict: QUANTUM-EXPOSED.** Its code relies on elliptic-curve cryptography a quantum computer would break; it needs its own migration plan.

Each finding is split three ways: the cryptographic dependency in the code, whether it was observed to run (default: not observed), and the security risk (exploitability not assessed).

| | |
|---|---|
| cluster rpc | https://api.mainnet-beta.solana.com |
| loader | upgradeable (BPFLoaderUpgradeable) |
| upgrade authority | none |
| authority kind | none |
| programdata | HUtNCmS99VQhRQs81XwEJRKJCVJwtfCU5p2V1Z5oiAd7 |
| last deploy slot | 471295547 |
| elf bytes | 501984 |
| elf sha256 | 1989cc431a5e0f47cfef7810de87ecd5927bafd5751f20826ad98ba587ec94c9 |
| sbpf version | v0 (legacy) |
| syscalls imported | `abort`, `sol_create_program_address`, `sol_get_clock_sysvar`, `sol_get_rent_sysvar`, `sol_get_return_data`, `sol_invoke_signed_rust`, `sol_keccak256`, `sol_log_`, `sol_log_pubkey`, `sol_memcmp_`, `sol_memcpy_`, `sol_memmove_`, `sol_memset_`, `sol_secp256k1_recover`, `sol_set_return_data`, `sol_sha256`, `sol_try_find_program_address` |
| syscall call sites | 490 |
| security txt | none |
| reachability | 0x58478: direct |
| provenance | input: deployed bytecode; rpc_method: getAccountInfo; rpc_url: https://api.mainnet-beta.solana.com; read_slot: 487312969; last_deploy_slot: 471295547; fetched_at: 2026-12-29T07:42:59Z; elf_sha256: 1989cc431a5e0f47cfef7810de87ecd5927bafd5751f20826ad98ba587ec94c9 |
| source tree | label: https://github.com/LayerZero-Labs/LayerZero-v2@9c741e7f9790; program_crate: None; linked_crates: ['packages/layerzero-v2/solana/anchor-latest/libs/messagelib-helper', 'packages/layerzero-v2/solana/anchor-latest/libs/oapp', 'packages/layerzero-v2/solana/anchor-latest/libs/utils', 'packages/layerzero-v2/solana/programs/libs/cpi-helper', 'packages/layerzero-v2/solana/programs/libs/messagelib-helper', 'packages/layerzero-v2/solana/programs/libs/oapp', 'packages/layerzero-v2/solana/programs/libs/utils', 'packages/layerzero-v2/solana/programs/programs/blocked-messagelib', 'packages/layerzero-v2/solana/programs/programs/dvn', 'packages/layerzero-v2/solana/programs/programs/endpoint', 'packages/layerzero-v2/solana/programs/programs/executor', 'packages/layerzero-v2/solana/programs/programs/oft', 'packages/layerzero-v2/solana/programs/programs/pricefeed', 'packages/layerzero-v2/solana/programs/programs/simple-messagelib', 'packages/layerzero-v2/solana/programs/programs/uln']; files_read: 187; matches_deployed: True; why: the registry's build of https://github.com/LayerZero-Labs/LayerZero-v2 at 9c741e7f9790 has the same sha256 as the bytes read from the chain; repo: https://github.com/LayerZero-Labs/LayerZero-v2; commit: 9c741e7f9790639537b1710a203bcdfd73b0b9ac; verified_at: 2026-12-02 |
| scanned | 2026-12-29T07:42:59Z (qready 0.3.0) |

## HIGH: Recovers secp256k1 (Ethereum-style) signers with sol_secp256k1_recover

`QR-SECP256K1-RECOVER` · threat: quantum, future · confidence: high

**Dependency — what the code contains**

- `sol_secp256k1_recover call at file offset 0x58478 (relocation) — reached from the program's entrypoint (a path of direct calls exists)`

*Source: deployed bytecode of 4Zmi8rE6TYbS2fVb5TS9yLFoAvHGwySRYPssvV9sNJqb, read at slot 487312969 via getAccountInfo (2026-12-29T07:42:59Z)*

**Where to change it**

- bytecode: sol_secp256k1_recover call at file offset 0x58478, inside the function at 0x58400, 5 call(s) below the entrypoint
- source: packages/layerzero-v2/solana/programs/programs/dvn/src/state/dvn_config.rs:120 in fn verify_signatures, called from apply <- init_dvn (callers matched by name)
  `let pubkey = secp256k1_recover(&hash[..], recovery_id, sig)`
  from `use anchor_lang::solana_program::secp256k1_recover::secp256k1_recover;`
- (source matches the deployed bytecode: https://github.com/LayerZero-Labs/LayerZero-v2@9c741e7f9790 (the program's own crate was not found: no crate in the source declares this id, so these lines are from the whole repository))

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
4. This program is immutable: the change ships as a new program, with users and state moved to it.

## INFO: Program is immutable (no upgrade authority)

`QR-IMMUTABLE` · threat: quantum, future · confidence: high

**Dependency — what the code contains**

- `loader: upgradeable (BPFLoaderUpgradeable)`
- `upgrade authority: none`

*Source: deployed bytecode of 4Zmi8rE6TYbS2fVb5TS9yLFoAvHGwySRYPssvV9sNJqb, read at slot 487312969 via getAccountInfo (2026-12-29T07:42:59Z)*

**Runtime usage.** Not observed by this scan (a static read does not show whether or when the code runs).

**Security risk.** No key can replace this program, so there is no upgrade-key risk. It also means any cryptography listed above cannot be fixed in place: the fix is a new program and a migration of users and state.

Exploitability: not assessed (we did not test whether this can be exploited).

**Migration path**

- If a finding above applies, plan the replacement program and the state migration now.

## OK: Hash syscalls: sol_keccak256, sol_sha256

`QR-HASHES` · threat: not affected · confidence: high

**Dependency — what the code contains**

- `sol_keccak256 used`
- `sol_sha256 used`

*Source: deployed bytecode of 4Zmi8rE6TYbS2fVb5TS9yLFoAvHGwySRYPssvV9sNJqb, read at slot 487312969 via getAccountInfo (2026-12-29T07:42:59Z)*

## Not confirmed

What this scan did **not** verify:

- Live use. A call site in the bytecode is a dependency, not proof that mainnet transactions reach it. Whether real traffic exercises it needs transaction replay, which this scan does not do.
- Reachability is a call-graph result. "Reached from the entrypoint" means a path exists in the code, not that mainnet transactions take that path.
- Off-chain cryptography. Anything a program does off-chain (encryption, key exchange, the signer set's own keys) is not in this bytecode and is not rated here.

---
Read-only scan of deployed bytecode. A call site in the bytecode shows a dependency; it does not prove the code path is reachable. Check the evidence and the "Not confirmed" list before acting.
