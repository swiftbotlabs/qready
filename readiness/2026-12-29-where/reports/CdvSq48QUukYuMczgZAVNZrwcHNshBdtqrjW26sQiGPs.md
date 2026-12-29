# Quantum readiness report: `CdvSq48QUukYuMczgZAVNZrwcHNshBdtqrjW26sQiGPs`

**Verdict: QUANTUM-EXPOSED.** Its code relies on elliptic-curve cryptography a quantum computer would break; it needs its own migration plan.

Each finding is split three ways: the cryptographic dependency in the code, whether it was observed to run (default: not observed), and the security risk (exploitability not assessed).

| | |
|---|---|
| cluster rpc | https://api.mainnet-beta.solana.com |
| loader | upgradeable (BPFLoaderUpgradeable) |
| upgrade authority | JDjbsUWVM81uzKby6WwWQyrGW3MnndrGQZyR7Za5ahCG |
| authority kind | ed25519 key |
| programdata | 3ST2BV8vQo59PNWb3jQXzhrzPijx7HbtxQx7TeYe7nfh |
| last deploy slot | 421211920 |
| elf bytes | 338248 |
| elf sha256 | 5b38110b2ed6c80cc31b54778faf91f95afd05df2d9ca0aac58aceb292d2fa11 |
| sbpf version | v0 (legacy) |
| syscalls imported | `abort`, `sol_get_rent_sysvar`, `sol_invoke_signed_rust`, `sol_log_`, `sol_log_pubkey`, `sol_memcmp_`, `sol_memcpy_`, `sol_memmove_`, `sol_memset_`, `sol_secp256k1_recover`, `sol_sha256`, `sol_try_find_program_address` |
| syscall call sites | 61 |
| security txt | none |
| reachability | 0x28fa8: direct |
| provenance | input: deployed bytecode; rpc_method: getAccountInfo; rpc_url: https://api.mainnet-beta.solana.com; read_slot: 487311810; last_deploy_slot: 421211920; fetched_at: 2026-12-29T07:42:57Z; elf_sha256: 5b38110b2ed6c80cc31b54778faf91f95afd05df2d9ca0aac58aceb292d2fa11 |
| source tree | label: https://github.com/polymerdao/solana-prover-contracts@v1.0.4; program_crate: programs/polymer-prover; linked_crates: ['programs/polymer-prover']; files_read: 4; matches_deployed: True; why: the registry's build of https://github.com/polymerdao/solana-prover-contracts at v1.0.4 has the same sha256 as the bytes read from the chain; repo: https://github.com/polymerdao/solana-prover-contracts; commit: v1.0.4; verified_at: 2026-05-21 |
| scanned | 2026-12-29T07:42:57Z (qready 0.3.0) |

## HIGH: Recovers secp256k1 (Ethereum-style) signers with sol_secp256k1_recover

`QR-SECP256K1-RECOVER` · threat: quantum, future · confidence: high

**Dependency — what the code contains**

- `sol_secp256k1_recover call at file offset 0x28fa8 (relocation) — reached from the program's entrypoint (a path of direct calls exists)`

*Source: deployed bytecode of CdvSq48QUukYuMczgZAVNZrwcHNshBdtqrjW26sQiGPs, read at slot 487311810 via getAccountInfo (2026-12-29T07:42:57Z)*

**Where to change it**

- bytecode: sol_secp256k1_recover call at file offset 0x28fa8, inside the function at 0x28f28, 1 call(s) below the entrypoint
- source: programs/polymer-prover/src/instructions/validate_event.rs:151 in fn recover_signature, called from handler <- validate_event (callers matched by name)
  `match secp256k1_recover(&hash.0, recovery_id - 27, signature) {`
  from `use anchor_lang::solana_program::secp256k1_recover::secp256k1_recover;`
- dependency: programs/polymer-prover/Cargo.toml:25 declares libsecp256k1 0.6.0, 0.7.2 (Cargo.lock)
- (source matches the deployed bytecode: https://github.com/polymerdao/solana-prover-contracts@v1.0.4 (program crate programs/polymer-prover))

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

## MEDIUM: Upgrade authority is a single Ed25519 key

`QR-UPGRADE-KEY` · threat: quantum, future · confidence: high

**Dependency — what the code contains**

- `upgrade authority: JDjbsUWVM81uzKby6WwWQyrGW3MnndrGQZyR7Za5ahCG (on the Ed25519 curve, so a normal keypair)`
- `loader: upgradeable (BPFLoaderUpgradeable)`

*Source: deployed bytecode of CdvSq48QUukYuMczgZAVNZrwcHNshBdtqrjW26sQiGPs, read at slot 487311810 via getAccountInfo (2026-12-29T07:42:57Z)*

**Runtime usage.** Not observed by this scan (a static read does not show whether or when the code runs).

**Security risk.** Whoever controls this one key can replace the program's code. Its public key is on-chain, so once a quantum computer can derive Ed25519 private keys, this key is the program's single point of failure.

Exploitability: not assessed (we did not test whether this can be exploited).

**Migration path**

- Move the authority to a multisig, and register a post-quantum backup key for it when Solana's PQ Key Registry goes live (target 2027-03-31). Make the program immutable once no more upgrades are planned.
- [Anza: Solana's post-quantum path (PQ Key Registry, Falcon-512, March 2027 target)](https://www.anza.xyz/blog/solanas-post-quantum-path-in-the-ai-era)

**What to consider for the migration**

1. This one needs no code change: move the upgrade authority to a multisig (for example Squads) now, which removes the single-key risk today.
2. When Solana's post-quantum key registry goes live (Anza's target is 2027-03-31), register backup keys for the multisig members.
3. If no more upgrades are planned, making the program immutable removes the key, but then every code finding above can only be fixed by deploying a new program.

## OK: Hash syscalls: sol_sha256

`QR-HASHES` · threat: not affected · confidence: high

**Dependency — what the code contains**

- `sol_sha256 used`

*Source: deployed bytecode of CdvSq48QUukYuMczgZAVNZrwcHNshBdtqrjW26sQiGPs, read at slot 487311810 via getAccountInfo (2026-12-29T07:42:57Z)*

## Not confirmed

What this scan did **not** verify:

- Live use. A call site in the bytecode is a dependency, not proof that mainnet transactions reach it. Whether real traffic exercises it needs transaction replay, which this scan does not do.
- Reachability is a call-graph result. "Reached from the entrypoint" means a path exists in the code, not that mainnet transactions take that path.
- Off-chain cryptography. Anything a program does off-chain (encryption, key exchange, the signer set's own keys) is not in this bytecode and is not rated here.

---
Read-only scan of deployed bytecode. A call site in the bytecode shows a dependency; it does not prove the code path is reachable. Check the evidence and the "Not confirmed" list before acting.
