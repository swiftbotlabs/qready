# Quantum readiness report: `Vrf1RNUjXmQGjmQrQLvJHs9SNkvDJEsRVFPkfSQUwGz`

**Verdict: QUANTUM-EXPOSED.** Its code relies on elliptic-curve cryptography a quantum computer would break; it needs its own migration plan.

Each finding is split three ways: the cryptographic dependency in the code, whether it was observed to run (default: not observed), and the security risk (exploitability not assessed).

| | |
|---|---|
| cluster rpc | https://api.mainnet-beta.solana.com |
| loader | upgradeable (BPFLoaderUpgradeable) |
| upgrade authority | Dsjad1Bs9aoE6nH6sg8kdNX22XMvnGiKcRJeeeTGW7zJ |
| authority kind | program-derived address |
| programdata | CrMJ8fvhdUDTUmvY9rV24gQ6gBdqAjx5P4YZbEkduhp1 |
| last deploy slot | 480658676 |
| elf bytes | 247616 |
| elf sha256 | 6a0408b5d5f25955b799f53bbff3af70caa53c3f4807095ee292144a5e4017ad |
| sbpf version | v3 |
| syscalls imported | none |
| syscall call sites | 49 |
| security txt | name: MagicBlock VRF; project_url: https://magicblock.xyz; contacts: email:dev@magicblock.gg,twitter:@magicblock; policy: https://github.com/magicblock-labs/solana-vrf/blob/main/LICENSE.md; preferred_languages: en; source_code: https://github.com/magicblock-labs/solana-vrf; auditors: Zenith, Arda |
| reachability | 0x296a8: direct; 0x29738: direct; 0x297f8: direct; 0x29898: direct |
| provenance | input: deployed bytecode; rpc_method: getAccountInfo; rpc_url: https://api.mainnet-beta.solana.com; read_slot: 487311782; last_deploy_slot: 480658676; fetched_at: 2026-12-29T07:43:05Z; elf_sha256: 6a0408b5d5f25955b799f53bbff3af70caa53c3f4807095ee292144a5e4017ad |
| source tree | label: https://github.com/magicblock-labs/solana-vrf@cacbdd821372; program_crate: program; linked_crates: ['program', 'api']; files_read: 26; matches_deployed: True; why: the registry's build of https://github.com/magicblock-labs/solana-vrf at cacbdd821372 has the same sha256 as the bytes read from the chain; repo: https://github.com/magicblock-labs/solana-vrf; commit: cacbdd8213727fbf1747a52bb394a32f5f881e4d; verified_at: 2026-12-12 |
| scanned | 2026-12-29T07:43:05Z (qready 0.3.0) |

## MEDIUM: Elliptic-curve arithmetic on Curve25519 Edwards, Curve25519 Ristretto

`QR-CURVE-OPS` · threat: quantum, future · confidence: high

**Dependency — what the code contains**

- `sol_curve_group_op call at file offset 0x29738 (static hash) — reached from the program's entrypoint (a path of direct calls exists); the program checks its own id on the way, which is not specific to this call`
- `sol_curve_group_op call at file offset 0x297f8 (static hash) — reached from the program's entrypoint (a path of direct calls exists); the program checks its own id on the way, which is not specific to this call`
- `sol_curve_validate_point call at file offset 0x296a8 (static hash) — reached from the program's entrypoint (a path of direct calls exists); the program checks its own id on the way, which is not specific to this call`
- `sol_curve_validate_point call at file offset 0x29898 (static hash) — reached from the program's entrypoint (a path of direct calls exists); the program checks its own id on the way, which is not specific to this call`
- `curves resolved from the call arguments: Curve25519 Edwards, Curve25519 Ristretto`

*Source: deployed bytecode of Vrf1RNUjXmQGjmQrQLvJHs9SNkvDJEsRVFPkfSQUwGz, read at slot 487311782 via getAccountInfo (2026-12-29T07:43:05Z)*

**Where to change it**

- bytecode: sol_curve_validate_point call at file offset 0x296a8, inside the function at 0x29680, 3 call(s) below the entrypoint
- bytecode: sol_curve_group_op call at file offset 0x29738, inside the function at 0x296d8, 3 call(s) below the entrypoint
- bytecode: sol_curve_group_op call at file offset 0x297f8, inside the function at 0x297a0, 3 call(s) below the entrypoint
- bytecode: sol_curve_validate_point call at file offset 0x29898, inside the function at 0x29868, 2 call(s) below the entrypoint
- source: api/src/verify.rs:58 in fn verify_vrf, called from process_provide_randomness <- process_instruction (callers matched by name)
  `let lhs_base = match multiply_ristretto(s, &RISTRETTO_BASEPOINT_POINT) {`
  from `use solana_curve25519::ristretto::multiply_ristretto;`
- source: program/src/modify_oracles.rs:45 in fn process_modify_oracles, called from process_instruction (callers matched by name) [point check]
  `&& (args.oracle_pubkey.0 == [0u8; 32] || !validate_ristretto(&args.oracle_pubkey))`
  from `use solana_curve25519::ristretto::validate_ristretto;`
- source: api/src/verify.rs:107 in fn hash_to_point, called from verify_vrf <- process_provide_randomness <- process_instruction (callers matched by name) [point check]
  `if validate_ristretto(&candidate) {`
  from `use solana_curve25519::ristretto::validate_ristretto;`
- source: api/src/verify.rs:132 in fn is_on_curve, called from process_modify_oracles <- process_instruction (callers matched by name) [point check]
  `validate_edwards(&PodEdwardsPoint(key.to_bytes()))`
  from `use solana_curve25519::edwards::validate_edwards;`
- dependency: program/Cargo.toml:25 declares solana-curve25519 2.3.13, 3.0.0 (Cargo.lock)
- dependency: program/Cargo.toml:26 declares curve25519-dalek 3.2.0, 4.1.3 (Cargo.lock)
- dependency: api/Cargo.toml:26 declares solana-curve25519 2.3.13, 3.0.0 (Cargo.lock)
- dependency: api/Cargo.toml:27 declares curve25519-dalek 3.2.0, 4.1.3 (Cargo.lock)
- (source matches the deployed bytecode: https://github.com/magicblock-labs/solana-vrf@cacbdd821372 (program crate program))

**Runtime usage.** Not observed by this scan (a static read does not show whether or when the code runs).

**Security risk.** Elliptic-curve group operations rest on the discrete-log problem, which Shor's algorithm solves. Whatever these operations protect fails against a large quantum computer. On Curve25519/Ristretto this is typically ElGamal encryption or Pedersen commitments with sigma or range proofs (for example confidential balances): ciphertexts stored on-chain today could be decrypted later ('harvest now, decrypt later'), and proofs could be forged.

Exploitability: not assessed (we did not test whether this can be exploited).

**Migration path**

- Solana has no post-quantum replacement for these syscalls yet. Keep long-lived secrets out of on-chain ciphertexts, keep the program upgradeable, and track the network's post-quantum roadmap.
- [Anza: securing Solana against a powerful quantum adversary](https://www.anza.xyz/blog/securing-solana-against-a-powerful-quantum-adversary)

**What to consider for the migration**

1. First name what the curve arithmetic protects: an in-program signature or VRF proof, encrypted amounts (ElGamal), or commitments. That answer decides the fix.
2. Encrypted data stored on-chain today under this curve can be read once the curve falls ('harvest now, decrypt later'), so keep long-lived secrets out of it. Signatures and VRF proofs need a post-quantum replacement; keep the program upgradeable until there is one.
3. Solana has no post-quantum replacement for these curve syscalls yet; follow Anza's roadmap (link above) before building one yourself.

## INFO: Looks like a privacy or proof system: part of its cryptography runs off-chain

`QR-PRIVATE-STATE` · threat: quantum, future · confidence: medium

**Dependency — what the code contains**

- `Ristretto arithmetic (ElGamal-style encrypted amounts) found`

*Source: deployed bytecode of Vrf1RNUjXmQGjmQrQLvJHs9SNkvDJEsRVFPkfSQUwGz, read at slot 487311782 via getAccountInfo (2026-12-29T07:43:05Z)*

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

- `upgrade authority: Dsjad1Bs9aoE6nH6sg8kdNX22XMvnGiKcRJeeeTGW7zJ (a system-owned address, as multisig vaults usually are), not on the Ed25519 curve`

*Source: deployed bytecode of Vrf1RNUjXmQGjmQrQLvJHs9SNkvDJEsRVFPkfSQUwGz, read at slot 487311782 via getAccountInfo (2026-12-29T07:43:05Z)*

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

*Source: deployed bytecode of Vrf1RNUjXmQGjmQrQLvJHs9SNkvDJEsRVFPkfSQUwGz, read at slot 487311782 via getAccountInfo (2026-12-29T07:43:05Z)*

## Not confirmed

What this scan did **not** verify:

- Live use. A call site in the bytecode is a dependency, not proof that mainnet transactions reach it. Whether real traffic exercises it needs transaction replay, which this scan does not do.
- Reachability is a call-graph result. "Reached from the entrypoint" means a path exists in the code, not that mainnet transactions take that path.
- Who controls upgrades. The upgrade authority is a program-derived address owned by 11111111111111111111111111111111; qready does not identify the people or keys that approve upgrades through it.
- Off-chain cryptography. Anything a program does off-chain (encryption, key exchange, the signer set's own keys) is not in this bytecode and is not rated here.

---
Read-only scan of deployed bytecode. A call site in the bytecode shows a dependency; it does not prove the code path is reachable. Check the evidence and the "Not confirmed" list before acting.
