# Quantum readiness report: `XzTT4XB8m7sLD2xi6snefSasaswsKCxx5Tifjondogm`

**Verdict: QUANTUM-EXPOSED.** Its code relies on elliptic-curve cryptography a quantum computer would break; it needs its own migration plan.

Each finding is split three ways: the cryptographic dependency in the code, whether it was observed to run (default: not observed), and the security risk (exploitability not assessed).

| | |
|---|---|
| cluster rpc | https://api.mainnet-beta.solana.com |
| loader | upgradeable (BPFLoaderUpgradeable) |
| upgrade authority | 9ECeczLtFZDYE3NX6G7uNw5BUGjoJAu1kFyEihA5hMaM |
| authority kind | program-derived address |
| programdata | F4F1ZdqwmT4KfCfCnXrqLp9R6Liq4vEqJcs64xVKTKeU |
| last deploy slot | 481617645 |
| elf bytes | 1393800 |
| elf sha256 | d6225acc6a7ebe5eab5b0c444565e85d122be65ea53185bc01a2147149a8050d |
| sbpf version | v3 |
| syscalls imported | none |
| syscall call sites | 149 |
| security txt | name: Ondo Global Markets Program; project_url: https://ondo.finance; contacts: email:security@ondo.finance; policy: https://immunefi.com/bug-bounty/ondofinance/information/; source_code: https://github.com/ondoprotocol/global-markets-solana; auditors: https://docs.ondo.finance/audits |
| reachability | none |
| provenance | input: deployed bytecode; rpc_method: getAccountInfo; rpc_url: https://api.mainnet-beta.solana.com; read_slot: 487311795; last_deploy_slot: 481617645; fetched_at: 2026-12-29T07:43:01Z; elf_sha256: d6225acc6a7ebe5eab5b0c444565e85d122be65ea53185bc01a2147149a8050d |
| source tree | label: https://github.com/ondoprotocol/global-markets-solana@2fd4d437d2f2; program_crate: programs/ondo-gm; linked_crates: ['programs/ondo-gm', 'programs/continuous-price-oracle']; files_read: 70; matches_deployed: True; why: the registry's build of https://github.com/ondoprotocol/global-markets-solana at 2fd4d437d2f2 has the same sha256 as the bytes read from the chain; repo: https://github.com/ondoprotocol/global-markets-solana; commit: 2fd4d437d2f2e6ae9bf45c270da69cb66344c204; verified_at: 2026-12-15 |
| scanned | 2026-12-29T07:43:01Z (qready 0.3.0) |

## HIGH: Verifies secp256k1 signatures itself through the secp256k1 (Ethereum-style) signature precompile

`QR-PRECOMPILE-SECP256K1` · threat: quantum, future · confidence: high

**Dependency — what the code contains**

- `secp256k1 program id KeccakSecp256k11111111111111111111111111111 found as four 64-bit constants in code`
- `Instructions sysvar id found as four 64-bit constants in code (instruction introspection)`

*Source: deployed bytecode of XzTT4XB8m7sLD2xi6snefSasaswsKCxx5Tifjondogm, read at slot 487311795 via getAccountInfo (2026-12-29T07:43:01Z)*

**Where to change it**

- bytecode: the precompile's program id KeccakSecp256k11111111111111111111111111111, found as four 64-bit constants in code; the code that compares an instruction's program id with it is the check to change
- source: programs/ondo-gm/src/utils/secp.rs:78 in fn verify_secp256k1_ix, called from verify_attestation <- mint_with_attestation <- mint_with_usdon (callers matched by name)
  `secp256k1_program::id(),`
  from `use solana_sdk_ids::secp256k1_program;`
- (source matches the deployed bytecode: https://github.com/ondoprotocol/global-markets-solana@2fd4d437d2f2 (program crate programs/ondo-gm))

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

- `upgrade authority: 9ECeczLtFZDYE3NX6G7uNw5BUGjoJAu1kFyEihA5hMaM (a system-owned address, as multisig vaults usually are), not on the Ed25519 curve`

*Source: deployed bytecode of XzTT4XB8m7sLD2xi6snefSasaswsKCxx5Tifjondogm, read at slot 487311795 via getAccountInfo (2026-12-29T07:43:01Z)*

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

*Source: deployed bytecode of XzTT4XB8m7sLD2xi6snefSasaswsKCxx5Tifjondogm, read at slot 487311795 via getAccountInfo (2026-12-29T07:43:01Z)*

## Not confirmed

What this scan did **not** verify:

- Live use. A call site in the bytecode is a dependency, not proof that mainnet transactions reach it. Whether real traffic exercises it needs transaction replay, which this scan does not do.
- Who controls upgrades. The upgrade authority is a program-derived address owned by 11111111111111111111111111111111; qready does not identify the people or keys that approve upgrades through it.
- Off-chain cryptography. Anything a program does off-chain (encryption, key exchange, the signer set's own keys) is not in this bytecode and is not rated here.

---
Read-only scan of deployed bytecode. A call site in the bytecode shows a dependency; it does not prove the code path is reachable. Check the evidence and the "Not confirmed" list before acting.
