# Quantum readiness report: `3TK9D8aoBFYjYZtKCjciPrVrRStsnvo7KmpcJqDavpaU`

**Verdict: QUANTUM-EXPOSED.** Its code relies on elliptic-curve cryptography a quantum computer would break; it needs its own migration plan.

Each finding is split three ways: the cryptographic dependency in the code, whether it was observed to run (default: not observed), and the security risk (exploitability not assessed).

| | |
|---|---|
| cluster rpc | https://api.mainnet-beta.solana.com |
| loader | upgradeable (BPFLoaderUpgradeable) |
| upgrade authority | 8vfidczMKnpCvL9vPWQRqiNAdPeRJUWksbirM2KzERhn |
| authority kind | ed25519 key |
| programdata | 7UnpT4Zk1kWzKszWkX58jToMXAXayUXghKvjQD67yQA5 |
| last deploy slot | 486141487 |
| elf bytes | 628560 |
| elf sha256 | 1ed5367eee1639c5c5ea5529b34507bb280bddac0328cfe9b5d9f2ba6f785655 |
| sbpf version | v3 |
| syscalls imported | none |
| syscall call sites | 57 |
| security txt | none |
| reachability | none |
| provenance | input: deployed bytecode; rpc_method: getAccountInfo; rpc_url: https://api.mainnet-beta.solana.com; read_slot: 487314009; last_deploy_slot: 486141487; fetched_at: 2026-12-29T07:43:20Z; elf_sha256: 1ed5367eee1639c5c5ea5529b34507bb280bddac0328cfe9b5d9f2ba6f785655 |
| source tree | matches_deployed: False; why: no verified build is published for this program |
| scanned | 2026-12-29T07:43:20Z (qready 0.3.0) |

## HIGH: Verifies Ed25519 signatures itself through the Ed25519 signature-verify precompile

`QR-PRECOMPILE-ED25519` · threat: quantum, future · confidence: high

**Dependency — what the code contains**

- `Ed25519 program id Ed25519SigVerify111111111111111111111111111 found as four 64-bit constants in code`
- `Instructions sysvar id found as four 64-bit constants in code (instruction introspection)`

*Source: deployed bytecode of 3TK9D8aoBFYjYZtKCjciPrVrRStsnvo7KmpcJqDavpaU, read at slot 487314009 via getAccountInfo (2026-12-29T07:43:20Z)*

**Where to change it**

- bytecode: the precompile's program id Ed25519SigVerify111111111111111111111111111, found as four 64-bit constants in code; the code that compares an instruction's program id with it is the check to change

**Runtime usage.** Not observed by this scan (a static read does not show whether or when the code runs).

**Security risk.** This program reads the transaction's instructions to accept a signature checked by the Ed25519 signature-verify precompile. Solana's own post-quantum upgrade covers wallets and validators; Anza names the exception: 'programs that check signatures themselves, such as bridges, which will need their own upgrade path'. A quantum computer that recovers the signer's private key from its public key could produce signatures this program accepts.

Exploitability: not assessed (we did not test whether this can be exploited).

**Migration path**

- Plan a second, post-quantum signature check this program can switch to: Falcon-512 verification on Solana (Anza prototype), or a hash-based scheme (Winternitz 0.2+, cheaper with the Keccak-p1600 syscall). Keep the signer set's key rotation upgradeable.
- [Anza: Solana's post-quantum path (PQ Key Registry, Falcon-512, March 2027 target)](https://www.anza.xyz/blog/solanas-post-quantum-path-in-the-ai-era)
- [SIMD-0579: Keccak-p1600 syscall (cheaper hash-based signatures)](https://github.com/solana-foundation/solana-improvement-documents/blob/main/proposals/0579-keccak-p1600-syscall.md)

**What to consider for the migration**

1. What changes is the instruction-introspection check shown below, which requires a signature-precompile instruction (Ed25519) earlier in the transaction, and whoever produces those signatures (your backend, a relayer, an outside signer set or the user's wallet).
2. Solana's planned upgrade covers wallets and validators; Anza names programs that check signatures themselves as needing their own path. Solana has no post-quantum signature precompile yet, so plan an in-program verifier or a future syscall, behind a version flag so both schemes verify during the switch.
3. Plan for size: a Falcon-512 signature is 666 bytes and its public key 897 bytes, against 65 and 64 for secp256k1 (64 and 32 for Ed25519). A few such signatures do not fit one 1,232-byte transaction, so plan a buffer account (post the signatures first, verify after) and larger signer-set accounts.

## MEDIUM: Upgrade authority is a single Ed25519 key

`QR-UPGRADE-KEY` · threat: quantum, future · confidence: high

**Dependency — what the code contains**

- `upgrade authority: 8vfidczMKnpCvL9vPWQRqiNAdPeRJUWksbirM2KzERhn (on the Ed25519 curve, so a normal keypair)`
- `loader: upgradeable (BPFLoaderUpgradeable)`

*Source: deployed bytecode of 3TK9D8aoBFYjYZtKCjciPrVrRStsnvo7KmpcJqDavpaU, read at slot 487314009 via getAccountInfo (2026-12-29T07:43:20Z)*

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

*Source: deployed bytecode of 3TK9D8aoBFYjYZtKCjciPrVrRStsnvo7KmpcJqDavpaU, read at slot 487314009 via getAccountInfo (2026-12-29T07:43:20Z)*

## Not confirmed

What this scan did **not** verify:

- Live use. A call site in the bytecode is a dependency, not proof that mainnet transactions reach it. Whether real traffic exercises it needs transaction replay, which this scan does not do.
- Off-chain cryptography. Anything a program does off-chain (encryption, key exchange, the signer set's own keys) is not in this bytecode and is not rated here.

---
Read-only scan of deployed bytecode. A call site in the bytecode shows a dependency; it does not prove the code path is reachable. Check the evidence and the "Not confirmed" list before acting.
