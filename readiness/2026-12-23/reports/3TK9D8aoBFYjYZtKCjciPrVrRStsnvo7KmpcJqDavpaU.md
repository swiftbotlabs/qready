# Quantum readiness report: `3TK9D8aoBFYjYZtKCjciPrVrRStsnvo7KmpcJqDavpaU`

**Verdict: QUANTUM-EXPOSED.** Its code relies on elliptic-curve cryptography a quantum computer would break; it needs its own migration plan.

| | |
|---|---|
| cluster rpc | https://api.mainnet-beta.solana.com |
| loader | upgradeable (BPFLoaderUpgradeable) |
| upgrade authority | 8vfidczMKnpCvL9vPWQRqiNAdPeRJUWksbirM2KzERhn |
| authority kind | ed25519 key |
| programdata | 7UnpT4Zk1kWzKszWkX58jToMXAXayUXghKvjQD67yQA5 |
| last deploy slot | 484920315 |
| elf bytes | 620224 |
| elf sha256 | 05c2be0dda5d787627f46a001273107d7b696a4290ca605ccb535ea31d9d18ee |
| sbpf version | v3 |
| syscalls imported | none |
| syscall call sites | 57 |
| security txt | none |
| reachability | none |
| scanned | 2026-12-23T10:31:51Z (qready 0.1.0) |

## HIGH: Verifies Ed25519 signatures itself through the Ed25519 signature-verify precompile

`QR-PRECOMPILE-ED25519` · threat: quantum, future · confidence: high

**Evidence**

- `Ed25519 program id Ed25519SigVerify111111111111111111111111111 found as four 64-bit constants in code`
- `Instructions sysvar id found as four 64-bit constants in code (instruction introspection)`

**Why it matters.** This program reads the transaction's instructions to accept a signature checked by the Ed25519 signature-verify precompile. Solana's own post-quantum upgrade covers wallets and validators; Anza names the exception: 'programs that check signatures themselves, such as bridges, which will need their own upgrade path'. A quantum computer that recovers the signer's private key from its public key could produce signatures this program accepts.

**Migration path**

- Plan a second, post-quantum signature check this program can switch to: Falcon-512 verification on Solana (Anza prototype), or a hash-based scheme (Winternitz 0.2+, cheaper with the Keccak-p1600 syscall). Keep the signer set's key rotation upgradeable.
- [Anza: Solana's post-quantum path (PQ Key Registry, Falcon-512, March 2027 target)](https://www.anza.xyz/blog/solanas-post-quantum-path-in-the-ai-era)
- [SIMD-0579: Keccak-p1600 syscall (cheaper hash-based signatures)](https://github.com/solana-foundation/solana-improvement-documents/blob/main/proposals/0579-keccak-p1600-syscall.md)

## MEDIUM: Upgrade authority is a single Ed25519 key

`QR-UPGRADE-KEY` · threat: quantum, future · confidence: high

**Evidence**

- `upgrade authority: 8vfidczMKnpCvL9vPWQRqiNAdPeRJUWksbirM2KzERhn (on the Ed25519 curve, so a normal keypair)`
- `loader: upgradeable (BPFLoaderUpgradeable)`

**Why it matters.** Whoever controls this one key can replace the program's code. Its public key is on-chain, so once a quantum computer can derive Ed25519 private keys, this key is the program's single point of failure.

**Migration path**

- Move the authority to a multisig, and register a post-quantum backup key for it when Solana's PQ Key Registry goes live (target 2027-03-31). Make the program immutable once no more upgrades are planned.
- [Anza: Solana's post-quantum path (PQ Key Registry, Falcon-512, March 2027 target)](https://www.anza.xyz/blog/solanas-post-quantum-path-in-the-ai-era)

## OK: Hash syscalls: sol_sha256

`QR-HASHES` · threat: not affected · confidence: high

**Evidence**

- `sol_sha256 used`

---
Read-only scan of deployed bytecode and/or source. A call site in the bytecode shows a dependency; it does not prove the code path is reachable. Check the evidence before acting.
