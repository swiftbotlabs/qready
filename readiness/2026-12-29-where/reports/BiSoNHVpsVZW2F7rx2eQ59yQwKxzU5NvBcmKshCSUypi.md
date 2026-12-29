# Quantum readiness report: `BiSoNHVpsVZW2F7rx2eQ59yQwKxzU5NvBcmKshCSUypi`

**Verdict: QUANTUM-EXPOSED.** Its code relies on elliptic-curve cryptography a quantum computer would break; it needs its own migration plan.

Each finding is split three ways: the cryptographic dependency in the code, whether it was observed to run (default: not observed), and the security risk (exploitability not assessed).

| | |
|---|---|
| cluster rpc | https://api.mainnet-beta.solana.com |
| loader | upgradeable (BPFLoaderUpgradeable) |
| upgrade authority | 6dDjBZdpafRKe7WuVHYTF1HphW1BWiKqioMD5eBGYipS |
| authority kind | ed25519 key |
| programdata | 42snJ7ip4zKKsip3EtaMoBo8wzoRsQJSzgUSFXAVJFfG |
| last deploy slot | 485054998 |
| elf bytes | 233840 |
| elf sha256 | 7862082622cc4f65afe45a71b1a0ff7d40dcb9dd7b5757e25e00a7fdb2247539 |
| sbpf version | v3 |
| syscalls imported | none |
| syscall call sites | 61 |
| security txt | none |
| reachability | 0x10cd0: direct |
| provenance | input: deployed bytecode; rpc_method: getAccountInfo; rpc_url: https://api.mainnet-beta.solana.com; read_slot: 487313973; last_deploy_slot: 485054998; fetched_at: 2026-12-29T07:43:14Z; elf_sha256: 7862082622cc4f65afe45a71b1a0ff7d40dcb9dd7b5757e25e00a7fdb2247539 |
| source tree | matches_deployed: False; why: no verified build is published for this program |
| scanned | 2026-12-29T07:43:14Z (qready 0.3.0) |

## HIGH: Recovers secp256k1 (Ethereum-style) signers with sol_secp256k1_recover

`QR-SECP256K1-RECOVER` · threat: quantum, future · confidence: high

**Dependency — what the code contains**

- `sol_secp256k1_recover call at file offset 0x10cd0 (static hash) — reached from the program's entrypoint (a path of direct calls exists); the program checks its own id on the way, which is not specific to this call`

*Source: deployed bytecode of BiSoNHVpsVZW2F7rx2eQ59yQwKxzU5NvBcmKshCSUypi, read at slot 487313973 via getAccountInfo (2026-12-29T07:43:14Z)*

**Where to change it**

- bytecode: sol_secp256k1_recover call at file offset 0x10cd0, inside the function at 0x20e0, 1 call(s) below the entrypoint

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

- `upgrade authority: 6dDjBZdpafRKe7WuVHYTF1HphW1BWiKqioMD5eBGYipS (on the Ed25519 curve, so a normal keypair)`
- `loader: upgradeable (BPFLoaderUpgradeable)`

*Source: deployed bytecode of BiSoNHVpsVZW2F7rx2eQ59yQwKxzU5NvBcmKshCSUypi, read at slot 487313973 via getAccountInfo (2026-12-29T07:43:14Z)*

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

## INFO: Reads other instructions in the transaction (instruction introspection)

`QR-INTROSPECTION` · threat: quantum, future · confidence: low

**Dependency — what the code contains**

- `Instructions sysvar id found as four 64-bit constants in code`

*Source: deployed bytecode of BiSoNHVpsVZW2F7rx2eQ59yQwKxzU5NvBcmKshCSUypi, read at slot 487313973 via getAccountInfo (2026-12-29T07:43:14Z)*

**Runtime usage.** Not observed by this scan (a static read does not show whether or when the code runs).

**Security risk.** Introspection is how Solana programs usually check a signature-verify precompile or a native proof program in the same transaction. No precompile id was found in the bytecode, so this may be harmless (for example flash-loan or CPI guards). Review what it checks.

Exploitability: not assessed (we did not test whether this can be exploited).

**Migration path**

- Review which instructions are inspected; if a signature or proof program is checked, list its scheme in your migration plan.

## OK: Hash syscalls: sol_keccak256, sol_sha256

`QR-HASHES` · threat: not affected · confidence: high

**Dependency — what the code contains**

- `sol_keccak256 used`
- `sol_sha256 used`

*Source: deployed bytecode of BiSoNHVpsVZW2F7rx2eQ59yQwKxzU5NvBcmKshCSUypi, read at slot 487313973 via getAccountInfo (2026-12-29T07:43:14Z)*

## Not confirmed

What this scan did **not** verify:

- Live use. A call site in the bytecode is a dependency, not proof that mainnet transactions reach it. Whether real traffic exercises it needs transaction replay, which this scan does not do.
- Reachability is a call-graph result. "Reached from the entrypoint" means a path exists in the code, not that mainnet transactions take that path.
- Off-chain cryptography. Anything a program does off-chain (encryption, key exchange, the signer set's own keys) is not in this bytecode and is not rated here.

---
Read-only scan of deployed bytecode. A call site in the bytecode shows a dependency; it does not prove the code path is reachable. Check the evidence and the "Not confirmed" list before acting.
