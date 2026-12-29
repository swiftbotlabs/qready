# Quantum readiness report: `ed25519X8gRBz9c7nyELiDri7uNGYUdAVjQTAC1VijG`

**Verdict: QUANTUM-EXPOSED.** Its code relies on elliptic-curve cryptography a quantum computer would break; it needs its own migration plan.

Each finding is split three ways: the cryptographic dependency in the code, whether it was observed to run (default: not observed), and the security risk (exploitability not assessed).

| | |
|---|---|
| cluster rpc | https://api.mainnet-beta.solana.com |
| loader | upgradeable (BPFLoaderUpgradeable) |
| upgrade authority | EPbSKYg6mqSbN9Q64fG2pdny8TJBuJRk86Zk9FuPeCWk |
| authority kind | program-derived address |
| programdata | BXzm1DMrgi7YXSEvcYNZC85kJNF3AJw4TVbJYSHqpz68 |
| last deploy slot | 485399439 |
| elf bytes | 10376 |
| elf sha256 | 3c7051b723ab365484cc50efaeeb6bf4bdbe60cf4aa17fee47e3331c3060467e |
| sbpf version | v3 |
| syscalls imported | none |
| syscall call sites | 3 |
| security txt | none |
| reachability | 0x1f48: direct |
| provenance | input: deployed bytecode; rpc_method: getAccountInfo; rpc_url: https://api.mainnet-beta.solana.com; read_slot: 487312990; last_deploy_slot: 485399439; fetched_at: 2026-12-29T07:43:09Z; elf_sha256: 3c7051b723ab365484cc50efaeeb6bf4bdbe60cf4aa17fee47e3331c3060467e |
| source tree | label: https://github.com/blueshift-gg/vector-ed25519@11d3c4c811ea; program_crate: program; linked_crates: ['program', 'sdk']; files_read: 2; matches_deployed: True; why: the registry's build of https://github.com/blueshift-gg/vector-ed25519 at 11d3c4c811ea has the same sha256 as the bytes read from the chain; repo: https://github.com/blueshift-gg/vector-ed25519; commit: 11d3c4c811eae91834e55c28c803fd7b7eba5311; verified_at: 2026-12-24 |
| scanned | 2026-12-29T07:43:09Z (qready 0.3.0) |

## MEDIUM: Elliptic-curve arithmetic on Curve25519 Edwards

`QR-CURVE-OPS` · threat: quantum, future · confidence: high

**Dependency — what the code contains**

- `sol_curve_multiscalar_mul call at file offset 0x1f48 (static hash) — reached from the program's entrypoint (a path of direct calls exists); every path passes 4 fixed-value comparison(s), which this scan does not identify`
- `curves resolved from the call arguments: Curve25519 Edwards`

*Source: deployed bytecode of ed25519X8gRBz9c7nyELiDri7uNGYUdAVjQTAC1VijG, read at slot 487312990 via getAccountInfo (2026-12-29T07:43:09Z)*

**Where to change it**

- bytecode: sol_curve_multiscalar_mul call at file offset 0x1f48, inside the function at 0x4d0, 1 call(s) below the entrypoint
- dependency: program/Cargo.toml:13 declares brine-ed25519 1.0.0 (Cargo.lock)
- (source matches the deployed bytecode: https://github.com/blueshift-gg/vector-ed25519@11d3c4c811ea (program crate program))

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

## INFO: Upgrade authority is a program-derived address (multisig or governance)

`QR-UPGRADE-PDA` · threat: quantum, future · confidence: high

**Dependency — what the code contains**

- `upgrade authority: EPbSKYg6mqSbN9Q64fG2pdny8TJBuJRk86Zk9FuPeCWk (a system-owned address, as multisig vaults usually are), not on the Ed25519 curve`

*Source: deployed bytecode of ed25519X8gRBz9c7nyELiDri7uNGYUdAVjQTAC1VijG, read at slot 487312990 via getAccountInfo (2026-12-29T07:43:09Z)*

**Runtime usage.** Not observed by this scan (a static read does not show whether or when the code runs).

**Security risk.** A program controls upgrades, which is better than a single key. The members who approve upgrades still sign with Ed25519 keys, so the governing program's own post-quantum plan matters.

Exploitability: not assessed (we did not test whether this can be exploited).

**Migration path**

- Check the multisig or governance program's post-quantum plan (post-quantum voting, backup keys for members).
- [Anza: Solana's post-quantum path (PQ Key Registry, Falcon-512, March 2027 target)](https://www.anza.xyz/blog/solanas-post-quantum-path-in-the-ai-era)

**What to consider for the migration**

1. Ask the team behind the multisig or governance program what its plan is for its members' Ed25519 keys; your upgrades are only as safe as theirs.

## OK: Hash syscalls: sol_sha512

`QR-HASHES` · threat: not affected · confidence: high

**Dependency — what the code contains**

- `sol_sha512 used`

*Source: deployed bytecode of ed25519X8gRBz9c7nyELiDri7uNGYUdAVjQTAC1VijG, read at slot 487312990 via getAccountInfo (2026-12-29T07:43:09Z)*

## Not confirmed

What this scan did **not** verify:

- Live use. A call site in the bytecode is a dependency, not proof that mainnet transactions reach it. Whether real traffic exercises it needs transaction replay, which this scan does not do.
- Reachability is a call-graph result. "Reached from the entrypoint" means a path exists in the code, not that mainnet transactions take that path.
- Who controls upgrades. The upgrade authority is a program-derived address owned by 11111111111111111111111111111111; qready does not identify the people or keys that approve upgrades through it.
- Off-chain cryptography. Anything a program does off-chain (encryption, key exchange, the signer set's own keys) is not in this bytecode and is not rated here.

---
Read-only scan of deployed bytecode. A call site in the bytecode shows a dependency; it does not prove the code path is reachable. Check the evidence and the "Not confirmed" list before acting.
