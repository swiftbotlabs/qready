# Quantum readiness report: `BiSoNHVpsVZW2F7rx2eQ59yQwKxzU5NvBcmKshCSUypi`

**Verdict: QUANTUM-EXPOSED.** Its code relies on elliptic-curve cryptography a quantum computer would break; it needs its own migration plan.

| | |
|---|---|
| cluster rpc | https://api.mainnet-beta.solana.com |
| loader | upgradeable (BPFLoaderUpgradeable) |
| upgrade authority | 6dDjBZdpafRKe7WuVHYTF1HphW1BWiKqioMD5eBGYipS |
| authority kind | ed25519 key |
| programdata | 42snJ7ip4zKKsip3EtaMoBo8wzoRsQJSzgUSFXAVJFfG |
| last deploy slot | 482747560 |
| elf bytes | 233776 |
| elf sha256 | fdb23d36add5aad552eb343173d2745ae61551a79bfe7f54a417c34b9b2050d5 |
| sbpf version | v3 |
| syscalls imported | none |
| syscall call sites | 61 |
| security txt | none |
| reachability | 0x10c90: direct |
| scanned | 2026-12-23T10:30:58Z (qready 0.1.0) |

## HIGH: Recovers secp256k1 (Ethereum-style) signers with sol_secp256k1_recover

`QR-SECP256K1-RECOVER` · threat: quantum, future · confidence: high

**Evidence**

- `sol_secp256k1_recover call at file offset 0x10c90 (static hash) — reached from the program's entrypoint (a path of direct calls exists); only after an instruction match (4 guard(s))`

**Why it matters.** ECDSA over secp256k1 is broken by Shor's algorithm. Programs use this to verify signatures from Ethereum keys, bridge guardians or oracles. The evidence line says whether this call site is reachable from the program's entrypoint.

**Migration path**

- The signer set must move to a post-quantum scheme off-chain as well; on Solana, verify Falcon-512 or a hash-based signature instead. Coordinate with the bridge or oracle that signs these messages.
- [Anza: Solana's post-quantum path (PQ Key Registry, Falcon-512, March 2027 target)](https://www.anza.xyz/blog/solanas-post-quantum-path-in-the-ai-era)

## MEDIUM: Upgrade authority is a single Ed25519 key

`QR-UPGRADE-KEY` · threat: quantum, future · confidence: high

**Evidence**

- `upgrade authority: 6dDjBZdpafRKe7WuVHYTF1HphW1BWiKqioMD5eBGYipS (on the Ed25519 curve, so a normal keypair)`
- `loader: upgradeable (BPFLoaderUpgradeable)`

**Why it matters.** Whoever controls this one key can replace the program's code. Its public key is on-chain, so once a quantum computer can derive Ed25519 private keys, this key is the program's single point of failure.

**Migration path**

- Move the authority to a multisig, and register a post-quantum backup key for it when Solana's PQ Key Registry goes live (target 2027-03-31). Make the program immutable once no more upgrades are planned.
- [Anza: Solana's post-quantum path (PQ Key Registry, Falcon-512, March 2027 target)](https://www.anza.xyz/blog/solanas-post-quantum-path-in-the-ai-era)

## INFO: Reads other instructions in the transaction (instruction introspection)

`QR-INTROSPECTION` · threat: quantum, future · confidence: low

**Evidence**

- `Instructions sysvar id found as four 64-bit constants in code`

**Why it matters.** Introspection is how Solana programs usually check a signature-verify precompile or a native proof program in the same transaction. No precompile id was found in the bytecode, so this may be harmless (for example flash-loan or CPI guards). Review what it checks.

**Migration path**

- Review which instructions are inspected; if a signature or proof program is checked, list its scheme in your migration plan.

## OK: Hash syscalls: sol_keccak256, sol_sha256

`QR-HASHES` · threat: not affected · confidence: high

**Evidence**

- `sol_keccak256 used`
- `sol_sha256 used`

---
Read-only scan of deployed bytecode and/or source. A call site in the bytecode shows a dependency; it does not prove the code path is reachable. Check the evidence before acting.
