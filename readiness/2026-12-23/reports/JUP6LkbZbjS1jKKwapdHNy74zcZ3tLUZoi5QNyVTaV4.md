# Quantum readiness report: `JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4`

**Verdict: QUANTUM-EXPOSED.** Its code relies on elliptic-curve cryptography a quantum computer would break; it needs its own migration plan.

| | |
|---|---|
| cluster rpc | https://api.mainnet-beta.solana.com |
| loader | upgradeable (BPFLoaderUpgradeable) |
| upgrade authority | CvQZZ23qYDWF2RUpxYJ8y9K4skmuvYEEjH7fK58jtipQ |
| authority kind | program-derived address |
| programdata | 4Ec7ZxZS6Sbdg5UGSLHbAnM7GQHp2eFd4KYWRexAipQT |
| last deploy slot | 484256245 |
| elf bytes | 2189792 |
| elf sha256 | 167d078a49f20942f044a6113bd15cafe564a6ec3a677b1dc0762eee7b483e21 |
| sbpf version | v3 |
| syscalls imported | none |
| syscall call sites | 361 |
| security txt | none |
| reachability | 0xb5210: direct |
| scanned | 2026-12-23T10:31:05Z (qready 0.1.0) |

## HIGH: Recovers secp256k1 (Ethereum-style) signers with sol_secp256k1_recover

`QR-SECP256K1-RECOVER` · threat: quantum, future · confidence: high

**Evidence**

- `sol_secp256k1_recover call at file offset 0xb5210 (static hash) — reached from the program's entrypoint (a path of direct calls exists); only after an instruction match (4 guard(s))`

**Why it matters.** ECDSA over secp256k1 is broken by Shor's algorithm. Programs use this to verify signatures from Ethereum keys, bridge guardians or oracles. The evidence line says whether this call site is reachable from the program's entrypoint.

**Migration path**

- The signer set must move to a post-quantum scheme off-chain as well; on Solana, verify Falcon-512 or a hash-based signature instead. Coordinate with the bridge or oracle that signs these messages.
- [Anza: Solana's post-quantum path (PQ Key Registry, Falcon-512, March 2027 target)](https://www.anza.xyz/blog/solanas-post-quantum-path-in-the-ai-era)

## INFO: Upgrade authority is a program-derived address (multisig or governance)

`QR-UPGRADE-PDA` · threat: quantum, future · confidence: high

**Evidence**

- `upgrade authority: CvQZZ23qYDWF2RUpxYJ8y9K4skmuvYEEjH7fK58jtipQ (a system-owned address, as multisig vaults usually are), not on the Ed25519 curve`

**Why it matters.** A program controls upgrades, which is better than a single key. The members who approve upgrades still sign with Ed25519 keys, so the governing program's own post-quantum plan matters.

**Migration path**

- Check the multisig or governance program's post-quantum plan (post-quantum voting, backup keys for members).
- [Anza: Solana's post-quantum path (PQ Key Registry, Falcon-512, March 2027 target)](https://www.anza.xyz/blog/solanas-post-quantum-path-in-the-ai-era)

## OK: Hash syscalls: sol_keccak256, sol_sha256

`QR-HASHES` · threat: not affected · confidence: high

**Evidence**

- `sol_keccak256 used`
- `sol_sha256 used`

---
Read-only scan of deployed bytecode and/or source. A call site in the bytecode shows a dependency; it does not prove the code path is reachable. Check the evidence before acting.
