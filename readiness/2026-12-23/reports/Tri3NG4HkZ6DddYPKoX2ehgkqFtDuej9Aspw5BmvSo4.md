# Quantum readiness report: `Tri3NG4HkZ6DddYPKoX2ehgkqFtDuej9Aspw5BmvSo4`

**Verdict: NEEDS A PLAN.** No breakable cryptography found in the code, but a quantum-breakable key controls upgrades.

| | |
|---|---|
| cluster rpc | https://api.mainnet-beta.solana.com |
| loader | upgradeable (BPFLoaderUpgradeable) |
| upgrade authority | thxNtkTCcsZY45eA4R67wkJBEgLi5ERCPm93fZRxY4B |
| authority kind | ed25519 key |
| programdata | 45i3gh5ey3JmXMZEnNCX4KKcivjNkTauVFrHcS3zSiCb |
| last deploy slot | 473908515 |
| elf bytes | 107496 |
| elf sha256 | 0863b4523f3fed6f7e492f0992a8f49670f0f33a1316e8a749777c1abf464a13 |
| sbpf version | v0 (legacy) |
| syscalls imported | `sol_curve_validate_point`, `sol_get_sysvar`, `sol_invoke_signed_c`, `sol_memcpy_`, `sol_panic_`, `sol_sha256` |
| syscall call sites | 21 |
| security txt | none |
| reachability | 0x908: direct; 0xa70: direct |
| scanned | 2026-12-23T10:30:59Z (qready 0.1.0) |

## MEDIUM: Upgrade authority is a single Ed25519 key

`QR-UPGRADE-KEY` · threat: quantum, future · confidence: high

**Evidence**

- `upgrade authority: thxNtkTCcsZY45eA4R67wkJBEgLi5ERCPm93fZRxY4B (on the Ed25519 curve, so a normal keypair)`
- `loader: upgradeable (BPFLoaderUpgradeable)`

**Why it matters.** Whoever controls this one key can replace the program's code. Its public key is on-chain, so once a quantum computer can derive Ed25519 private keys, this key is the program's single point of failure.

**Migration path**

- Move the authority to a multisig, and register a post-quantum backup key for it when Solana's PQ Key Registry goes live (target 2027-03-31). Make the program immutable once no more upgrades are planned.
- [Anza: Solana's post-quantum path (PQ Key Registry, Falcon-512, March 2027 target)](https://www.anza.xyz/blog/solanas-post-quantum-path-in-the-ai-era)

## INFO: Only validates Curve25519 points (no curve arithmetic)

`QR-CURVE-CHECK` · threat: not affected · confidence: high

**Evidence**

- `sol_curve_validate_point call at file offset 0x908 (relocation) — reached from the program's entrypoint (a path of direct calls exists)`
- `sol_curve_validate_point call at file offset 0xa70 (relocation) — reached from the program's entrypoint (a path of direct calls exists)`
- `curves resolved from the call arguments: Curve25519 Edwards`

**Why it matters.** sol_curve_validate_point only tells whether 32 bytes are a valid curve point, which programs often use to tell a wallet key from a program-derived address. No signature, secret or proof rests on this call, so a quantum computer gains nothing from it.

**Migration path**


## OK: Hash syscalls: sol_sha256

`QR-HASHES` · threat: not affected · confidence: high

**Evidence**

- `sol_sha256 used`

---
Read-only scan of deployed bytecode and/or source. A call site in the bytecode shows a dependency; it does not prove the code path is reachable. Check the evidence before acting.
