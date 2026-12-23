# Quantum readiness report: `7JwTi9ambvCTYwZbNQEZA8hzpG3ymPWRZpAxgKPJ94ZG`

**Verdict: NEEDS A PLAN.** No breakable cryptography found in the code, but a quantum-breakable key controls upgrades.

| | |
|---|---|
| cluster rpc | https://api.mainnet-beta.solana.com |
| loader | upgradeable (BPFLoaderUpgradeable) |
| upgrade authority | 3ntEpydDjraXrnwWTCJM7DvfBvtYUMc7q1oHADMCoFuK |
| authority kind | ed25519 key |
| programdata | 61uG9jTRBdHfkFmW6Xk4Xwn7W7WsjvJwAcMyep1rcbdY |
| last deploy slot | 479978369 |
| elf bytes | 88744 |
| elf sha256 | e54670dc622dab47b7e40914201058b8b045815c51abd08256ef6a044eaa5c7a |
| sbpf version | v3 |
| syscalls imported | none |
| syscall call sites | 15 |
| security txt | none |
| reachability | none |
| scanned | 2026-12-23T10:31:38Z (qready 0.1.0) |

## MEDIUM: Upgrade authority is a single Ed25519 key

`QR-UPGRADE-KEY` · threat: quantum, future · confidence: high

**Evidence**

- `upgrade authority: 3ntEpydDjraXrnwWTCJM7DvfBvtYUMc7q1oHADMCoFuK (on the Ed25519 curve, so a normal keypair)`
- `loader: upgradeable (BPFLoaderUpgradeable)`

**Why it matters.** Whoever controls this one key can replace the program's code. Its public key is on-chain, so once a quantum computer can derive Ed25519 private keys, this key is the program's single point of failure.

**Migration path**

- Move the authority to a multisig, and register a post-quantum backup key for it when Solana's PQ Key Registry goes live (target 2027-03-31). Make the program immutable once no more upgrades are planned.
- [Anza: Solana's post-quantum path (PQ Key Registry, Falcon-512, March 2027 target)](https://www.anza.xyz/blog/solanas-post-quantum-path-in-the-ai-era)

---
Read-only scan of deployed bytecode and/or source. A call site in the bytecode shows a dependency; it does not prove the code path is reachable. Check the evidence before acting.
