# Quantum readiness report: `DiabLokxisGR8P4Qqp2QL6PmBhhVsdzPstCE4WoLxc5z`

**Verdict: NEEDS A PLAN.** No breakable cryptography found in the code, but a quantum-breakable key controls upgrades.

| | |
|---|---|
| cluster rpc | https://api.mainnet-beta.solana.com |
| loader | upgradeable (BPFLoaderUpgradeable) |
| upgrade authority | Dm6bT5L4MeaEerrdPwwfGF3cACBCrsc3QvnEvKsDtgTh |
| authority kind | ed25519 key |
| programdata | 8ZGeaHYyoKj8EpzgNr9c2MEUWZtNgt6iG4JYkoi9NN7a |
| last deploy slot | 482138887 |
| elf bytes | 766544 |
| elf sha256 | f109f45734363baaaaf6ff55ff058badb2fe0446a74b4ca5ac8571ce8e7f1247 |
| sbpf version | v3 |
| syscalls imported | none |
| syscall call sites | 15 |
| security txt | none |
| reachability | none |
| scanned | 2026-12-23T10:31:02Z (qready 0.1.0) |

## MEDIUM: Upgrade authority is a single Ed25519 key

`QR-UPGRADE-KEY` · threat: quantum, future · confidence: high

**Evidence**

- `upgrade authority: Dm6bT5L4MeaEerrdPwwfGF3cACBCrsc3QvnEvKsDtgTh (on the Ed25519 curve, so a normal keypair)`
- `loader: upgradeable (BPFLoaderUpgradeable)`

**Why it matters.** Whoever controls this one key can replace the program's code. Its public key is on-chain, so once a quantum computer can derive Ed25519 private keys, this key is the program's single point of failure.

**Migration path**

- Move the authority to a multisig, and register a post-quantum backup key for it when Solana's PQ Key Registry goes live (target 2027-03-31). Make the program immutable once no more upgrades are planned.
- [Anza: Solana's post-quantum path (PQ Key Registry, Falcon-512, March 2027 target)](https://www.anza.xyz/blog/solanas-post-quantum-path-in-the-ai-era)

---
Read-only scan of deployed bytecode and/or source. A call site in the bytecode shows a dependency; it does not prove the code path is reachable. Check the evidence before acting.
