# Quantum readiness report: `9a7wJZRYKtpbe6ThyncvgmjEhiGSt3wdYCpTwjqGxUD`

**Verdict: NEEDS A PLAN.** No breakable cryptography found in the code, but a quantum-breakable key controls upgrades.

| | |
|---|---|
| cluster rpc | https://api.mainnet-beta.solana.com |
| loader | upgradeable (BPFLoaderUpgradeable) |
| upgrade authority | 8jCejCqGBWe5ovgcvzqpu3BN2Dw18uTqo1mhciwEVWxa |
| authority kind | ed25519 key |
| programdata | GygN8X5peSnLojWbQAqCPMQw5nZ1q8mmEkwFt91igeT |
| last deploy slot | 480903244 |
| elf bytes | 68712 |
| elf sha256 | 967ecfc31914f3a926fe7710cb346c85b40f9c5d6cb8c12ebc75d147320a08a4 |
| sbpf version | v3 |
| syscalls imported | none |
| syscall call sites | 17 |
| security txt | none |
| reachability | none |
| scanned | 2026-12-23T10:31:49Z (qready 0.1.0) |

## MEDIUM: Upgrade authority is a single Ed25519 key

`QR-UPGRADE-KEY` · threat: quantum, future · confidence: high

**Evidence**

- `upgrade authority: 8jCejCqGBWe5ovgcvzqpu3BN2Dw18uTqo1mhciwEVWxa (on the Ed25519 curve, so a normal keypair)`
- `loader: upgradeable (BPFLoaderUpgradeable)`

**Why it matters.** Whoever controls this one key can replace the program's code. Its public key is on-chain, so once a quantum computer can derive Ed25519 private keys, this key is the program's single point of failure.

**Migration path**

- Move the authority to a multisig, and register a post-quantum backup key for it when Solana's PQ Key Registry goes live (target 2027-03-31). Make the program immutable once no more upgrades are planned.
- [Anza: Solana's post-quantum path (PQ Key Registry, Falcon-512, March 2027 target)](https://www.anza.xyz/blog/solanas-post-quantum-path-in-the-ai-era)

---
Read-only scan of deployed bytecode and/or source. A call site in the bytecode shows a dependency; it does not prove the code path is reachable. Check the evidence before acting.
