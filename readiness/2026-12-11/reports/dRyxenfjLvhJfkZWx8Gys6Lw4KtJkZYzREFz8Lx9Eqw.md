# Quantum readiness report: `dRyxenfjLvhJfkZWx8Gys6Lw4KtJkZYzREFz8Lx9Eqw`

**Verdict: NEEDS A PLAN.** No breakable cryptography found in the code, but a quantum-breakable key controls upgrades.

| | |
|---|---|
| cluster rpc | https://api.mainnet-beta.solana.com |
| loader | upgradeable (BPFLoaderUpgradeable) |
| upgrade authority | 31bXo3W4DxNa6TZ1uMdi8YidCDW1Q1qewXaPJr7KerUU |
| authority kind | ed25519 key |
| programdata | 7DxvJTPVNGKtPShmSesaJq2fMyfhvr1C5EwH9doYGmkr |
| last deploy slot | 479474800 |
| elf bytes | 32768 |
| elf sha256 | 79767a09cc33eaf3601e86264dfa8ac3c1a8a53c26d5794a7a22f34075a0d760 |
| sbpf version | v0 (legacy) |
| syscalls imported | `sol_invoke_signed_c`, `sol_set_return_data` |
| syscall call sites | 3 |
| security txt | none |
| scanned | 2026-12-11T10:48:15Z (qready 0.1.0) |

## MEDIUM: Upgrade authority is a single Ed25519 key

`QR-UPGRADE-KEY` · threat: quantum, future · confidence: high

**Evidence**

- `upgrade authority: 31bXo3W4DxNa6TZ1uMdi8YidCDW1Q1qewXaPJr7KerUU (on the Ed25519 curve, so a normal keypair)`
- `loader: upgradeable (BPFLoaderUpgradeable)`

**Why it matters.** Whoever controls this one key can replace the program's code. Its public key is on-chain, so once a quantum computer can derive Ed25519 private keys, this key is the program's single point of failure.

**Migration path**

- Move the authority to a multisig, and register a post-quantum backup key for it when Solana's PQ Key Registry goes live (target 2027-03-31). Make the program immutable once no more upgrades are planned.
- [Anza: Solana's post-quantum path (PQ Key Registry, Falcon-512, March 2027 target)](https://www.anza.xyz/blog/solanas-post-quantum-path-in-the-ai-era)

---
Read-only scan of deployed bytecode and/or source. A call site in the bytecode shows a dependency; it does not prove the code path is reachable. Check the evidence before acting.
