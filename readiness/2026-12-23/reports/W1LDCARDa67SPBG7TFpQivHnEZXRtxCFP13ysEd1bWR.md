# Quantum readiness report: `W1LDCARDa67SPBG7TFpQivHnEZXRtxCFP13ysEd1bWR`

**Verdict: NEEDS A PLAN.** No breakable cryptography found in the code, but a quantum-breakable key controls upgrades.

| | |
|---|---|
| cluster rpc | https://api.mainnet-beta.solana.com |
| loader | upgradeable (BPFLoaderUpgradeable) |
| upgrade authority | UPgd1zNpfgYRRcudZyubhKPrrYKL7vKRmw25SR6qto5 |
| authority kind | ed25519 key |
| programdata | ZPohBgEg9SHDM41zeaehnY64efUzDFfpNG7KV57EDis |
| last deploy slot | 478776837 |
| elf bytes | 3469 |
| elf sha256 | 8530aa5ec8453c1cf86523441953b5b155d788e08313ab8f6b00195cc76c253b |
| sbpf version | v0 (legacy) |
| syscalls imported | `sol_log_` |
| syscall call sites | 2 |
| security txt | none |
| reachability | none |
| scanned | 2026-12-23T10:31:09Z (qready 0.1.0) |

## MEDIUM: Upgrade authority is a single Ed25519 key

`QR-UPGRADE-KEY` · threat: quantum, future · confidence: high

**Evidence**

- `upgrade authority: UPgd1zNpfgYRRcudZyubhKPrrYKL7vKRmw25SR6qto5 (on the Ed25519 curve, so a normal keypair)`
- `loader: upgradeable (BPFLoaderUpgradeable)`

**Why it matters.** Whoever controls this one key can replace the program's code. Its public key is on-chain, so once a quantum computer can derive Ed25519 private keys, this key is the program's single point of failure.

**Migration path**

- Move the authority to a multisig, and register a post-quantum backup key for it when Solana's PQ Key Registry goes live (target 2027-03-31). Make the program immutable once no more upgrades are planned.
- [Anza: Solana's post-quantum path (PQ Key Registry, Falcon-512, March 2027 target)](https://www.anza.xyz/blog/solanas-post-quantum-path-in-the-ai-era)

---
Read-only scan of deployed bytecode and/or source. A call site in the bytecode shows a dependency; it does not prove the code path is reachable. Check the evidence before acting.
