# Quantum readiness report: `FW6zUqn4iKRaeopwwhwsquTY6ABWLLgjxtrC3VPnaWBf`

**Verdict: NEEDS A PLAN.** No breakable cryptography found in the code, but a quantum-breakable key controls upgrades.

| | |
|---|---|
| cluster rpc | https://api.mainnet-beta.solana.com |
| loader | upgradeable (BPFLoaderUpgradeable) |
| upgrade authority | DYAK4jpwhbScSpU9wCmDnUdWrK3zeNzefGYLqHQPzwEe |
| authority kind | ed25519 key |
| programdata | xQU4hyE3Lv6cu3CZxjLHrfaKUM11y3RXrBpgArpCiGS |
| last deploy slot | 479774545 |
| elf bytes | 676872 |
| elf sha256 | dba773fe64013c99c067a1dc071449171caf0d3aebeb28625616991ce425efc1 |
| sbpf version | v0 (legacy) |
| syscalls imported | `abort`, `sol_get_clock_sysvar`, `sol_get_rent_sysvar`, `sol_invoke_signed_rust`, `sol_keccak256`, `sol_log_`, `sol_log_pubkey`, `sol_memcmp_`, `sol_memcpy_`, `sol_memset_`, `sol_sha256`, `sol_try_find_program_address` |
| syscall call sites | 54 |
| security txt | none |
| scanned | 2026-12-11T10:48:16Z (qready 0.1.0) |

## MEDIUM: Upgrade authority is a single Ed25519 key

`QR-UPGRADE-KEY` · threat: quantum, future · confidence: high

**Evidence**

- `upgrade authority: DYAK4jpwhbScSpU9wCmDnUdWrK3zeNzefGYLqHQPzwEe (on the Ed25519 curve, so a normal keypair)`
- `loader: upgradeable (BPFLoaderUpgradeable)`

**Why it matters.** Whoever controls this one key can replace the program's code. Its public key is on-chain, so once a quantum computer can derive Ed25519 private keys, this key is the program's single point of failure.

**Migration path**

- Move the authority to a multisig, and register a post-quantum backup key for it when Solana's PQ Key Registry goes live (target 2027-03-31). Make the program immutable once no more upgrades are planned.
- [Anza: Solana's post-quantum path (PQ Key Registry, Falcon-512, March 2027 target)](https://www.anza.xyz/blog/solanas-post-quantum-path-in-the-ai-era)

## INFO: Reads other instructions in the transaction (instruction introspection)

`QR-INTROSPECTION` · threat: quantum, future · confidence: low

**Evidence**

- `Instructions sysvar id found as raw bytes at file offset 0x92e48`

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
