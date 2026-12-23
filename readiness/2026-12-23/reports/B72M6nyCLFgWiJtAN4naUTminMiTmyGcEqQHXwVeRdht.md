# Quantum readiness report: `B72M6nyCLFgWiJtAN4naUTminMiTmyGcEqQHXwVeRdht`

**Verdict: NEEDS A PLAN.** No breakable cryptography found in the code, but a quantum-breakable key controls upgrades.

| | |
|---|---|
| cluster rpc | https://api.mainnet-beta.solana.com |
| loader | upgradeable (BPFLoaderUpgradeable) |
| upgrade authority | G5N5xrumrJe75DnndRBoqAhpLYRZTnRabMJjgJF4UUE2 |
| authority kind | ed25519 key |
| programdata | BcgzhPUCshtvZ15oYAVd8FQg9bFYdd6Q9K8yJEqdnAQU |
| last deploy slot | 479582221 |
| elf bytes | 507984 |
| elf sha256 | f2d424e18d4ad3c8dffa129d9894b64b025e8d72729a26ddd3f0466673f18df1 |
| sbpf version | v0 (legacy) |
| syscalls imported | `abort`, `sol_create_program_address`, `sol_get_return_data`, `sol_get_stack_height`, `sol_get_sysvar`, `sol_invoke_signed_c`, `sol_log_`, `sol_memcmp_`, `sol_memcpy_`, `sol_memmove_`, `sol_memset_`, `sol_set_return_data`, `sol_try_find_program_address` |
| syscall call sites | 43 |
| security txt | none |
| reachability | none |
| scanned | 2026-12-23T10:31:40Z (qready 0.1.0) |

## MEDIUM: Upgrade authority is a single Ed25519 key

`QR-UPGRADE-KEY` · threat: quantum, future · confidence: high

**Evidence**

- `upgrade authority: G5N5xrumrJe75DnndRBoqAhpLYRZTnRabMJjgJF4UUE2 (on the Ed25519 curve, so a normal keypair)`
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

---
Read-only scan of deployed bytecode and/or source. A call site in the bytecode shows a dependency; it does not prove the code path is reachable. Check the evidence before acting.
