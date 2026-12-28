# Superteam Vietnam Winter Challenge: Race Updates

Project: qready, a quantum readiness scanner for Solana programs, built by Swift Bot Labs. Code: https://github.com/swiftbotlabs/qready (MIT).

Why we built it: on 3 Dec the Solana Foundation published its post-quantum plan, and Anza wrote that "programs that check signatures themselves, such as bridges, will need their own upgrade path". Three days later the Ethereum Foundation wrote that BN254, the curve behind most ZK verifiers on Solana, "should now be treated as insecure, including against classical, non-quantum attackers" (6 Dec 2026). We looked for a tool that tells a team which of these a deployed program depends on and found none: security scanners check bug classes, not cryptography. So qready reads a program's bytecode from mainnet and lists each dependency with evidence and a migration path.

Race updates:
1. 2026-12-11 Race Update #1 (1:50, English subtitles): https://x.com/swiftbotlab/status/2131336306370482631
- Progress: first working version. Paste a program ID; it reads the deployed bytecode (read-only) and lists BN254, secp256k1, curve and upgrade-key dependencies. 18 tests, 3 against mainnet.
- Where we got stuck: Wormhole's precompile id is compiled into four 64-bit constants, not stored as bytes, and SBPF v3 programs keep only murmur3 hashes of syscall names, so a text search finds nothing.
- What got us unstuck: rebuilding 64-bit constants from the instructions that load them, and hashing every known syscall name to match the v3 hashes. A synthetic test program with planted positives proved both before we scanned real programs.
- Lesson for other builders: don't trust strings in bytecode. Plant a known positive in a test binary first; if your scanner can't find it, it can't find the real one.
2. 2026-12-16 Race Update #2 (1:47, English subtitles): https://x.com/swiftbotlab/status/2133135914620899827
- Progress: readiness table of the 50 most-used mainnet programs (60 finalized blocks, 17,461 transactions; table, JSON and 50 reports in the repo under readiness/2026-12-11). 0 use BN254; 5 have quantum-exposed code (Token-2022 Ristretto; Jupiter v6 and one more with a secp256k1_recover call site, reachability not checked yet); 25 can be upgraded by a single Ed25519 key. Threat model: docs/THREAT_MODEL.md.
- Where we got stuck: our own count was wrong. Programs that only call sol_curve_validate_point (to tell a wallet key from a program address) were counted as curve maths.
- What got us unstuck: reading the call's curve argument and checking whether any arithmetic call exists; 3 programs moved out of "exposed", with a test and a positive control.
- Lesson for other builders: a call site is not usage. Before you publish a count, check what the call does with its arguments.

Sessions and what we applied:
- 2026-12-28 13:00 UTC, "Near-Zero Latency, Unlimited RPS: Run your own local RPC with Lantern" (Superteam Vietnam live broadcast). Notes and two slide frames: https://github.com/swiftbotlabs/qready/blob/main/docs/sessions/2026-12-28-lantern-local-rpc.md. Takeaway: Lantern is a local Solana RPC for fast cached getAccountInfo reads (the slide claimed 0.1–0.25 ms cached reads and 75,000+ RPS on a laptop, by their own test). qready reads bytecode through a configurable RPC (`--rpc` / `$QREADY_RPC`), so a local node would speed a batch readiness scan without a scanner change; a node that falls behind the chain reads an older slot, which is why every finding is stamped with its read slot. No code change.
- 2026-12-15 12:30 UTC, "Privacy on Solana with Helius" (Superteam Vietnam live broadcast). Notes and two slide frames: https://github.com/swiftbotlabs/qready/blob/main/docs/sessions/2026-12-15-helius-privacy.md. Takeaway: in a privacy system the wallet fetches encrypted state and decrypts it locally, so the encryption never appears in the on-chain program and a bytecode scan can't rate it. Applied: new finding QR-PRIVATE-STATE (commit https://github.com/swiftbotlabs/qready/commit/f38c6c8620f560b30aab22987ef0f383d295f6ff, tests with positive and negative controls). On mainnet the Light system program and Token-2022 now carry it; Squads v4 does not.
- 2026-12-09 13:00 UTC, "Finding Problems Worth Building Onchain" (Superteam Vietnam live broadcast; watched, no frames saved).

What changed because of STVN: the Helius session changed qready's rules (above), and writing dated Race Updates is why every change, including our mistakes, goes into the repo with a date and a test.

Honest status: no users yet; reports to the security contacts of flagged programs are planned for Update #4. Open question for Update #3: whether any live instruction reaches Jupiter v6's secp256k1_recover call site. Until then the table says "reachability not checked". A finding shows a dependency in the bytecode, not that every code path reaches it.
About the videos: every frame is a real screen recording of the tool; narration is a synthetic voice (Kokoro, credited on the end card) with burned-in English subtitles.
