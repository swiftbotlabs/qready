# Solana program readiness table, 2026-12-23

The 50 most-used programs in a sample of 60 finalized mainnet blocks (17,461 transactions, sampled 2026-12-11T10:40:04Z), scanned by qready 0.1 from their deployed bytecode.

> Usage ranking is the 11 December sample (`sample.json`); bytecode and reachability were re-fetched and re-scanned on this date, so a program upgraded since then shows its current code.

> **Correction (25 December 2026).** Three reports in this table (Jupiter v6 `JUP6LkbZ…`, `DF1ow4ts…`, `BiSoNHVp…`) say a call is reached "only after an instruction match (4 guard(s))". Those four guards are the program's check of its own id, not an instruction match. The "direct" results are unchanged.

**Summary**

- Treat as insecure (BN254): 0 of 50
- Quantum-exposed code (signature checks, curve maths, secp256k1): 5 of 50
- Only the upgrade key is quantum-breakable: 23 of 50
- Low exposure: 22 of 50
- Upgrade authority: 25 single Ed25519 key, 19 program-derived address, 6 immutable
- Code findings (programs): CURVE-CHECK 4, CURVE-OPS 2, INTROSPECTION 14, PRECOMPILE-ED25519 1, PRIVATE-STATE 1, SECP256K1-RECOVER 2
- Flagged curve/secp256k1 call sites reachable from the entrypoint: 8 of 8 such programs direct, 0 not reached
- Embedded security.txt with a contact: 8 of 50
- SBPF versions: v0 (legacy) 24, v3 26

| # | Program | Name | Share of sampled tx | Verdict | Findings | Reaches flagged call? | Upgrade authority |
|---|---|---|---|---|---|---|---|
| 1 | [`Tokenkeg…`](reports/TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA.md) | SPL Token | 23.0% | LOW EXPOSURE | IMMUTABLE | - | none |
| 2 | [`TokenzQd…`](reports/TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb.md) | SPL Token-2022 | 19.5% | QUANTUM-EXPOSED | CURVE-OPS (3 call sites), INTROSPECTION (1 call site), PRIVATE-STATE, UPGRADE-PDA | direct | program-derived address |
| 3 | [`ATokenGP…`](reports/ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL.md) | SPL Associated Token Account | 17.5% | LOW EXPOSURE | IMMUTABLE | - | none |
| 4 | [`pAMMBay6…`](reports/pAMMBay6oceH9fJKBRHGP5D4bD4sWpmSwMn52FMfXEA.md) | PumpSwap AMM | 15.5% | LOW EXPOSURE | UPGRADE-PDA | - | program-derived address |
| 5 | [`pfeeUxB6…`](reports/pfeeUxB6jkeY1Hxd7CsFCAjcbHA9rWtchMGdZ6VojVZ.md) | unlabelled | 11.2% | LOW EXPOSURE | UPGRADE-PDA | - | program-derived address |
| 6 | [`EtrnLzgb…`](reports/EtrnLzgbS7nMMy5fbD42kXiUzGg8XQzJ972Xtk1cjWih.md) | Phoenix: Eternal | 7.7% | LOW EXPOSURE | UPGRADE-PDA | - | program-derived address |
| 7 | [`6EF8rrec…`](reports/6EF8rrecthR5Dkzon8Nwu78hRvfCKubJ14M5uBEwF6P.md) | Pump.fun bonding curve | 6.0% | LOW EXPOSURE | UPGRADE-PDA | - | program-derived address |
| 8 | [`BiSoNHVp…`](reports/BiSoNHVpsVZW2F7rx2eQ59yQwKxzU5NvBcmKshCSUypi.md) | unlabelled | 4.1% | QUANTUM-EXPOSED | SECP256K1-RECOVER (1 call site), UPGRADE-KEY, INTROSPECTION | direct | ed25519 key |
| 9 | [`Tri3NG4H…`](reports/Tri3NG4HkZ6DddYPKoX2ehgkqFtDuej9Aspw5BmvSo4.md) | unlabelled | 3.6% | NEEDS A PLAN | UPGRADE-KEY, CURVE-CHECK (2 call sites) | direct | ed25519 key |
| 10 | [`ojh19oja…`](reports/ojh19ojaKduoJZuaJADhcVGp4xt1TcdAvZmpVsCorch.md) | unlabelled | 3.5% | NEEDS A PLAN | UPGRADE-KEY, INTROSPECTION | - | ed25519 key |
| 11 | [`DiabLokx…`](reports/DiabLokxisGR8P4Qqp2QL6PmBhhVsdzPstCE4WoLxc5z.md) | unlabelled | 3.4% | NEEDS A PLAN | UPGRADE-KEY | - | ed25519 key |
| 12 | [`L2TExMFK…`](reports/L2TExMFKdjpN9kozasaurPirfHy9P8sbXoAN1qA3S95.md) | Lighthouse Protocol | 2.8% | LOW EXPOSURE | IMMUTABLE | - | none |
| 13 | [`JUP6LkbZ…`](reports/JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4.md) | Jupiter Aggregator v6 | 2.6% | QUANTUM-EXPOSED | SECP256K1-RECOVER (1 call site), UPGRADE-PDA | direct | program-derived address |
| 14 | [`FLiNTXPw…`](reports/FLiNTXPwppyoJabCoxc2uiiRygAHpmMXajiDXo2Ub1z.md) | unlabelled | 2.4% | LOW EXPOSURE | CURVE-CHECK (1 call site), INTROSPECTION, UPGRADE-PDA | direct | program-derived address |
| 15 | [`dijkbkCA…`](reports/dijkbkCAKfFTCxQg3u1pg82gVU1jJGHBBRcteD11mBu.md) | unlabelled | 2.3% | LOW EXPOSURE | UPGRADE-PDA | - | program-derived address |
| 16 | [`4i9Z2N9z…`](reports/4i9Z2N9zbMScC63eUGCmw5JrbZDv2dhJ3dstNtAcNjAv.md) | unlabelled | 2.0% | NEEDS A PLAN | UPGRADE-KEY, CURVE-CHECK (1 call site) | direct | ed25519 key |
| 17 | [`W1LDCARD…`](reports/W1LDCARDa67SPBG7TFpQivHnEZXRtxCFP13ysEd1bWR.md) | unlabelled | 2.0% | NEEDS A PLAN | UPGRADE-KEY | - | ed25519 key |
| 18 | [`LBUZKhRx…`](reports/LBUZKhRxPF3XUpBCjp4YzTKgLccjZhTSDM9YuVaPwxo.md) | Meteora DLMM | 1.8% | LOW EXPOSURE | UPGRADE-PDA | - | program-derived address |
| 19 | [`8Tww5R7Z…`](reports/8Tww5R7ZqEH1YNULRsPfhodvpePaeWSj7LiQnSiQ413y.md) | unlabelled | 1.6% | NEEDS A PLAN | UPGRADE-KEY | - | ed25519 key |
| 20 | [`whirLbMi…`](reports/whirLbMiicVdio4qvUfM5KAg6Ct8VwpYzGff3uctyCc.md) | Orca Whirlpool program | 1.6% | LOW EXPOSURE | UPGRADE-PDA | - | program-derived address |
| 21 | [`dPro1D5w…`](reports/dPro1D5wiqnGMH8vMDG23jh35btTHoWdyqXjqkqxe8n.md) | unlabelled | 1.4% | LOW EXPOSURE | UPGRADE-PDA | - | program-derived address |
| 22 | [`9H6tua7j…`](reports/9H6tua7jkLhdm3w8BvgpTn5LZNU7g4ZynDmCiNN3q6Rp.md) | HumidiFi | 1.4% | NEEDS A PLAN | UPGRADE-KEY, INTROSPECTION | - | ed25519 key |
| 23 | [`CAMMCzo5…`](reports/CAMMCzo5YL8w4VFF8KVHrK22GGUsp5VTaW7grrKgrWqK.md) | raydium-clmm | 1.4% | LOW EXPOSURE | UPGRADE-PDA | - | program-derived address |
| 24 | [`MemoSq4g…`](reports/MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr.md) | SPL Memo | 1.3% | LOW EXPOSURE | IMMUTABLE | - | none |
| 25 | [`MEViEnsc…`](reports/MEViEnscUm6tsQRoGd9h6nLQaQspKj7DB2M5FwM3Xvz.md) | unlabelled | 1.2% | NEEDS A PLAN | UPGRADE-KEY, INTROSPECTION | - | ed25519 key |
| 26 | [`tickUcsE…`](reports/tickUcsEQegChaAuo9VYQQztB4ZGApY6ZT4FkULWY6N.md) | unlabelled | 1.2% | NEEDS A PLAN | UPGRADE-KEY | - | ed25519 key |
| 27 | [`2DNbzPoc…`](reports/2DNbzPochEcyCcWMbL4d9S3u9QqQEj5bbe6cSZFvKsbh.md) | unlabelled | 1.1% | NEEDS A PLAN | UPGRADE-KEY | - | ed25519 key |
| 28 | [`cpamdpZC…`](reports/cpamdpZCGKUy5JxQXB4dcpGPiikHawvSWAd6mEn1sGG.md) | Meteora DAMM v2 | 1.1% | LOW EXPOSURE | UPGRADE-PDA | - | program-derived address |
| 29 | [`9KGuApSJ…`](reports/9KGuApSJZmxHaFzk7pYM6W3feZvowVT1q6thnEGsTfzv.md) | unlabelled | 1.1% | NEEDS A PLAN | UPGRADE-KEY | - | ed25519 key |
| 30 | [`Prism8hs…`](reports/Prism8hsRo6Ww5jiN5Zeh3YDPLZHqHduCPSAV7JF7qv.md) | unlabelled | 1.1% | LOW EXPOSURE | CURVE-CHECK (2 call sites), INTROSPECTION, UPGRADE-PDA | direct | program-derived address |
| 31 | [`675kPX9M…`](reports/675kPX9MHTjS2zt1qfr1NYHuzeLXfQM9H24wFSUt1Mp8.md) | raydium-amm | 1.0% | LOW EXPOSURE | UPGRADE-PDA | - | program-derived address |
| 32 | [`metaqbxx…`](reports/metaqbxxUerdq28cj1RbAWkYQm3ybzjb6a8bt518x1s.md) | Metaplex Token Metadata | 1.0% | LOW EXPOSURE | IMMUTABLE, INTROSPECTION | - | none |
| 33 | [`HiP3dRdE…`](reports/HiP3dRdEbzPETVLrwu7Mht6G3XQkPVF6dUgXtDFeiRvH.md) | unlabelled | 0.9% | NEEDS A PLAN | UPGRADE-KEY | - | ed25519 key |
| 34 | [`MAyhSmzX…`](reports/MAyhSmzXzV1pTf7LsNkrNwkWKTo4ougAJ1PPg47MD4e.md) | unlabelled | 0.9% | LOW EXPOSURE | UPGRADE-PDA | - | program-derived address |
| 35 | [`6Vo3245e…`](reports/6Vo3245eszAb5wuqEMw8mGdbfRUdKbHhDHP5LcaGuTAB.md) | unlabelled | 0.8% | LOW EXPOSURE | UPGRADE-PDA | - | program-derived address |
| 36 | [`4rhk8VRX…`](reports/4rhk8VRX8TsR5KJMXhy39DWwwwRfLcKvWXfwsq9qjqvH.md) | unlabelled | 0.8% | NEEDS A PLAN | UPGRADE-KEY | - | ed25519 key |
| 37 | [`CJVADTfR…`](reports/CJVADTfRJ351ar2X8saB54sACbg2i6xR2Wu8EPjpJEdS.md) | unlabelled | 0.7% | NEEDS A PLAN | UPGRADE-KEY | - | ed25519 key |
| 38 | [`FW6zUqn4…`](reports/FW6zUqn4iKRaeopwwhwsquTY6ABWLLgjxtrC3VPnaWBf.md) | unlabelled | 0.7% | NEEDS A PLAN | UPGRADE-KEY, INTROSPECTION | - | ed25519 key |
| 39 | [`7JwTi9am…`](reports/7JwTi9ambvCTYwZbNQEZA8hzpG3ymPWRZpAxgKPJ94ZG.md) | unlabelled | 0.7% | NEEDS A PLAN | UPGRADE-KEY | - | ed25519 key |
| 40 | [`Archer8k…`](reports/Archer8kgiavM61GyusMzaaS2ft5sALtNsD1HxkUPMhy.md) | Archer Exchange | 0.7% | LOW EXPOSURE | INTROSPECTION, UPGRADE-PDA | - | program-derived address |
| 41 | [`B72M6nyC…`](reports/B72M6nyCLFgWiJtAN4naUTminMiTmyGcEqQHXwVeRdht.md) | unlabelled | 0.7% | NEEDS A PLAN | UPGRADE-KEY, INTROSPECTION | - | ed25519 key |
| 42 | [`BackRN8i…`](reports/BackRN8iAAGeHRz8U6vUnXSbENa9YoMgtsNaNjrsNeAX.md) | unlabelled | 0.7% | NEEDS A PLAN | UPGRADE-KEY, INTROSPECTION | - | ed25519 key |
| 43 | [`King7ki4…`](reports/King7ki4SKMBPb3iupnQwTyjsq294jaXsgLmJo8cb7T.md) | unlabelled | 0.7% | NEEDS A PLAN | UPGRADE-KEY, INTROSPECTION | - | ed25519 key |
| 44 | [`JDk32MFr…`](reports/JDk32MFrBeUpA9AN7CciPryokhSDxuWEAJdJfQxqDrpE.md) | unlabelled | 0.7% | LOW EXPOSURE | IMMUTABLE | - | none |
| 45 | [`DF1ow4ts…`](reports/DF1ow4tspfHX9JwWJsAb9epbkA8hmpSEAtxXy1V27QBH.md) | unlabelled | 0.6% | QUANTUM-EXPOSED | CURVE-OPS (3 call sites), INTROSPECTION, UPGRADE-PDA | direct | program-derived address |
| 46 | [`9a7wJZRY…`](reports/9a7wJZRYKtpbe6ThyncvgmjEhiGSt3wdYCpTwjqGxUD.md) | unlabelled | 0.6% | NEEDS A PLAN | UPGRADE-KEY | - | ed25519 key |
| 47 | [`3TK9D8ao…`](reports/3TK9D8aoBFYjYZtKCjciPrVrRStsnvo7KmpcJqDavpaU.md) | unlabelled | 0.5% | QUANTUM-EXPOSED | PRECOMPILE-ED25519, UPGRADE-KEY | - | ed25519 key |
| 48 | [`5yCoHFhy…`](reports/5yCoHFhyQhFVNc1gV21JAqfY9uuo8EitaB9QwboKz1Fy.md) | unlabelled | 0.5% | NEEDS A PLAN | UPGRADE-KEY | - | ed25519 key |
| 49 | [`SCoRcH8c…`](reports/SCoRcH8c2dpjvcJD6FiPbCSQyQgu3PcUAWj2Xxx3mqn.md) | unlabelled | 0.5% | NEEDS A PLAN | UPGRADE-KEY | - | ed25519 key |
| 50 | [`2ygRa2JZ…`](reports/2ygRa2JZreUe2iQsUzySxGSM7LoLSuFkS1EzsSGK9Bd4.md) | unlabelled | 0.5% | NEEDS A PLAN | UPGRADE-KEY | - | ed25519 key |

## Method and limits

- Usage = share of sampled transactions that invoke the program at the top level or through CPI. The slot list is in `sample.json`; `tools/top_programs.py` reproduces it. Builtin programs (System, Vote, Compute Budget, Stake, loaders, precompiles) have no deployed bytecode and are left out.
- Names come from the program's own embedded security.txt, else from a short list of widely published ids (`tools/readiness_table.py`), else 'unlabelled'.
- Each verdict comes from bytecode only. A call site shows the dependency is linked in; the call-site count is shown next to each code finding. The 'Reaches flagged call?' column is a static call-graph check (qready.reach) from the program's entrypoint: 'direct' = a path of direct calls reaches the curve/secp256k1 call, 'indirect' = only through a function pointer, 'not reached' = linked in but no path leads to it. It proves a path exists in the code, not that live transactions take it. Read the per-program report before quoting a finding.
- 'Quantum-exposed' describes a dependency on elliptic-curve or RSA maths that a large quantum computer running Shor's algorithm would break. No such computer exists today; see [THREAT_MODEL.md](../../docs/THREAT_MODEL.md) for timelines.
- Skipped (no scannable bytecode): 1 programs, listed in results.json.
