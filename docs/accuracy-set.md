# qready accuracy — FROZEN program set (committed BEFORE any scan; 2026-12-26)

> Correction, added with the results: `token` and `klend` were seen before as well (scanned on 11 December, and on the
> sample list). Four of the 26 are seen-before, not two. The list below is unchanged. See `accuracy.md`.

Chosen by the written rule, from the 48 build-matched programs, using the source-based ground truth in
`accuracy-ground-truth.md`. **Frozen before scanning** so nothing is cherry-picked by qready's output. Scan each
program's deployed bytecode and compare to the labels below; tally counts per detector; publish every miss and
false alarm. Runtime usage is not scored. AMBIGUOUS cells are excluded from the count. secp256r1-precompile has
no source-confirmed positive in the 48 → **not measured**.

## Selection rule (fixed before scanning)
1. Include EVERY program with a source-confirmed YES for any detector (the measurable positives) — 10 programs.
2. Fill to ~26 with negative controls chosen for spread across program types (token, AMM, lending, system,
   multisig, PQ), preferring well-known/most-used ones — NOT by what looks easy for qready.
3. Exclude programs with no usable ground truth: `lz` (both ids, build-time program id, crate unpinnable → all
   cells AMBIGUOUS).
4. Exclude AMBIGUOUS cells from the count: token-2022 curve-ops (delegates to the external ZK-ElGamal program;
   no `sol_curve_*` in its own bytecode), vector-ed curve-ops (uses an external dep not in the tree). The
   programs may still count as negatives for their confidently-NO detectors.
5. Mark seen-before (qready was built against these): token-2022, squads-v4.

## The set — 26 programs (expected detector, from source)
POSITIVES (10):
- privacy-cash `9fhQBbumKEFuXtMBDw8AaQyAjCorLGJQiS3skWZdQyQD` — BN254 + Poseidon
- ondo `XzTT4XB8m7sLD2xi6snefSasaswsKCxx5Tifjondogm` — secp256k1-precompile
- axelar-gateway `gtwqvLL93XK7pC2eMvfGamqokvs19AytzaVhrL2iKiz` — secp256k1-recover
- ccip-offramp `offqSMQWgQud6WJz694LRzkeN5kMYpCHTpXQr3Rkcjm` — secp256k1-recover
- polymer `CdvSq48QUukYuMczgZAVNZrwcHNshBdtqrjW26sQiGPs` — secp256k1-recover
- wormhole-shim (verify-vaa) `EFaNWErqAtVWufdNb7yofSHHfWFos843DFpu4JBw24at` — secp256k1-recover
- atomiq (swap) `atq2FYuvww5EF6qeB28gj9tkao6Ld9mEGUzF4M93cCC` — Ed25519-precompile
- redpacket `yoAKw22kCCCStCP5uJ9mkMa8NGjYdtnGgNDxBrv8kfe` — Ed25519-precompile
- magicblock-delegation `DELeGGvXpWV2fqJUhqcF5ZSYMS4JTLjteaAMARRSaeSh` — curve-ops
- magicblock-vrf `Vrf1RNUjXmQGjmQrQLvJHs9SNkvDJEsRVFPkfSQUwGz` — curve-ops

NEGATIVES (16 — no target crypto in their own code; curve-ops cell on token-2022 is EXCLUDED, not scored):
- token `TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA`
- token-2022 `TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb` (seen-before; curve-ops EXCLUDED)
- squads-v4 `SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf` (seen-before)
- klend `KLend2g3cP87fffoy8q1mQqGKjrxjC8boSyAYavgmjD`
- kvault `KvauGMspG5k6rtzrqqn7WNn3oZdyKqLKwK2XWQ8FLjd`
- phoenix `PhoeNiXZ8ByJGLkxNfZRnkUfjvmuYqLR89jjFHGqdXY`
- gmx `Gmso1uvJnLbawvw7yezdfCDcPydwW2s2iqG3w6MDucLo`
- 1inch `HNarfxC3kYMMhFkxUFeYb8wHVdPzY5t9pupqW5fL2meM`
- orca-new `iwhrLHdsgrvmnwU8GF2FSmyabSMjfHwFGJAX2ufJ3ZN`
- single-pool `SVSPxpvHdN29nkVg9rPapPNDddN5DipNLRUFhyjFThE`
- config `Config1111111111111111111111111111111111111`
- feature `Feature111111111111111111111111111111111111`
- lookup `AddressLookupTab1e1111111111111111111111111`
- scope `HFn8GnPADiny6XqUoWE8uRPPxb29ikn4yTuPa9MF2fWJ`
- wormhole-shim (post-message) `EtZMZM22ViKMo4r5y4Anovs3wKQ2owUmDpjygnMMcdEX`
- vector-falcon `Fa1con512JSkR6QYzxz7Sm3GVs6ETLwoSyexMSrMcHMb` (PQ signature; none of our detectors)

Balance: 10 positive-bearing, 16 all-negative; per detector the negatives are ≥⅔ of the set — well over the
≥⅓ rule. Detectors measured: BN254, Poseidon, secp256k1-precompile, secp256k1-recover, Ed25519-precompile,
curve-ops. Not measured: secp256r1-precompile.
