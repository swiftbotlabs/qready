# Where to change it: 20 flagged programs, 29 December 2026

The STVN judge asked that each finding be actionable: the exact file and call site, and what to consider for the
post-quantum move. This run re-scans the programs that qready flags for breakable cryptography, with
`--source auto`, and lists for each finding where a developer would change it.

**Programs.** The 13 programs with such a finding among the 48 whose deployed build matches public source (the pool behind [docs/accuracy-set.md](../../docs/accuracy-set.md))
that have a breakable-cryptography finding, and 7 flagged programs whose deployed bytes have no matching verified
build (Pyth receiver, Wormhole core, Light system, Jupiter v6 and three unlabelled programs from the
[23 December table](../2026-12-23/README.md)), plus MagicBlock delegation, whose only finding is a point check (not affected), kept for the hand-label check below. The list is [ids.txt](ids.txt).

**Method.** Bytecode read from mainnet with `getAccountInfo`, as in every qready scan. For the source, qready asked
verify.osec.io which commit it built for each program and compared the registry's hash with the sha256 of the bytes
just read (trailing zeros removed). "Source = deployed: yes" means the two hashes are equal; then the source lines come
from that exact commit. "no" means there is no verified build, or the program was redeployed after it, and the report
gives only the bytecode location. Nothing was built or run; the source is read as text.

**Checked against hand labels.** [docs/accuracy-ground-truth.md](../../docs/accuracy-ground-truth.md) labels these
programs from source by hand, with file and line, before this feature existed. All 11 positive labels are found by
the tool at the hand-cited file and on one of the hand-cited lines:

| Program | Hand label (file:lines) | Tool's first location |
|---|---|---|
| Privacy Cash, BN254 | `groth16.rs:33,96,101,139` | `groth16.rs:96` |
| Privacy Cash, Poseidon | `lib.rs:2,84,176,347,348,501,502` | `lib.rs:84` |
| Ondo, secp256k1 precompile | `utils/secp.rs:6,63,78` | `utils/secp.rs:78` |
| Axelar gateway, secp256k1 recover | `state/verification_session.rs:145-146` | `state/verification_session.rs:146` |
| Chainlink CCIP offramp, secp256k1 recover | `instructions/v1/ocr3base.rs:3,234` | `instructions/v1/ocr3base.rs:234` |
| Polymer, secp256k1 recover | `instructions/validate_event.rs:3,151` | `instructions/validate_event.rs:151` |
| Wormhole verify-VAA shim, secp256k1 recover | `programs/verify-vaa/src/lib.rs:291` | `programs/verify-vaa/src/lib.rs:291` |
| Atomiq swap, Ed25519 precompile | `utils/signature.rs:3,18,31,35` | `utils/signature.rs:18` |
| Redpacket, Ed25519 precompile | `lib.rs:327-328,529,531-545` | `lib.rs:327` |
| MagicBlock delegation, curve point check | `processor/utils/curve.rs:19` | `processor/utils/curve.rs:19` |
| MagicBlock VRF, curve arithmetic | `api/src/verify.rs:4-8,58,63,...` | `api/src/verify.rs:58` |

Two cases the hand labels left AMBIGUOUS now have an answer from bytecode and source together:

- **Token-2022.** The deployed bytecode calls `sol_curve_group_op` on Ristretto; the hand label found no such call in
  the `program` crate. The tool finds it in `confidential/ciphertext-arithmetic` (ElGamal ciphertext add and subtract,
  `add_ristretto` at `src/lib.rs:39`), a crate the program links by path
  (`program/Cargo.toml:46`). We checked this by hand: `program/src/extension/confidential_transfer_fee/processor.rs`
  calls `ciphertext_arithmetic::add`.
- **Vector Ed25519.** The curve calls come from the dependency `brine-ed25519 1.0.0` (`program/Cargo.toml:13`); no
  line of the program's own crates makes them, and the report says so.

The two LayerZero ids are set at build time, so no crate declares them; the tool searched the whole repository and
found one call (`dvn/src/state/dvn_config.rs:120`), and the report says the program's crate was not found.

**What this does not show.** Callers are matched by name, a hint of which instruction reaches a line, not a compiled
call graph. "Source = deployed" is about the registry's build, which we did not rebuild ourselves. As in every qready
report, a dependency is not proof that live traffic runs it, and exploitability is not assessed.

Rebuild: `python3 -m qready batch readiness/2026-12-29-where/ids.txt readiness/2026-12-29-where/reports --source auto`
then `python3 tools/where_table.py readiness/2026-12-29-where/reports`.

## Table

| Program | Name | Finding | Source = deployed | Where to change it | Crates declared for it (Cargo.lock) |
|---|---|---|---|---|---|
| [`3TK9D8ao…`](reports/3TK9D8aoBFYjYZtKCjciPrVrRStsnvo7KmpcJqDavpaU.md) | unlabelled | PRECOMPILE-ED25519 | no | bytecode only: precompile id found as four 64-bit constants in code | - |
| [`4Zmi8rE6…`](reports/4Zmi8rE6TYbS2fVb5TS9yLFoAvHGwySRYPssvV9sNJqb.md) | LayerZero (id set at build time) | SECP256K1-RECOVER | yes (crate not found) | `packages/layerzero-v2/solana/programs/programs/dvn/src/state/dvn_config.rs:120` in `verify_signatures` | - |
| [`9fhQBbum…`](reports/9fhQBbumKEFuXtMBDw8AaQyAjCorLGJQiS3skWZdQyQD.md) | Privacy Cash | BN254 | yes | `anchor/programs/zkcash/src/groth16.rs:96` in `prepare_inputs` (+2) | ark-bn254 0.4.0/0.5.0, solana-bn254 2.2.2 |
| [`9fhQBbum…`](reports/9fhQBbumKEFuXtMBDw8AaQyAjCorLGJQiS3skWZdQyQD.md) | Privacy Cash | POSEIDON-BN254 | yes | `anchor/programs/zkcash/src/lib.rs:84` in `initialize` (+3) | light-hasher 4.0.0, light-poseidon 0.3.0/0.4.0 |
| [`BiSoNHVp…`](reports/BiSoNHVpsVZW2F7rx2eQ59yQwKxzU5NvBcmKshCSUypi.md) | unlabelled | SECP256K1-RECOVER | no | bytecode only: `sol_secp256k1_recover` at 0x10cd0 in fn at 0x20e0 | - |
| [`CdvSq48Q…`](reports/CdvSq48QUukYuMczgZAVNZrwcHNshBdtqrjW26sQiGPs.md) | Polymer prover | SECP256K1-RECOVER | yes | `programs/polymer-prover/src/instructions/validate_event.rs:151` in `recover_signature` | libsecp256k1 0.6.0/0.7.2 |
| [`DF1ow4ts…`](reports/DF1ow4tspfHX9JwWJsAb9epbkA8hmpSEAtxXy1V27QBH.md) | unlabelled | CURVE-OPS | no | bytecode only: `sol_curve_multiscalar_mul` at 0x224f0 in fn at 0x1d168 | - |
| [`EFaNWErq…`](reports/EFaNWErqAtVWufdNb7yofSHHfWFos843DFpu4JBw24at.md) | Wormhole verify-VAA shim | SECP256K1-RECOVER | yes | `svm/wormhole-core-shims/programs/verify-vaa/src/lib.rs:291` in `process_verify_hash` | - |
| [`EaDQN4gp…`](reports/EaDQN4gpKBApyfd4UPkjeuahenFzBtZbmwVeipbEf79o.md) | LayerZero (id set at build time) | SECP256K1-RECOVER | yes (crate not found) | `packages/layerzero-v2/solana/programs/programs/dvn/src/state/dvn_config.rs:120` in `verify_signatures` | - |
| [`JUP6LkbZ…`](reports/JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4.md) | Jupiter Aggregator v6 | SECP256K1-RECOVER | no | bytecode only: `sol_secp256k1_recover` at 0xb5210 in fn at 0xb4cf8 | - |
| [`SySTEM1e…`](reports/SySTEM1eSU2p4BGQfQpimFEWWSC1XDFeun3Nqzz3rT7.md) | Light system program | BN254 | no | bytecode only: `sol_alt_bn128_group_op` at 0x70db8 in fn at 0x70970 | - |
| [`SySTEM1e…`](reports/SySTEM1eSU2p4BGQfQpimFEWWSC1XDFeun3Nqzz3rT7.md) | Light system program | POSEIDON-BN254 | no | bytecode only: `sol_poseidon` at 0x823c0 in fn at 0x82238 | - |
| [`TokenzQd…`](reports/TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb.md) | SPL Token-2022 | CURVE-OPS | yes | `confidential/ciphertext-arithmetic/src/lib.rs:39` in `add` (+10) | solana-curve25519 3.1.4/4.0.1 |
| [`Vrf1RNUj…`](reports/Vrf1RNUjXmQGjmQrQLvJHs9SNkvDJEsRVFPkfSQUwGz.md) | MagicBlock VRF | CURVE-OPS | yes | `api/src/verify.rs:58` in `verify_vrf` (+3) | curve25519-dalek 3.2.0/4.1.3, solana-curve25519 2.3.13/3.0.0 |
| [`XzTT4XB8…`](reports/XzTT4XB8m7sLD2xi6snefSasaswsKCxx5Tifjondogm.md) | Ondo Global Markets | PRECOMPILE-SECP256K1 | yes | `programs/ondo-gm/src/utils/secp.rs:78` in `verify_secp256k1_ix` | - |
| [`atq2FYuv…`](reports/atq2FYuvww5EF6qeB28gj9tkao6Ld9mEGUzF4M93cCC.md) | Atomiq swap | PRECOMPILE-ED25519 | yes | `swaps/programs/swap-program/src/utils/signature.rs:18` in `verify_ed25519_ix` (+3) | - |
| [`ed25519X…`](reports/ed25519X8gRBz9c7nyELiDri7uNGYUdAVjQTAC1VijG.md) | Vector Ed25519 | CURVE-OPS | yes | no own line; from crate `brine-ed25519` | brine-ed25519 1.0.0 |
| [`gtwqvLL9…`](reports/gtwqvLL93XK7pC2eMvfGamqokvs19AytzaVhrL2iKiz.md) | Axelar gateway | SECP256K1-RECOVER | yes | `programs/solana-axelar-gateway/src/state/verification_session.rs:146` in `verify_ecdsa_signature` | libsecp256k1 0.6.0, solana-secp256k1-recover 3.1.1 |
| [`offqSMQW…`](reports/offqSMQWgQud6WJz694LRzkeN5kMYpCHTpXQr3Rkcjm.md) | Chainlink CCIP offramp | SECP256K1-RECOVER | yes | `chains/solana/contracts/programs/ccip-offramp/src/instructions/v1/ocr3base.rs:234` in `verify_signatures` | - |
| [`rec5EKMG…`](reports/rec5EKMGg6MxZYaMdyBfgwp4d5rB9T1VQH5pJv5LtFJ.md) | Pyth Solana receiver | SECP256K1-RECOVER | no | bytecode only: `sol_secp256k1_recover` at 0x56a28 in fn at 0x569b0 | - |
| [`worm2ZoG…`](reports/worm2ZoG2kUd4vFXhvjh93UUH596ayRfgQ2MgjNMTth.md) | Wormhole core bridge | PRECOMPILE-SECP256K1 | no | bytecode only: precompile id found as four 64-bit constants in code | - |
| [`yoAKw22k…`](reports/yoAKw22kCCCStCP5uJ9mkMa8NGjYdtnGgNDxBrv8kfe.md) | Redpacket | PRECOMPILE-ED25519 | yes | `programs/solana-redpacket/src/lib.rs:327` in `struct ClaimRedPacketWithSPLToken` (+2) | - |
