# Detector-accuracy ground truth (source-only labels for the 48 build-matched programs)

**Basis and scope.** Labels below are derived **from source only** — nothing was built, run, or
scanned. For each of the 48 build-matched program ids in
`accuracy-sources/TABLE.md` (section A), the label states whether the program's **own deployed
code** (the crate compiled to the `.so` at that id, including the first-party crates it links in)
**calls** each detector's cryptography. Ground truth = what the program's own bytecode does, which is
what a bytecode scanner sees.

- **YES** — the program's own runtime code calls the primitive; a `file:line` + one-line basis is given.
- **NO** — no such call in its own code (keyword absent, or present only in comments / tests / client
  code / as a data type with no curve math / delegated to another program by CPI).
- **AMBIGUOUS** — cannot be decided from source (e.g. an on-chain call whose primitive lives in an
  external dependency not in the provided trees, or an id whose crate cannot be pinned). **AMBIGUOUS
  cells are excluded from every count below.**

Crate note: where `TABLE.md`'s "folder found by program id" points at an **interface / id-declaring
crate** (token, token-2022, kvault, the vector family, the wormhole shims), the deployed bytecode is
the sibling **program/processor** crate, which is what was analysed. Those paths are given per row.

Detector columns: **BN254** (alt_bn128/Groth16 pairing) · **Pos** (Poseidon / sol_poseidon) ·
**k1-pre** (secp256k1 sig precompile via instruction introspection) · **k1-rec** (secp256k1_recover
syscall) · **Ed-pre** (Ed25519 sig precompile / instructions-sysvar) · **r1-pre** (secp256r1 / P-256
precompile) · **curve** (Curve25519/Ristretto sol_curve_* / zk-ElGamal / edwards/ristretto ops).

## Table (one row per program id)

| # | Program | Id | Seen before | BN254 | Pos | k1-pre | k1-rec | Ed-pre | r1-pre | curve |
|---|---|---|---|---|---|---|---|---|---|---|
| 1 | squads-v4 | `SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf` | yes | NO | NO | NO | NO | NO | NO | NO |
| 2 | token | `TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA` | no | NO | NO | NO | NO | NO | NO | NO |
| 3 | token-2022 | `TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb` | yes | NO | NO | NO | NO | NO | NO | **AMBIGUOUS** |
| 4 | 1inch | `HNarfxC3kYMMhFkxUFeYb8wHVdPzY5t9pupqW5fL2meM` | no | NO | NO | NO | NO | NO | NO | NO |
| 5 | atomiq (swap) | `atq2FYuvww5EF6qeB28gj9tkao6Ld9mEGUzF4M93cCC` | no | NO | NO | NO | NO | **YES** | NO | NO |
| 6 | atomiq (btc-relay) | `btc2WHkrjoZU9xzFJupDCmMaUTRHyYTzJE25LvEi9Ls` | no | NO | NO | NO | NO | NO | NO | NO |
| 7 | axelar-gas | `gaszjG8797GGm8oACCzH2KLLifGp2nugKkLwaecwBjT` | no | NO | NO | NO | NO | NO | NO | NO |
| 8 | axelar-gateway | `gtwqvLL93XK7pC2eMvfGamqokvs19AytzaVhrL2iKiz` | no | NO | NO | NO | **YES** | NO | NO | NO |
| 9 | axelar-its | `itsAUdHnV2K99ppbM6d6WUDac8MD54RAE7dUKHnw1Eg` | no | NO | NO | NO | NO | NO | NO | NO |
| 10 | ccip-offramp | `offqSMQWgQud6WJz694LRzkeN5kMYpCHTpXQr3Rkcjm` | no | NO | NO | NO | **YES** | NO | NO | NO |
| 11 | ccip-router | `Ccip842gzYHhvdDkSyi2YVCoAWPbYJoApMFzSxQroE9C` | no | NO | NO | NO | NO | NO | NO | NO |
| 12 | compression | `cmtDvXumGCrqC1Age74AVPhSRVXJMd8PJS91L8KbNCK` | no | NO | NO | NO | NO | NO | NO | NO |
| 13 | config | `Config1111111111111111111111111111111111111` | no | NO | NO | NO | NO | NO | NO | NO |
| 14 | corda | `notary95bwkGXj74HV2CXeCn4CgBzRVv5nmEVfqonVY` | no | NO | NO | NO | NO | NO | NO | NO |
| 15 | cow | `moosEjJg5mbGRPRU7Vg4AaHZLvbbgknevWR9J1bNgME` | no | NO | NO | NO | NO | NO | NO | NO |
| 16 | degate | `DE4a5y8j57asmWfKPBqzPAsiQimPADSYuZSzTSLJ1ohX` | no | NO | NO | NO | NO | NO | NO | NO |
| 17 | feature | `Feature111111111111111111111111111111111111` | no | NO | NO | NO | NO | NO | NO | NO |
| 18 | gmx | `Gmso1uvJnLbawvw7yezdfCDcPydwW2s2iqG3w6MDucLo` | no | NO | NO | NO | NO | NO | NO | NO |
| 19 | kfarms | `FarmsPZpWu9i7Kky8tPN37rs2TpmMrAZrC7S7vJa91Hr` | no | NO | NO | NO | NO | NO | NO | NO |
| 20 | klend | `KLend2g3cP87fffoy8q1mQqGKjrxjC8boSyAYavgmjD` | no | NO | NO | NO | NO | NO | NO | NO |
| 21 | kvault | `KvauGMspG5k6rtzrqqn7WNn3oZdyKqLKwK2XWQ8FLjd` | no | NO | NO | NO | NO | NO | NO | NO |
| 22 | lookup | `AddressLookupTab1e1111111111111111111111111` | no | NO | NO | NO | NO | NO | NO | NO |
| 23 | lz | `4Zmi8rE6TYbS2fVb5TS9yLFoAvHGwySRYPssvV9sNJqb` | no | AMB | AMB | AMB | AMB | AMB | AMB | AMB |
| 24 | lz | `EaDQN4gpKBApyfd4UPkjeuahenFzBtZbmwVeipbEf79o` | no | AMB | AMB | AMB | AMB | AMB | AMB | AMB |
| 25 | m0 | `mz2vDzjbQDUDXBH6FPF5s4odCJ4y8YLE5QWaZ8XdZ9Z` | no | NO | NO | NO | NO | NO | NO | NO |
| 26 | m0-portal | `mzp1q2j5Hr1QuLC3KFBCAUz5aUckT6qyuZKZ3WJnMmY` | no | NO | NO | NO | NO | NO | NO | NO |
| 27 | magicblock-delegation | `DELeGGvXpWV2fqJUhqcF5ZSYMS4JTLjteaAMARRSaeSh` | no | NO | NO | NO | NO | NO | NO | **YES** |
| 28 | magicblock-vrf | `Vrf1RNUjXmQGjmQrQLvJHs9SNkvDJEsRVFPkfSQUwGz` | no | NO | NO | NO | NO | NO | NO | **YES** |
| 29 | marinade-bonds | `vBoNdEvzMrSai7is21XgVYik65mqtaKXuSdMBJ1xkW4` | no | NO | NO | NO | NO | NO | NO | NO |
| 30 | ondo | `XzTT4XB8m7sLD2xi6snefSasaswsKCxx5Tifjondogm` | no | NO | NO | **YES** | NO | NO | NO | NO |
| 31 | orca-new | `iwhrLHdsgrvmnwU8GF2FSmyabSMjfHwFGJAX2ufJ3ZN` | no | NO | NO | NO | NO | NO | NO | NO |
| 32 | phoenix | `PhoeNiXZ8ByJGLkxNfZRnkUfjvmuYqLR89jjFHGqdXY` | no | NO | NO | NO | NO | NO | NO | NO |
| 33 | polymer | `CdvSq48QUukYuMczgZAVNZrwcHNshBdtqrjW26sQiGPs` | no | NO | NO | NO | **YES** | NO | NO | NO |
| 34 | privacy-cash | `9fhQBbumKEFuXtMBDw8AaQyAjCorLGJQiS3skWZdQyQD` | no | **YES** | **YES** | NO | NO | NO | NO | NO |
| 35 | pyth-gov | `pytcD8uUjPxSLMsNqoVnm9dXQw9tKJJf3CQnGwa8oL7` | no | NO | NO | NO | NO | NO | NO | NO |
| 36 | redpacket | `yoAKw22kCCCStCP5uJ9mkMa8NGjYdtnGgNDxBrv8kfe` | no | NO | NO | NO | NO | **YES** | NO | NO |
| 37 | scope | `HFn8GnPADiny6XqUoWE8uRPPxb29ikn4yTuPa9MF2fWJ` | no | NO | NO | NO | NO | NO | NO | NO |
| 38 | single-pool | `SVSPxpvHdN29nkVg9rPapPNDddN5DipNLRUFhyjFThE` | no | NO | NO | NO | NO | NO | NO | NO |
| 39 | squads-smart | `SMRTzfY6DfH5ik3TKiyLFfXexV8uSG3d2UksSCYdunG` | no | NO | NO | NO | NO | NO | NO | NO |
| 40 | squads-v3 | `SMPLecH534NA9acpos4G6x7uf3LWbCAwZQE9e8ZekMu` | no | NO | NO | NO | NO | NO | NO | NO |
| 41 | subscriptions | `De1egAFMkMWZSN5rYXRj9CAdheBamobVNubTsi9avR44` | no | NO | NO | NO | NO | NO | NO | NO |
| 42 | token-acl | `TACLkU6CiCdkQN2MjoyDkVg2yAH9zkxiHDsiztQ52TP` | no | NO | NO | NO | NO | NO | NO | NO |
| 43 | vector | `vector6ET6FCE7SuVSX4sySruk7LmVKbgrHKfGZMeny` | no | NO | NO | NO | NO | NO | NO | NO |
| 44 | vector-ed | `ed25519X8gRBz9c7nyELiDri7uNGYUdAVjQTAC1VijG` | no | NO | NO | NO | NO | NO | NO | **AMBIGUOUS** |
| 45 | vector-falcon | `Fa1con512JSkR6QYzxz7Sm3GVs6ETLwoSyexMSrMcHMb` | no | NO | NO | NO | NO | NO | NO | NO |
| 46 | vector-mldsa | `MLDSA44TaUaTDm3hyxNPM5JTq4ZnjVLeRKicWeXuWzA` | no | NO | NO | NO | NO | NO | NO | NO |
| 47 | wormhole-shim (verify-vaa) | `EFaNWErqAtVWufdNb7yofSHHfWFos843DFpu4JBw24at` | no | NO | NO | NO | **YES** | NO | NO | NO |
| 48 | wormhole-shim (post-message) | `EtZMZM22ViKMo4r5y4Anovs3wKQ2owUmDpjygnMMcdEX` | no | NO | NO | NO | NO | NO | NO | NO |

## Per-detector confirmed-positive summary (YES only; AMBIGUOUS excluded)

| Detector | # confirmed YES | Programs |
|---|---|---|
| BN254 (alt_bn128 / Groth16) | **1** | privacy-cash |
| Poseidon (sol_poseidon) | **1** | privacy-cash |
| secp256k1-precompile | **1** | ondo |
| secp256k1-recover | **4** | axelar-gateway, ccip-offramp, polymer, wormhole-shim (verify-vaa) |
| Ed25519-precompile | **2** | atomiq (swap), redpacket |
| secp256r1-precompile | **0** | — (not measured: no source-confirmed positive among the 48) |
| curve-ops (sol_curve_*) | **2** | magicblock-delegation, magicblock-vrf |

Detectors with at least one source-confirmed positive: BN254, Poseidon, secp256k1-precompile,
secp256k1-recover, Ed25519-precompile, curve-ops. **secp256r1-precompile has no confirmed positive in
this set** — it cannot be accuracy-measured here (a lone AMBIGUOUS, lz, is excluded).

## Evidence for every YES (file:line relative to `accuracy-sources/src/<repo@commit>/`, + basis)

**privacy-cash — BN254**
`Privacy-Cash__privacy-cash@06ce337de4/anchor/programs/zkcash/src/groth16.rs:33,96,101,139` —
imports `solana_bn254::prelude::{alt_bn128_addition, alt_bn128_multiplication, alt_bn128_pairing}`
and calls them in `prepare_inputs` / `verify_common` (Groth16 over BN254). Reached on-chain:
`.../src/lib.rs:262` and `:434` do `require!(verify_proof(...))` → `.../src/utils.rs:214,254` builds a
`Groth16Verifier` and calls `.verify()`.

**privacy-cash — Poseidon**
`Privacy-Cash__privacy-cash@06ce337de4/anchor/programs/zkcash/src/lib.rs:2,84,176,347,348,501,502` —
`use light_hasher::Poseidon;` and `MerkleTree::initialize::<Poseidon>` / `MerkleTree::append::<Poseidon>`
on the on-chain commitment tree (Poseidon-over-BN254 via light-hasher's `sol_poseidon` syscall).

**ondo — secp256k1-precompile**
`ondoprotocol__global-markets-solana@2fd4d437d2/programs/ondo-gm/src/utils/secp.rs:6,63,78` —
`use solana_sdk_ids::secp256k1_program;` `verify_secp256k1_ix(...)` loads the preceding top-level
instruction from the instructions sysvar and requires its program id == `secp256k1_program::id()`
(instruction-introspection of the secp256k1 sig precompile). Invoked at
`.../src/instructions/mod.rs:163` `verify_secp256k1_ix(instructions, &quote_hash, eth_address)?`.

**axelar-gateway — secp256k1-recover**
`axelarnetwork__axelar-amplifier-solana@3a1f2e7fa4/programs/solana-axelar-gateway/src/state/verification_session.rs:145-146`
— `solana_secp256k1_recover::secp256k1_recover(&hashed_message, *recovery_id, signature)` to recover a
verifier-set signer's pubkey.

**ccip-offramp — secp256k1-recover**
`smartcontractkit__chainlink-ccip@1f9fb0b2d9/chains/solana/contracts/programs/ccip-offramp/src/instructions/v1/ocr3base.rs:3,234`
— `use anchor_lang::solana_program::...secp256k1_recover::*;` and `let signer = secp256k1_recover(...)`
for OCR3 report signature verification.

**polymer — secp256k1-recover**
`polymerdao__solana-prover-contracts@v1.0.4/programs/polymer-prover/src/instructions/validate_event.rs:3,151`
— `use anchor_lang::solana_program::...secp256k1_recover::secp256k1_recover;` and
`match secp256k1_recover(&hash.0, recovery_id - 27, signature)` to recover the event signer.

**wormhole-shim (verify-vaa) — secp256k1-recover**
`wormhole-foundation__wormhole@28e2d01298/svm/wormhole-core-shims/programs/verify-vaa/src/lib.rs:291`
— `solana_program::secp256k1_recover::secp256k1_recover(...)` to recover Wormhole guardian signers.
(Analysed the `programs/verify-vaa` program crate; TABLE's folder is the thin
`anchor/interfaces/wormhole-verify-vaa-shim` CPI-interface crate that declares the id.)

**atomiq (swap) — Ed25519-precompile**
`atomiqlabs__atomiq-contracts-solana@fa3f146060/swaps/programs/swap-program/src/utils/signature.rs:3,18,31,35`
— `solana_program::ed25519_program::ID as ED25519_ID`; `verify_ed25519_ix` requires
`ix.program_id == ED25519_ID` and checks the serialized Ed25519Program instruction fields.
Invoked at `.../src/ixs/refund.rs:66,80` (loads the ed25519 verify ix from the instructions sysvar and
calls `verify_ed25519_ix`).

**redpacket — Ed25519-precompile**
`DimensionDev__solana-redpacket@23ed5c60a2/programs/solana-redpacket/src/lib.rs:327-328,529,531-545`
— account constrained to `anchor_lang::solana_program::ed25519_program::ID`;
`load_instruction_at_checked(current_index - 1, instruction_sysvar)` then parses
`Ed25519SignatureOffsets` to confirm the Ed25519 precompile verified the expected pubkey/msg.

**magicblock-delegation — curve-ops**
`magicblock-labs__delegation-program@b4594955a3/src/processor/utils/curve.rs:19` —
`pinocchio::syscalls::sol_curve_validate_point(0 /*Ed25519*/, key.as_array().as_ptr(), ...)` (the
`target_os="solana"` branch of `is_on_curve_fast`). Called in the processor at
`src/processor/fast/delegate.rs:153`, `delegate_with_actions.rs:155`, `request_undelegation.rs:69`.

**magicblock-vrf — curve-ops**
`magicblock-labs__solana-vrf@cacbdd8213/api/src/verify.rs:4-8,58,63,68,77,82,87,132` —
`solana_curve25519::{edwards::validate_edwards, ristretto::{add_ristretto, multiply_ristretto,
validate_ristretto}}` implement the VRF proof check. Reached by the deployed `program` crate:
`program/src/provide_randomness.rs:3,141` `use solana_vrf_api::verify::verify_vrf;` … `verify_vrf(...)`,
and `program/src/modify_oracles.rs:1,6` `validate_ristretto` / `is_on_curve`.

## Notes on AMBIGUOUS and on "looks-positive but NO" rows

- **token-2022 — curve-ops = AMBIGUOUS.** The `program` crate (processor) carries the confidential-
  transfer / confidential-mint-burn extensions: ElGamal **data types** (`PodElGamalCiphertext`,
  `PodElGamalPubkey`) and references to the external **ZK ElGamal Proof program**
  (`program/src/lib.rs:105-108` `check_zk_elgamal_proof_program_account` →
  `solana_zk_elgamal_proof_interface::id()`; proof **context** structs read in
  `.../extension/confidential_transfer/verify_proof.rs` and `.../confidential_mint_burn/verify_proof.rs`).
  It performs **no `sol_curve_*` syscall and no curve arithmetic of its own** — the actual curve work is
  done by the separate ZK ElGamal Proof program; token-2022 only reads already-verified proof context
  or introspects the proof instruction. A scanner keyed on `sol_curve_*` syscalls sees nothing here; one
  keyed on the embedded ZK-ElGamal-Proof program id would flag it. Hence AMBIGUOUS, not a clean YES.
  (Analysed `solana-program__token-2022@8867f751c0/program`; TABLE's folder is the `interface` crate.)
- **vector-ed — curve-ops = AMBIGUOUS; Ed25519-precompile = NO.** The deployed `program` crate verifies
  ed25519 **in-program** via `brine_ed25519::verify_strict(...)`
  (`blueshift-gg__vector-ed25519@11d3c4c811/program/src/lib.rs:39`; dep `brine-ed25519 = "1.0.0"`), **not**
  the native Ed25519 precompile — so Ed25519-precompile is NO. `brine-ed25519` performs ed25519
  verification using the Curve25519 syscalls, so the deployed bytecode almost certainly contains
  `sol_curve_*` (a curve-ops positive), but that primitive lives inside an **external crate not in the
  provided source trees**, so it cannot be cited from source → curve-ops AMBIGUOUS.
- **lz (both ids) = AMBIGUOUS (all cells).** The two ids are env-set at build time and appear nowhere in
  the source (`declare_id!(program_id_from_env!(...))`); `table.json` records only repo+folder, not a
  binary/crate name. The id→crate mapping therefore can't be established from the provided material.
  For reference, within the LayerZero-v2 Solana program set the **only** program using a listed
  primitive is **DVN** — `.../programs/programs/dvn/src/state/dvn_config.rs:2-3,120` calls
  `secp256k1_recover` (and `.../dvn/src/instructions/admin/invoke.rs:4` uses `SECP256K1_PUBLIC_KEY_LENGTH`).
  If either deployed id is the DVN program it is a secp256k1-recover positive; this could not be
  confirmed, so both rows stay AMBIGUOUS and out of the counts.
- **m0-portal — all NO.** `programs/wormhole-adapter` **delegates** guardian-signature verification by
  **CPI** to the verify-vaa shim: `.../src/instructions/receive_message.rs:9,106`
  `wormhole_verify_vaa_shim::cpi::verify_hash(...)`. Its own code only computes keccak digests
  (`receive_message.rs:101-102`, not a detector). No secp256k1/ed25519/curve call of its own.
- **scope — all NO.** `handler_refresh_pyth_lazer_price.rs` takes an `ed25519_instruction_index` and
  **CPIs to the external Pyth Lazer contract** (`pyth_lazer_solana_contract`, `.rs:3,58-81`,
  `create_pyth_lazer_verify_ix` + `invoke`); the ed25519 precompile introspection happens in the Pyth
  Lazer program, not in scope. Scope only passes the instructions sysvar through. Not an own-code use.
- **subscriptions — Ed25519-precompile NO.** `program/src/event_engine.rs:11,45`
  `const_crypto::ed25519::derive_program_address(...)` is compile-time PDA derivation, not a signature
  precompile call.
- **magicblock-delegation `dlp-api`** also has `ed25519_pubkey_to_x25519` / `encrypt_ed25519_recipient`
  (key-encryption helpers) and `const_crypto::ed25519` PDA derivation — none is the Ed25519 **precompile**;
  the only detector that fires for this program is curve-ops (via `sol_curve_validate_point`, above).

## Post-quantum programs (per brief: mark all seven NO unless own code also calls a listed primitive)

- **vector-mldsa** (`MLDSA44...`): ML-DSA-44 / FIPS 204 via `solana_ml_dsa::ml_dsa_44`
  (`blueshift-gg__vector-mldsa44@f6318722fb/program/src/lib.rs:28`), SHAKE128/256. No classical/quantum
  detector primitive → all seven NO.
- **vector-falcon** (`Fa1con512...`): Falcon-512 via `solana_falcon512`
  (`blueshift-gg__vector-falcon512@043574ddd9/program/src/lib.rs:11`), NTT-based. No listed primitive →
  all seven NO.
- (**vector-ed** is classical ed25519, handled above — not a PQ program.)
