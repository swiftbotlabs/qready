# Session notes: "Privacy on Solana with Helius" (Superteam Vietnam live broadcast, 2026-12-15, 12:30 UTC)

Watched live on the Superteam Vietnam X broadcast; frames captured from the stream at 12:31, 12:46, 13:01, 13:16 and
13:31 UTC. Two slide frames (cropped to the slide) are in this folder.

## What the session showed (from the slides)
- **Privacy Rings**: public balances on Solana next to private balances held in rings (one permissionless ring and
  custom rings).
- **Reading private state**: the wallet (1) fetches the encrypted state from an RPC provider and (2) decrypts it
  locally (`2026-12-15-helius-encrypted-state-1301Z.png`).
- **A private transfer in code**: a confidential transfer to a shielded address, a proof built on the client, then an
  instruction with input and output trees sent to the chain.
- Get started: on mainnet, helius.dev/privacy/docs.

## What we took from it for qready
qready reads a program's deployed bytecode. The session's second diagram made a blind spot plain: in a privacy system
the encryption that protects the private state runs in the wallet and the stored state is ciphertext, so the scheme
never appears in the on-chain program. A scan that only rates the on-chain verifier can call such a program "rated"
while the part a quantum computer would read later (every stored ciphertext) is not looked at.

## What we changed (commit "Mark privacy and proof systems whose encryption runs off-chain")
- New finding `QR-PRIVATE-STATE` (info, verdict unchanged): a BN254 pairing (proof verifier) or Ristretto arithmetic
  marks a likely privacy or proof system and says the off-chain encryption is not rated, with the question to ask the
  team (which scheme, and is a post-quantum key exchange such as ML-KEM planned).
- docs/THREAT_MODEL.md, "Off-chain parts": privacy systems added next to bridges and oracles.
- Test with positive controls (pairing; Ristretto arithmetic) and negative controls (BN254 addition only; Edwards
  arithmetic only). On mainnet: the Light system program and Token-2022 now carry the note; Squads v4 does not.
