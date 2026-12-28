# Session notes: "Near-Zero Latency, Unlimited RPS: Run your own local RPC with Lantern" (Superteam Vietnam Build Station live broadcast, 2026-12-28)

Watched live on the Superteam Vietnam X broadcast (x.com/i/broadcasts/2WXdlqmKLrAPzW), 13:00–14:00 UTC; five frames
captured about every fifteen minutes (13:00, 13:15, 13:30, 13:45, 14:00 UTC). The speech was not transcribed, so
nothing spoken is quoted here. The speaker's handle shown on the closing slide is @HXUAN190.

## What the slides and demo showed
- Lantern is a **local Solana RPC** (docs fluxrpc.com/docs/lantern, download github.com/alphabatem/lantern-release). The
  headline claim (frame 13:15 UTC): **0.1–0.25 ms to read a cached account with no network hop**, and **75,000+ RPS on a
  laptop**. The slide's own footnote qualifies it: the latency is "typical" from the Lantern docs, and the RPS is from
  their own test on 24 December 2026 — getAccountInfo over 100 connections, p50 1.1 ms.
- A **live terminal demo** of running the local node (frame 13:30 UTC).
- A closing "Try it tonight" slide (frame 13:45 UTC): docs, the release download, a configurator (configurator.fluxrpc.com)
  and a Discord invite.
- Questions in the chat: which RPC methods Lantern supports (WebSockets, Yellowstone gRPC); whether it runs in the
  background or only fetches on a cache miss; when a small builder should move from a remote RPC to a local one; and what
  breaks first if the local node falls behind the chain.

## What it means for qready
qready reads a program's deployed bytecode from mainnet with a single read-only **getAccountInfo** call, through a
configurable RPC (the `--rpc` flag / `$QREADY_RPC`; the URL and the read slot are captured in `chain.py` and recorded in
each report's provenance). So qready is RPC-agnostic: pointing it at a local Lantern node would speed a **batch**
readiness scan (the 50–100 most-used programs) and keep the read slot current, **without any change to the scanner** —
the thing it reads and the finding it produces are unchanged.

The chat's own worry — "what breaks first if the local node falls behind the chain" — is the honest caveat: a local node
a block or two behind returns an older slot. That is exactly why qready stamps every finding with the real
`context.slot` the read answered at (see the 23 Dec provenance note), so a stale read is visible rather than silent.

No code change followed from this session; it is a performance option for our mainnet reads, recorded here for completeness.

Two frames from the broadcast, cropped to the stream: `2026-12-28-lantern-perf-1315Z.jpg` (the latency/RPS slide) and
`2026-12-28-lantern-try-tonight-1345Z.jpg` (the "Try it tonight" resources slide).
