# CoNET Chat call audit: caller privacy (4 November 2026)

**Question audited**: during a voice or video call, does any party that should
not know the caller learn who is calling?

**Short answer**: the call protocol itself does not leak the caller. The offer,
the call push, the accept, the four paid v3 channels, media chunks and call
control messages all keep the caller's identity inside the callee's
encryption, and every earlier privacy fix is still in place. The caller leaks
through three side channels outside the protocol: public RPC key lookups,
display-name lookups on the Beamio API, and the on-chain chat-history pointer.
Each of them lets one party (the RPC provider, the Beamio API, or anyone reading
the chain) pair the caller with the callee. Fixes for all three are designed and
are being implemented for the next release.

This was a read-only review. No code was changed for the audit. The only live
requests were public chain reads.

## Scope

| Component | Version reviewed |
|---|---|
| Web app (PWA) with the vendored TypeScript SDK | 0.52.927 |
| iOS SDK ([chat-sdk-ios](https://github.com/CoNET-project/chat-sdk-ios)) | 0.1.8 |
| Android SDK ([chat-sdk-android](https://github.com/CoNET-project/chat-sdk-android)) | 0.2.6 |
| iOS and Android app shells | as released with iOS 1.5.8 and Android 1.0.161 |
| Node software (CoNET-SI) | the version running on the whole fleet since 2 November 2026 |
| Call push sender (Beamio API) | current release |
| Chain reads | public CoNET RPC endpoints |

Observers considered: entry nodes, the caller's mailbox node, the callee's
mailbox node, voice relays, the push service and Apple / Google, RPC providers,
network observers, and the callee (who should learn who is calling, but nothing
more). Caller information considered: wallet address, PGP key or key ID, IP
address, device or push token, Beamio tag or display name, and any stable value
that links calls together.

Rules checked (from the [privacy rules](../knowledge-base/02-privacy-rules.md)
and the [whitepaper](https://gitbook.conet.network/applications/depin-chat-whitepaper.html)):
every delivery is encrypted only to the peer's PGP key, with the sender's wallet
and key inside that layer; every post goes through a random entry; no outer
command carries a signature that recovers the caller; channel chunks carry only
a locator; the caller picks its own relays; pushes never name the caller.

## Results by call stage

| Stage | What leaves the caller | Result |
|---|---|---|
| Look up the callee's keys | `searchKey(callee)` on the public RPC, no `from` | Leaks through IP pairing: **F3** |
| Offer (`voice_offer_store`, `push: 1`) | outer: call ID, ring ID, expiry, offer ciphertext encrypted to the callee; no caller field | Pass |
| Call push (VoIP, FCM, the plain "Incoming call" alert) | sent only by the callee's mailbox; payload: call ID, ring ID, callee wallet, expiry | Pass (no caller). Call ID: **F6** |
| Accept, reject, busy, timeout, ringing receipt | chat messages encrypted to the caller, wrapped to the caller's mailbox route key, random entry | Pass |
| v3 channels | `voice_listen` v3 signed by the temporary wallet; the payer is the callee's main wallet; the caller picks its own relays | Pass. Relays see the payer: accepted trade-off |
| Media chunks | `CVC2 ‖ locator ‖ MAC ‖ blob` | Pass |
| Cancel, hang up | pre-sealed chat messages and in-channel frames | Pass, but the native caller looks up the callee again: **F3** |
| Call records in chat | stored locally, then mirrored to encrypted history | Leaks through the history pointer: **F1** |
| Native mailbox listen | wallet-signed `mailbox_listen` to the user's own mailbox, sealed with `streamKey` | Pass (by design) |
| Incoming-call display | caller name lookup on the Beamio API | Leaks: **F2** |

What the callee learns beyond the caller's identity (informational, not
graded): a wallet signature over the offer and over every control message,
which proves to third parties that the call happened; the caller's mailbox node
(public on chain anyway); the key IDs and addresses of the caller's two relays;
the caller's video capabilities and claimed tag. The callee does not learn the
caller's IP address.

## Findings

Severity: High = one party can pair caller and callee on every call; Medium =
pairing in some cases; Low = no caller identity, or only when an internal state
is lost.

### F1. Call records publish who talks to whom on chain — High, confirmed (code review and public chain data)

- **Impact**: every call status change (dialing, ringing, connected, ended,
  missed) is written to the user's encrypted chat history. Each write uploads a
  fragment at once and moves the user's history pointer on chain. The registry
  event carries the owner address, a client timestamp in milliseconds and the
  record count. Caller and callee write within the same second, so anyone
  reading the chain can pair them. The history storage and pointer relay also see
  the client IP addresses. This affects every chat message, not only calls.
- **Evidence**: a read of about 40,000 recent blocks (1 to 4 November 2026)
  found 2,429 pointer updates from 8 owners. Pairs of different owners updating
  within 3 seconds of each other occurred 379 times, concentrated in 13 owner
  pairs; the most frequent pair did so 167 times.
- **Second problem found while fixing**: when two devices of the same user write
  history, one device can sign a pointer with a fresh nonce over an index that
  lacks the other device's records, and remove those records from the head.
- **Fix**:
  - Queue history records locally (encrypted on disk). Write to chain only when
    10 records are queued or 2 minutes have passed, whichever comes first, plus
    a random delay.
  - Stop writing the client time and record count on chain (pass the current
    on-chain values; the contract only requires them not to decrease).
  - Upload fragments only when the pointer is written, not per record.
  - Never write from the background; finish on the next foreground or start.
  - Read the nonce and the head pointer at the same block and use the nonce as a
    compare-and-swap. On failure, sync again, merge, and write again.
  - Remaining limit: time resolution drops from milliseconds to minutes; long
    term statistics may still pair heavy users. A full fix needs a contract that
    does not publish the owner in clear; that is not part of this release.
- **Status**: being implemented. **Target**: next release.

### F2. The Beamio API learns both parties at dial and ring time — High, confirmed (code review)

- **Impact**:
  - iOS caller: the native call screen looks up the callee's tag on the Beamio
    API (`search-users`, address in the URL query) twice per dial, without a
    local cache, from the caller's IP.
  - iOS callee: every incoming call looks up the caller's tag the same way, from
    the callee's IP.
  - Android and the web app look up only addresses missing from the local cache,
    which covers every first call from a stranger.
  - The same API sends the call push for the callee in the same second. It can
    therefore pair caller IP with callee wallet and callee IP with caller wallet,
    and the wallet addresses land in its access logs.
- **Fix**: a global name database in both native SDKs (`BeamioNameDb`: wallet to
  tag, display name, user PGP key, mailbox route key), encrypted on disk and
  shared by native code and the web app through one query interface (capability
  `names.v1`). Local first, remote as fallback.
  - Dialing reads only the local record, which is built when the conversation
    opens. No network request at dial time.
  - Incoming calls and answers use the caller's keys and mailbox route from the
    offer (covered by the caller's signature).
  - For a stranger, the app shows the claimed name first and fetches the tag,
    display name and avatar while the call rings.
  - Remote lookups are batched and de-duplicated, and each batch mixes in at
    least 3 cover addresses.
  - Later, once the `web3://` SDK is ready, the Beamio API and RPC will be
    reached through an entry node over `web3://`.
- **Status**: being implemented. **Target**: next release (`web3://` transport
  later).

### F3. The RPC provider learns caller IP, caller wallet and callee wallet at dial time — High, confirmed (code review)

- **Impact**:
  - The web app reads the caller's own route record (`searchKey(own wallet)`) on
    every dial, and reads `searchKey(callee)` when the local copy is missing.
  - The iOS shell reads `searchKey(callee)` when preparing the cancel, when
    picking relays after the accept, before hang-up and for entry exclusion,
    with a 10-minute in-memory cache.
  - The Android shell does the same with no cache: at least 3 lookups per call.
  - Removing `from` from `eth_call` (an earlier fix) hid the asker's wallet
    field, but the provider still sees one IP asking for both wallets within
    seconds.
- **Fix**: same name database as F2. Native code reuses the keys the web app
  already holds; dialing and answering never read the chain; the own-mailbox
  check runs at start and foreground return, with a random delay, decoupled from
  calls. Unavoidable lookups are batched with cover addresses, and later go
  through `web3://` via an entry.
- **Status**: being implemented. **Target**: next release.

### F4. Browser answer looks up the caller on the RPC — Medium, confirmed in the browser; suspected in the Android shell's in-page answer

- **Impact**: when the open conversation has no keys for the caller (a stranger
  or a first call), the browser answer path reads `searchKey(caller)` and then
  the callee's own record, although the offer already carries the caller's keys.
  The RPC provider sees the callee's IP asking for the caller's wallet.
- **Fix**: answer with `callerPgp` and `callerRoute` from the offer; remove the
  chain reads from the answer path (part of the name-database work).
- **Status**: planned. **Target**: next release.

### F5. Dialing re-binds push registration — Low, suspected

- **Impact**: after the offer is sent, the web app re-binds push. Normally an
  in-memory check skips the network call, but after a page reload or a push
  token invalidation the first dial registers the caller's wallet and device
  token with the push service at the moment of the call.
- **Fix**: bind push only at start, unlock and token change, never on the dial
  path.
- **Status**: planned. **Target**: next release.

### F6. The call ID appears outside the encryption — Low, confirmed (no caller identity)

- **Impact**: the call ID, described as secret in the v3 wire format, is sent in
  the outer `voice_offer_store` command and in the call push, so the callee's
  mailbox node, the push service and Apple / Google see it. Nothing uses the call
  ID as a key or credential, so it does not identify the caller, but it is an
  extra linkable value.
- **Fix**: use only the ring ID outside the encryption, or correct the
  specification.
- **Status**: to be decided.

### F7. Dead code that could reintroduce leaks — Informational, confirmed

- A web-app helper that would send both the caller and callee wallets to the
  push API has no callers (the API rejects it anyway).
- The native SDKs still contain the v1 voice-frame path, which nodes no longer
  accept.
- **Fix**: delete both. **Status**: planned. **Target**: next release.

### Related: the fragment-upload credential can be replayed — under investigation

The history storage accepts a fixed signature by the wallet over its own
address as the upload credential. Anyone who sees it once can upload fragments
as that wallet. **Status**: under investigation; fix to be decided.

## Known limitations not covered by this release

- **Presence queries** (`wallet_online_query`, `wallet_native_wake_query`) carry
  the asking wallet. Planned for `web3://`.
- **Native shells use plain HTTP to entries**, so a network observer sees the
  user's IP, the entry, the outer key ID (the callee's mailbox for an offer) and
  voice traffic timing.
- **Voice relays see the payer wallet**, which is the callee's main wallet in
  this release. Accepted trade-off; the format allows spreading payments over
  several wallets. An entry colluding with a relay could link the caller's IP to
  the callee's wallet.

## Earlier fixes re-checked (no regression)

| Fix | Result |
|---|---|
| Voice commands carry no wallet and no wallet signature | Holds (offer store, v3 listen, chunks; SDK opaque voice commands) |
| Offers only via the callee's mailbox; legacy wake fields ignored by nodes | Holds |
| Pushes never name the caller | Holds |
| Every delivery wrapped to the recipient's mailbox route key; entries exclude both mailboxes; no send without a route | Holds |
| Mailbox listen sealed with `streamKey` | Holds |
| Key lookups without `from` | Holds (IP pairing remains, see F3) |
| Rule 23: chunks carry only a locator | Holds |
| v3: temporary wallets made by the callee, one per channel; each side picks its own relays | Holds |

## Summary

| # | Finding | Observer | Severity | Status | Fix | Target |
|---|---|---|---|---|---|---|
| F1 | History pointer publishes owner and millisecond time per call record | anyone reading the chain; history storage and relay | High | Confirmed (code and chain data) | batch 10 records / 2 min + random delay; no client time or count on chain; deferred fragment upload; nonce compare-and-swap | Next release |
| F2 | Name lookups on the Beamio API at dial and ring time | Beamio API | High | Confirmed (code) | `BeamioNameDb`, local first, offer keys, batched lookups with 3+ cover addresses | Next release |
| F3 | RPC key lookups at dial time | RPC provider | High | Confirmed (code) | `BeamioNameDb`; no chain reads on the call path | Next release |
| F4 | Browser answer looks up the caller | RPC provider | Medium | Confirmed (browser); suspected (Android in-page answer) | answer with offer keys | Next release |
| F5 | Push re-bind on dial | push service | Low | Suspected | bind only at start, unlock, token change | Next release |
| F6 | Call ID outside the encryption | callee's mailbox, push service, Apple / Google | Low | Confirmed | ring ID only, or correct the spec | To be decided |
| F7 | Dead leaking code paths | none today | Info | Confirmed | delete | Next release |
| — | Replayable fragment-upload credential | history storage, anyone who sees it | — | Under investigation | to be decided | To be decided |
