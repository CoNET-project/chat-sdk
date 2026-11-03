# 01. Architecture: CoNET Chat on Layer Minus

Read this first. The later files assume these terms.

## Roles in one paragraph

Every user registers a **mailbox** (node B) on chain, in the AddressPGP
contract, together with their user PGP public key and B's route key. A sender
posts a message to a random **entry** node (A). A reads only the outer key ID,
routes the ciphertext to B without decrypting it, and B stores it until the
recipient acknowledges it. The recipient listens to its own mailbox through
another entry (C, never B), so B never sees the listener's IP. Pushes carry no
sender. Calls use the same mailboxes for signaling and separate relay nodes for
media (see [03-voice-v3.md](03-voice-v3.md)).

## Envelope layers

From inside out:

1. The payload JSON, signed by the sender's wallet (EIP-191). The receiver
   recovers the sender from this signature.
2. Encrypted to the **recipient's user PGP key**. The sender's wallet and PGP
   key exist only inside this layer.
3. Wrapped as mailbox work, `{ data: <armor>, NoPush?: true }`, encrypted to
   **B's route key**. The entry sees only B's key ID, which B shares with many
   users.
4. Wrapped to the chosen entry's route key for the hop.

### Lesson: wrap every delivery in the mailbox layer **[Confirmed]**

- **Symptom**: an audit showed that an entry could read the recipient's user key
  ID from the armor header, and that ID is public on chain. The entry learned
  "sender IP talks to this recipient".
- **Root cause**: the mailbox layer was optional and only used for some sends.
- **Rule**: every user-PGP delivery (messages, receipts, ACK-related messages,
  group messages, call control, offers) is wrapped to the recipient's mailbox
  route key. If the recipient's route key is unknown, look it up first. If it is
  still unknown, fail with `recipient_mailbox_unknown` and do not send.
- **Verify**: on the mailbox node, each delivery logs a mailbox-work unwrap
  before the inner key appears. In a captured request, the outer key ID equals
  B's route key and never the recipient's user key.

## One entry at a time

### Lesson: no parallel fan-out to several entries **[Confirmed]**

- **Symptom**: the browser posted each message to four entries at once, so four
  nodes saw the same sender IP and ciphertext.
- **Root cause**: an old latency optimisation (wave of four parallel posts).
- **Rule**: pick one healthy random entry, excluding both parties' mailboxes,
  post, and stop on success. Switch to the next entry only on an explicit
  failure:

  | Result | Treat as |
  |---|---|
  | Connection error, reset before response | failure, next entry |
  | HTTP non-2xx | failure, next entry |
  | HTTP 2xx with body `{"ok": false, ...}` (for example `no_route`) | failure, next entry |
  | HTTP 2xx, empty or other body | success |
  | Request sent, no response within the timeout | failure, next entry |

  Use about 8 s per attempt and at most 4 entries. Retrying after a timeout may
  deliver the same ciphertext twice; that is safe because B stores one copy per
  ciphertext and clients deduplicate by `sendId`.
- **Exception**: the native pre-signed call cancel keeps a hedge (a second entry
  starts if the first has not answered in about 0.6 s), because cancel is time
  critical and duplicates are ignored by `callId`.
- **Verify**: in the browser network log, one message produces one POST. On
  native, the SDK log shows one entry per attempt.

### Lesson: entries come from a pre-warmed pool **[Confirmed]**

- **Symptom**: a call cancel took 1.8 s on native, most of it spent probing
  random nodes before the actual POST. Voice listens and uplinks probed up to
  six nodes, up to 2 s each, every time.
- **Root cause**: `getRandomNode` probed on demand. A background pool existed
  but only one call path used it.
- **Rule**: random node picks return immediately from a background-warmed pool
  of probed healthy nodes, still applying the caller's exclusions (both
  mailboxes, this call's relays). Fall back to a live probe only when the pool
  is empty, and refill the pool at once. Report a failed entry to the pool so it
  is not handed out again. Probes carry no wallet and no signature. The pool runs
  only while the app is in the foreground, ringing, dialing or in a call.
- **Verify**: dial or send right after launch; the log shows a pool hit and no
  probe on the hot path.

## Sealed listen (`streamKey`)

The listener sends a wallet-signed `mailbox_listen` encrypted to B's route key,
through entry C. The command carries a fresh 32-byte `streamKey`. B seals every
frame it writes on that stream (handshake, offline replay, live messages,
keepalive, notifications) as `base64(iv[12] ‖ AES-256-GCM ciphertext ‖ tag[16])`,
with the JSON padded to a multiple of 256 bytes. A new random IV per frame,
because a reconnect may reuse the same key.

### Lesson: sealing depends only on the mailbox node, not on the entry **[Confirmed]**

- **Symptom**: after the fleet started moving to the sealed protocol, one test
  phone received only plain frames and dropped all of them. The first theory
  was that both the entry and the mailbox had to run the new node version.
- **Root cause**: the `streamKey` sits inside the layer encrypted to B. Entry C
  strips only its own hop layer and forwards the rest byte for byte, in both
  directions, old and new versions alike. Whether frames are sealed depends only
  on B. The phone's mailbox had been moved to an old node (see
  [06-mailbox-drift-and-route-registration.md](06-mailbox-drift-and-route-registration.md)).

  | Mailbox B | Entry C | Result |
  |---|---|---|
  | new | old | sealed frames, works |
  | new | new | works |
  | old | new | plain frames, all dropped |
  | old | old | plain frames, all dropped |

- **Rule**: when frames arrive unsealed, check which node is the listener's
  mailbox on chain first. Do not add entry-version gating.
- **Verify**: the SDK logs `mailbox frame not sealed; dropped` with only the
  length. Compare the account's on-chain route key with the node versions.

### Lesson: clients drop plain frames **[Confirmed]**

- **Rule**: a frame that does not open with the stream key is discarded and
  logged without content. Three undecryptable frames in a row trigger a new
  listen with a new key. There is no plaintext fallback; nodes that do not
  understand `streamKey` are not supported.

## `NoPush`

### Lesson: the node must honour `NoPush`, and store one copy per ciphertext **[Confirmed]**

- **Symptom**: delivery receipts and native-delivered offers triggered a chat
  push on the receiving phone.
- **Root cause**: a node refactor made the mailbox-work parser return only
  `data`, so `NoPush` never reached the push decision. Separately, the node did
  not deduplicate, so the same ciphertext posted twice was stored and pushed
  twice.
- **Rule**: receipts, ringing receipts, call accepts and other control messages
  that the peer receives on its live listen carry `NoPush: true`. The mailbox
  stores one copy per ciphertext hash and pushes at most once.
- **Note**: call end (`voice_end_v1`) and reject currently go with `NoPush`
  false, so a killed callee still gets woken to stop ringing. This was observed
  and left as is.
- **Verify**: the mailbox node logs `NoPush=true` and skips the push for
  receipts; posting the same armor twice yields one stored copy.

## `no_route`

### Lesson: an entry with no route answers `ok: false` **[Confirmed]**

- **Symptom**: a sender could get HTTP 200 from an entry that silently could not
  route the armor's key ID, and counted the message as sent.
- **Rule**: an entry that has no route for the outer key ID answers
  `{"ok": false, "error": "no_route"}`. Clients treat it as an explicit failure
  and move to the next entry.
- **Verify**: post to an entry with an unknown route key; expect the error body
  and a retry on another entry.

## Store before ACK

- B keeps every message until the recipient ACKs it by armor hash. The client
  stores (or hands to the page) before it ACKs. A new listen replays everything
  still unacknowledged. Many recovery rules in
  [05-hidden-webview-hosts.md](05-hidden-webview-hosts.md) rely on this: when in
  doubt, open a new listen and let B replay.

## One daemon, three implementations

- In native apps the chat SDK (the daemon) owns the mailbox listen, signing,
  sending and call control. The page (PWA) is UI. The PWA hands the wallet and
  PGP keys to the native SDK once; the SDK stores them in the Keychain or
  Keystore and wipes them on sign-out.
- In the browser the same daemon runs in a Web Worker, with keys in Worker
  memory only.
- Inside a native shell, the page sends through the native `send` command and
  requires `sent: true`. It does not post its own ciphertext.
- All three share one command surface, one call-signal classifier and one set
  of test vectors. When you change a wire rule, update the vectors in all three
  repositories in the same release.
