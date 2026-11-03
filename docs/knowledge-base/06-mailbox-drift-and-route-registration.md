# 06. Mailbox drift and route registration

A user's mailbox is whatever the AddressPGP contract says it is. Senders read it
from chain; the user listens on it. If a client re-registers a different mailbox
by accident, everyone follows the chain record to the new node, and the user may
end up on a node that cannot serve them. Treat any code path that writes the
route as dangerous.

## Lesson: a failed chain read must never move the mailbox **[Root cause confirmed; fix pending device verification (RC3b)]**

- **Symptom**: a test phone that had been locked for hours was unlocked; within
  minutes its mailbox on chain changed from a new-protocol node to a randomly
  chosen old node. From then on, every frame it received was plain and dropped.
  The same key was re-registered, only the route changed.
- **Root cause**: the page's chat initialisation treated "could not read my own
  record" the same as "I have no record". On a fresh unlock the network was not
  ready, the RPC read failed or timed out, and a fallback re-registered the
  current key on a **random** node. Nothing checked node health; the only trigger
  was the client's own read result. A related, worse path: on a new device with
  no local key, a failed read caused the client to **generate a new key** and
  register it, overwriting the user's real key, so all history became
  undecryptable.
- **Rule**:
  - Classify every own-record read as `error`, `empty` or `ok`. A timeout or RPC
    error is `error`, never `empty`. To tell them apart, note that `searchKey`
    returns an empty string (and does not revert) for an address that was never
    registered.
  - On `error`: register nothing. Keep listening on the current mailbox if one
    is known; otherwise do not listen and retry with back-off
    (2, 4, 8, 16, 30 s, then every 30 s).
  - Register only after a **successful** read shows: no record, a key mismatch,
    no route, or no private-key blob at all.
  - When registering, keep the existing mailbox: the chain route first, then the
    local current mailbox. Pick a random node only for a brand-new account that
    has neither.
  - A failed or undecryptable private-key blob read is never, on its own, a
    reason to register.
  - Generate a new key only after a successful read proves there is no usable
    key.
- **Known limit**: after a failed read the client keeps its current mailbox but
  does not re-check the chain until the next initialisation (cold start, page
  foreground, WebView rebuild, retry). If another device changed the route in the
  meantime, this device listens on the old one until then.
- **Verify**: the boot log line `own mailbox: <action> (<reason>)` should read
  `use-chain` normally and `keep-current` when unlocking on a weak network;
  `register` must not appear in that case.

## Lesson: `regiestChatRoute` must be signed by the wallet **[Code and tests done; API not deployed yet, pending (RC3b)]**

- **Symptom**: while investigating the drift above, it turned out that the route
  registration endpoint only checked field formats. Anyone could submit a wallet,
  key ID, armor and route key and have the operator pool rewrite **any** wallet's
  public key, private-key blob and mailbox: replace the public key to intercept
  messages, or move the mailbox to cut the user off.
- **Rule**: the request carries an EIP-191 `personal_sign` by the wallet itself
  over these lines joined by `\n`:

  ```
  Beamio regiestChatRoute
  wallet:<lowercase address>
  keyID:<keyID>
  publicKeyArmoredHash:<keccak256(utf8(publicKeyArmored))>
  encrypKeyArmoredHash:<keccak256(utf8(encrypKeyArmored))>
  routeKeyID:<routeKeyID>
  timestamp:<unix milliseconds>
  nonce:<32 hex characters, 0x-prefixed>
  ```

  Trim every string field before hashing and before writing to chain. The
  timestamp must be within 10 minutes of server time. Errors: malformed 400;
  missing, bad or expired signature 401; signer is not `wallet` 403; replayed
  nonce 409. The server remembers `wallet:nonce` until the request expires and
  releases the nonce if the chain transaction was never sent, so the same
  request can be retried.
- **Known limit**: the replay memory is in-process; a server restart clears it,
  so for 10 minutes after a restart a captured request signed by the owner in the
  last 10 minutes could be replayed. It can only re-apply what the owner signed.
- **Cross-implementation check**: extract the signing code from every caller and
  feed its output to the server's verifier in one test, plus a different-wallet
  signature that must fail.

## Lesson: ship the signed clients before the signed API **[Rule]**

- **Rule**: new clients send extra fields (`timestamp`, `nonce`, `signature`) that
  the old API ignores, so new clients work against the old API. The reverse is
  not true: an API that requires signatures rejects every old client. Release
  all clients first (web app, the web app embedded in native shells, every other
  product that registers routes), then deploy the API, then update the public
  developer documentation examples at the same time.
- **Consequence to accept**: after the API is deployed, an old client creating a
  new account cannot register, so others cannot find that account until it
  updates. Existing users are not affected; they do not register in normal use.

## Lesson: a call must not fail because one chain read failed **[Confirmed]**

- **Symptom**: dialing sometimes failed with "could not use your current Chat
  mailbox", most often right after the app returned to the foreground. In one
  run, 4 of 20 dials failed.
- **Root cause**: before dialing or answering, the page aligns its own mailbox
  with chain. One RPC read, no retry, no cache: a single slow read (about 5.7 s
  before failing) failed the call. The chat listen was alive and knew the
  mailbox the whole time.
- **Rule**: when a known mailbox exists (last successful read, cached per wallet
  as public route key and key ID only, or the one the live listen uses), wait at
  most about 1.5 s for chain; on timeout or failure use the known mailbox and
  refresh the cache when the late result arrives. Retry fully (3 attempts, 6 s
  each) only when no mailbox is known. Show a different message for each cause
  (network unreachable, mailbox not set up, node missing from the list, listen
  reconnecting).
- **Measured**: 0 failures in 20 and in 21 dials; the log showed
  `chain read slow; using known mailbox` twice.
