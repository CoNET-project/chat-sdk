# 02. Privacy rules

CoNET Chat's core claim is relationship privacy: no node, RPC provider or
network observer should learn who talks to whom. Most bugs in this file did not
break encryption. They leaked the relationship through metadata.

## Rule 1: the sender's identity exists only inside the recipient's encryption

### Lesson: a signature on the outer command leaks the signer **[Confirmed]**

- **Symptom**: native voice commands had `walletAddress`, `from` and `to`
  removed, but still carried a wallet signature on the outer command.
- **Root cause**: anyone holding the signed bytes can run `ecrecover` and get the
  wallet back. Dropping the address field is not enough.
- **Rule**: the sender's wallet signature lives only inside the layer encrypted
  to the recipient's user PGP key (or to a key only the peer holds). Node-facing
  authentication must use credentials that do not reveal the sender: a secret
  session ID, a temporary wallet, or a payment signature by a payer the protocol
  accepts showing to the relay.
- **Verify**: grep relay and mailbox logs for the test wallets during a call or
  a message exchange; expect zero hits.

### Lesson: call offers go only to the callee's mailbox **[Confirmed]**

- **Symptom**: an old fallback relayed the call offer through the caller's own
  mailbox with a `targetWallet` field, so the caller's mailbox learned the
  callee.
- **Rule**: the only wake path is "ring on the callee's mailbox": the caller
  sends one `voice_offer_store` with `push: 1`, encrypted to the callee's
  mailbox route key, through a random entry. The callee's mailbox stores the
  offer, writes it to the callee's live listen and sends the call push. Nodes
  ignore legacy wake fields.
- **Verify**: the callee's mailbox answers `{ ok, delivered, pushed }`; the
  caller's own mailbox sees nothing for the call.

### Lesson: inbound identity comes from the signature **[Confirmed]**

- **Rule**: the sender of a message is the wallet recovered from the content
  signature. If a claimed `from` differs, keep the message under the signer and
  show a warning on that message. Do not trust or display the claimed value as
  the sender. Every call signal is accepted only if the recovered signer is the
  expected peer (for example, the caller accepts an accept, reject or busy only
  from the wallet it dialed).

## Rule 2: look up public keys without `from`

### Lesson: ethers sets `from` to the bound wallet **[Confirmed]**

- **Symptom**: the public RPC endpoint saw "own wallet + peer wallet + client IP"
  every time the app opened a conversation, sent a message or received one.
- **Root cause**: the `searchKey(peer)` call went through a contract bound to
  the user's wallet signer. ethers v6 then fills `eth_call.from` with the user's
  address. The contract's `searchKey` does not read `msg.sender`, so the field
  was useless and leaking.
- **Rule**: read public data (keys, routes) through a provider-only contract, so
  `eth_call` has no `from`. Only calls that by design read the caller's own data
  (the encrypted private-key blob, read by `msg.sender`) may use the wallet
  runner.
- **Verify**: intercept the provider's JSON-RPC sends in a test; across a full
  session, the only `eth_call` with a `from` is the own-blob read.
- **Related cleanup**: an older client copied the user's own PGP private key into
  every peer conversation record. Nothing read it, but it multiplied the copies.
  Strip such fields once at load and write back only if something changed.

## Rule 3: avatars come from the local cache only

### Lesson: the call UI must not fetch an avatar from the network **[Confirmed for the global incoming window and in-chat banner; one list card was found fetching]**

- **Symptom**: in a browser regression, the chat list's incoming-call card used a
  third-party avatar URL seeded with the caller's tag, while the full-screen
  incoming window and the in-conversation banner used a locally generated image.
- **Root cause**: the list card reused the generic list `Avatar` component, not
  the call-specific local avatar helper, and it also lacked the short address
  capsule.
- **Rule**:
  - Incoming-call UI (full screen, banner, list card, Android notification)
    uses only a locally generated or locally cached avatar. It never fetches an
    avatar URL while a call is ringing, because that request would tell a third
    party who is calling whom and when.
  - Show the caller's short address capsule (the first and last four hex digits
    of the wallet) next to the name, so a spoofed display name cannot impersonate a contact.
  - On iOS, CallKit's system UI shows no custom avatar (CallKit has no such
    field, and passing one through a contact lookup would leak). The in-app
    screens do show it.
  - For a caller who is not yet a contact, resolving the tag through the
    project's API is accepted. Do not add new lookups beyond that.
- **Verify**: in the browser, inspect every incoming-call surface: `<img src>`
  must be a `data:` or local URL. On native, ring while offline from the
  avatar host; the avatar still shows.

## Rule 4: no legacy compatibility

### Lesson: a compatibility path keeps the leak alive **[Confirmed]**

- **Symptom**: during the sealed-listen rollout, a temporary client mode accepted
  plain frames from old mailbox nodes, and a temporary node mode slowed old
  clients down instead of rejecting them.
- **Root cause**: every compatibility branch is a path where the old,
  leaking behaviour still works, and it doubles the test matrix.
- **Rule**: privacy changes ship without backward compatibility. Nodes reject
  old commands (`mailbox_listen` without `streamKey`, `voice_listen` without a
  valid v3 payment). Clients drop plain frames and have no old-shell send path.
  There is no forced-upgrade prompt; old builds simply stop working until the
  user updates. Plan the release order instead (see
  [08-testing-and-release.md](08-testing-and-release.md)).
- **Cost to plan for**: rejected old clients retry fast. One canary node saw about
  138 rejected listen attempts per minute from a single old client. That load
  appears on every node at once after a fleet cut.

## What each role may see (summary)

| Role | May see | Must not see |
|---|---|---|
| Entry A (sender side) | sender IP, B's route key ID, ciphertext size | recipient wallet or user key ID, sender wallet |
| Mailbox B | its own user, entry IPs, ciphertext, ACK hashes, listen membership | sender wallet, listener IP |
| Entry C (listener side) | listener IP, B's address, frame times and padded sizes | per-message key IDs, armor, wallets, `instanceId` |
| Voice relay | temporary wallets, payer wallet and payment signature, channel locator, padded blob sizes | caller or callee real wallets (unless the payer is one of them; accepted by design), media content |
| Push service | device token, generic notification | sender |
| RPC provider | lookups of public keys | who is looking (no `from`) |

Known and accepted gaps: presence queries (`wallet_online_query`,
`wallet_native_wake_query`) still carry the querier's wallet; this waits for a
protocol-level solution and must not be patched ad hoc. Native shells post over
plain HTTP to entries; the operator accepted this because the payload is
already layered ciphertext.

The 2026-11-04 audit found three side channels that break this table for the
RPC provider, the project's API and anyone reading the chain (key lookups and
name lookups at call time, and the on-chain history pointer). See
[the audit](../security/2026-11-04-caller-privacy-audit.md) for the findings and
the fixes planned for the next release.
