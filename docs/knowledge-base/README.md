# CoNET Chat developer knowledge base

Lessons learned while building CoNET Chat (messages, voice and video calls) on
Layer Minus, across the TypeScript SDK, the iOS SDK and the Android SDK.

This is not a protocol specification and not a changelog. Each entry records
something that went wrong or almost went wrong, why, and the rule we now follow.
For the protocol itself, read the published documents listed at the end.

## How each entry is written

Every lesson uses the same four parts:

- **Symptom**: what a user, tester or log showed.
- **Root cause**: the mechanism, confirmed from code, logs or device tests.
- **Rule**: what every implementation must do now.
- **Verify**: how to check it, usually a log line, a test or a device step.

Status tags:

- **[Confirmed]**: verified on real devices or live nodes.
- **[Pending device verification (build)]**: the fix is written and unit-tested
  or compiled, but has not yet passed on a real device. The brackets name the
  test round or build that will verify it (for example RC3b, or Android
  1.0.161). Treat it as the intended rule, not as proven behaviour.
- **[Open]**: known problem, no fix agreed yet.

## Shared topics (all platforms)

| File | Topic |
|---|---|
| [01-architecture.md](01-architecture.md) | Chat on Layer Minus: mailbox and entry, recipient-PGP plus mailbox layer, one entry at a time, sealed `streamKey` listen, `NoPush`, `no_route` |
| [02-privacy-rules.md](02-privacy-rules.md) | Sender identity never leaks, key lookups without `from`, avatars from local cache only, no legacy compatibility |
| [03-voice-v3.md](03-voice-v3.md) | Voice v3: callee-paid four channels, each side picks its own relays, nodes only verify the payment signature, early channel ready with callee retry |
| [04-call-signaling-and-timing.md](04-call-signaling-and-timing.md) | Ringing receipt, Unreachable after five rings, 60 s ring window, ring timeouts stop on answer, pre-signed cancel and hang-up, busy, call records |
| [05-hidden-webview-hosts.md](05-hidden-webview-hosts.md) | Hidden crypto WebViews: silent failure after the OS reclaims them, watchdogs, rebuild and retry, "listening" only after the mailbox handshake |
| [06-mailbox-drift-and-route-registration.md](06-mailbox-drift-and-route-registration.md) | Never move a mailbox because a chain read failed; `regiestChatRoute` must be wallet-signed |
| [07-push-and-os-limits.md](07-push-and-os-limits.md) | Samsung force stop and deep sleep drop FCM, iOS background modes, nothing runs after the app exits, background listen pause |
| [08-testing-and-release.md](08-testing-and-release.md) | Device QA pitfalls, `[CallTiming]`, mailbox checks around every test, QA switches out of release builds, release order for hard cuts, fleet verification |

## Platform files

| File | Platform |
|---|---|
| [platform-typescript.md](platform-typescript.md) | TypeScript SDK, Web Worker daemon, browser and web apps inside native shells |
| [platform-ios.md](platform-ios.md) | iOS SDK ([CoNET-project/chat-sdk-ios](https://github.com/CoNET-project/chat-sdk-ios)) and the iOS app shell |
| [platform-android.md](platform-android.md) | Android SDK ([CoNET-project/chat-sdk-android](https://github.com/CoNET-project/chat-sdk-android)) and the Android app shell |

This repository holds the only copy of the knowledge base. The iOS and Android
SDK READMEs link here.

## Ground rules for editing this knowledge base

- Keep a single copy here. Do not copy these files into the iOS or Android
  SDK repositories; link to them instead.
- All files are in English.
- These repositories are public. Never write node addresses or numbers, server
  paths or service names, account names or tags, wallet keys, session keys,
  push credentials, message content or local machine paths. Name nodes by role
  only ("the callee's mailbox node", "a canary node").
- Write rules, not quotes. Do not name people.
- Only record confirmed conclusions. Mark anything not yet run on a device with
  the pending tag above.

## Security audits

- [2026-11-04: caller privacy in calls](../security/2026-11-04-caller-privacy-audit.md):
  the call protocol does not leak the caller; RPC key lookups, Beamio API name
  lookups and the on-chain history pointer do. Fixes and their status.

## Published references

- [CoNET Chat whitepaper](https://gitbook.conet.network/applications/depin-chat-whitepaper.html):
  roles, threat model, envelope layers, sealed listen, voice v3.
- [CoNET Chat developer guide](https://gitbook.conet.network/l0/chat-developer-guide.html):
  wire formats, samples, receipts, call control.
- [Layer Minus](https://gitbook.conet.network/l0/layer-minus.html) and
  [mailbox routing](https://gitbook.conet.network/l0/mailbox-routing.html):
  how entries and mailboxes route without decrypting.
