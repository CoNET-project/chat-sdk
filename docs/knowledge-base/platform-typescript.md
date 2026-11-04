# TypeScript and browser lessons

Specific to the TypeScript SDK (`@conet.project/chat-sdk`), its Web Worker
daemon, and web apps that use it in a browser or inside a native shell. Read the
shared topics first; this file only adds what is different here.

> Several copies of the TypeScript daemon exist (this repository, the copy
> vendored in the consumer web app, and copies in other products). Fixes landed
> in one copy have repeatedly been missing from the others. When you fix a wire
> or listen-health rule, list every copy and either port the fix or record that
> the copy is not maintained. See this repository's README for its current status.

## Worker daemon

### Lesson: keep crypto and the listen in the Worker **[Confirmed]**

- **Rule**: all inbound decryption, outbound encryption, signing and SSE handling
  run in the Worker; the main thread only posts commands and dispatches events.
  Keys live in Worker memory only and are never written to disk in the browser.
  The Worker has no "host process reclaimed" problem (shared file 05), but it
  must follow every other listen-health rule:
  - report listening only on the sealed mailbox handshake (`kind: "mailbox"`);
  - idle timeout 240 s;
  - after a stream that heard from the mailbox drops, abort and start a new
    listen with a new `instanceId` and `streamKey`.
- **Stream frames**: generate the 32-byte `streamKey` with WebCrypto and open each
  frame with `AES-GCM` (12-byte IV prefix, 16-byte tag suffix). Discard frames
  that do not open; there is no plaintext fallback.

### Lesson: warm the entry health cache in the background **[Confirmed]**

- **Symptom**: the health cache was passive; when fewer than two healthy entries
  remained, a send probed ten nodes on the spot (up to 4 s).
- **Rule**: while the Worker runs, top the cache up to about eight healthy entries
  every 20 s in the background. With one left, use it and refill in the
  background. Stop on pause or destroy. Relay picks also prefer nodes seen alive.

### Lesson: one entry at a time in the browser too **[Confirmed]**

- **Rule**: the page's direct send and the Worker's `postToEntries` share one
  serial routine (shared file 01). Voice frames already used a single entry and
  are unchanged. Presence and wake queries still go to several nodes in parallel;
  that is a known, accepted exception.

### Lesson: the browser callee sends the ringing receipt; the shell page does not **[Confirmed]**

- **Rule**: in a pure browser, the page sends `voice_call_ringing_v1` when it
  starts ringing. Inside a native shell, the shell sends it; a page that also
  sent one would produce duplicate receipts.

### Lesson: a browser in a call must answer busy **[Confirmed in unit tests]**

- **Rule**: register a probe for "am I in a call" with the incoming-call handler.
  When an offer from a verified caller arrives during a call, do not ring; record
  "Missed call · While on another call" and send a reject with
  `reason: "busy"`. Without a verified caller signature, send nothing.

### Lesson: QA relay allow-lists must reach the Worker **[Open in QA tooling]**

- **Symptom**: a QA build limited first relay picks to two canary relays, but a
  relay that did not answer within 6 s was replaced by a random node from the
  whole network.
- **Root cause**: the allow-list applied only to the page's first pick; the
  Worker's re-pick did not read it.
- **Rule**: pass QA-only relay restrictions to the Worker through its init
  parameters, and keep them out of production builds.

## Testing calls in a browser

### Lesson: use a synthetic audio stream when the browser has no microphone **[Confirmed]**

- **Symptom**: in an embedded or automated browser, `getUserMedia({ audio: true })`
  failed with `NotFoundError` and `enumerateDevices()` listed only
  `audiooutput`, so the call connected with no uplink.
- **Rule**: for automated tests, replace `getUserMedia` in the page (test harness
  only, never in source) with a stream from an `AudioContext` oscillator (for
  example 440 Hz through a `MediaStreamDestination`). Count
  `AudioBufferSourceNode.start` calls as evidence that received audio is played.
  This proves both directions carry data; it does not test a real microphone.
- **Verify**: the peer logs its first audio chunk and no idle reconnect; the
  browser's playback count grows steadily during the call.

### Lesson: check every request the page makes **[Confirmed]**

- **Rule**: in browser regression runs, capture the full network log and check
  privacy properties directly: one POST per message; `eth_call` with `from` only
  for the own private-key blob; no avatar URL requests during a call; no wallet
  in relay or mailbox logs.

## Pages inside native shells

### Lesson: release a pre-opened microphone on every exit path **[Open on the page side; Android shell gate pending device verification (Android 1.0.161)]**

- **Symptom**: on Android, the WebView kept the system microphone after calls
  (details in `platform-android.md`).
- **Root cause**: the page pre-opened the microphone with `getUserMedia` while a
  call rang and closed it only in its own answer and decline handlers. Once the
  native shell took over answer, decline and hang-up, none of those handlers ran.
- **Rule**: when the page opens a device for a call, it closes it on every way
  the call can end, including the paths owned by the shell: the incoming offer
  cleared or replaced, a native `callEnded` or decline event, the page hidden
  with no call, and a timeout a little longer than the ring window. Do not
  pre-open at all when the shell runs the call. When a code path moves from the
  page to the shell, check every resource the page used to release on that path.
- **Verify**: ring, then answer, decline or let the call time out through the
  shell; afterwards no `MediaStreamTrack` from the pre-open is still `live`.

## Viewport and inputs (also used inside the native shells)

### Lesson: follow the visual viewport when the keyboard opens **[Confirmed for incoming messages; keyboard case pending]**

- **Symptom**: on iOS (WKWebView and Safari) the chat header with the back and
  call buttons was pushed off screen when the keyboard opened.
- **Root cause**: WebKit does not shrink the layout viewport for the keyboard; it
  pans the visual viewport up. `position: fixed` bars anchored to the layout
  viewport move with it.
- **Rule**: while `visualViewport.height` is shorter than the layout viewport by
  at least about 80 px, move the page root to `visualViewport.offsetTop` with a
  `transform` and set its height to `visualViewport.height`. A transformed
  element becomes the containing block of its fixed descendants, so the header
  stays at the top of the visible area and the composer sits on the keyboard. Do
  nothing when the WebView already resizes the layout viewport. Use a dynamic
  visible-height variable instead of `100vh`.

### Lesson: message inputs must not look like login fields **[Confirmed]**

- **Rule**: chat and group message inputs use `autocomplete="one-time-code"`
  (not `off`), a `name` without words like user, login or email, and
  `data-1p-ignore`, `data-lpignore` and `data-form-type="other"` for third-party
  password managers. Keep a unit test that fails if any message input switches
  to `off` or a credential token. Details in `platform-ios.md`.

## Build and packaging

### Lesson: check that every file the build imports is tracked **[Confirmed]**

- **Symptom**: a released tree's tracked `dist/index.js` imported files that a
  nested `.gitignore` excluded, so a clean clone could not build.
- **Rule**: if `dist/` is committed, force-add every new output file, and test the
  package from a clean clone (or `npm pack` and install) before tagging.

### Lesson: use a compiler that can parse your dependencies **[Confirmed]**

- **Symptom**: `tsc --noEmit` "passed" while type errors existed.
- **Root cause**: an old TypeScript (4.9) hit TS5-only syntax in a dependency's
  declaration files. With syntax errors present, `tsc` skips semantic checking.
- **Rule**: type-check with the TypeScript version the dependencies require, and
  confirm with `--listFilesOnly` that the changed files are included.
