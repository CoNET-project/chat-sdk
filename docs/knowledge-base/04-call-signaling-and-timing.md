# 04. Call signaling and timing

All call control (ringing, accept, reject, busy, cancel, timeout, end) travels
as ordinary recipient-PGP chat messages through the peer's mailbox, because
every online client keeps its mailbox listen open, including while dialing,
ringing and in a call. Do not invent side channels (such as polling an offer
slot); when a listen cannot be up yet (process killed and woken by push), report
it rather than patching it with a new channel.

## Timeline at a glance

| From offer `createdAt` | Ringing receipt received | No receipt |
|---|---|---|
| when it arrives | show "Ringing…", wait for answer, reject or 60 s timeout | — |
| 8 s | — | show "Their phone may be restricting Beamio", keep ringing |
| 5 ringback cycles (20–30 s) | — | stop ringback, send cancel, show "Unreachable" for 2 s, close; record `unreachable` |
| 60 s | caller sends `voice_call_timeout_v1`; both sides record "Timed out" | (call already ended) |

## Lesson: the callee sends a ringing receipt **[Confirmed]**

- **Symptom**: the caller could not tell "phone is ringing" from "push was
  dropped on the device" (see [07-push-and-os-limits.md](07-push-and-os-limits.md)).
  The server cannot know either: FCM accepting a message does not mean the
  phone received it.
- **Rule**: as soon as the callee starts ringing (push wake, live offer, or the
  page reporting the call), it sends `voice_call_ringing_v1`
  `{ callId, sessionId, from, to, createdAt, timestamp }` to the caller's
  mailbox, `NoPush`, once per call (up to 2 attempts, never for its own dial or
  an ended call). The caller accepts it only if `callId` matches the call it is
  dialing (the `callId` is secret) and the recovered signer is the callee. The
  receipt is not stored in chat history.
- **Measured**: push → receipt at caller's mailbox median about 1.8–2.3 s, P95
  about 3.1 s, max about 3.2 s. The 8 s threshold leaves about 5 s of margin.
- **Verify**: caller log `ringing receipt received`; callee log
  `ringing receipt … ok=yes`; the mailbox shows `NoPush=true`.

## Lesson: a receipt can arrive before the dialer is attached **[Confirmed in browser; native guard added]**

- **Symptom**: the browser caller never showed "Ringing…" and never showed the
  8 s notice, although the receipt event fired about 1 s after dialing.
- **Root cause**: the UI effect that subscribed to receipts depended only on the
  call state. The state became "outgoing" before the offer (and its `callId`)
  existed, so the effect returned early and never re-ran.
- **Rule**: key the subscription on the call ID as well. Remember receipts that
  arrive with no matching dialer for a few minutes, and apply them when the
  dialer attaches. Reset the receipt state when the call ends so it cannot leak
  into the next call.
- **Verify**: browser caller shows "Ringing…" within about 1.4–2.8 s of dialing.

## Lesson: no receipt after five ringback cycles means Unreachable **[Pending device verification (RC3b)]**

- **Rule**: the caller must know the callee received the request. Without a
  receipt, after five ringback cycles the caller stops, sends the cancel, shows
  "Unreachable" for 2 s and records `unreachable` (a terminal "not connected"
  state that later `cancelled` or `ringing` updates cannot overwrite). A late
  receipt is ignored.
  - Browser and iOS ringback is 1 s on, 4 s off: 25 s.
  - Android uses the platform ringback tone, whose cadence follows the network
    (or SIM) country: 25 s in most countries, 30 s for 2-on/4-off countries,
    and 3- or 4-second cadences are raised to a 20 s floor. The result is
    clamped to 20–30 s.
- **Send the cancel once**: native shells post their pre-signed cancel and tell
  the page; the page only records. The page sends a cancel only if the shell had
  none ready. The 60 s timer then finds no call and does nothing.
- **Dependency**: this rule turns any receipt loss into a hung-up call. It must
  not ship before the listen-health fixes in
  [05-hidden-webview-hosts.md](05-hidden-webview-hosts.md), and every client must
  send receipts in the same release.
- **Verify**: callee force-stopped or powered off → caller shows Unreachable
  after 25 s (or the Android country value); normal callee → "Ringing…" and no
  hang-up.

## Lesson: the 60 s ring window is counted from the offer's `createdAt` **[Confirmed]**

- **Symptom**: on iOS the caller's timeout fired 2–3 s late, so the callee's own
  60 s backup sometimes ended first and both sides recorded the wrong reason.
- **Root cause**: the page-to-shell bridge forwarded only whitelisted fields and
  dropped `offerCreatedAt`, so the shell started counting when it received the
  dial. The timer also ran on the main queue, which UI automation could block
  for about 1 s.
- **Rule**: every timer in a call (ring window, Unreachable, receipt notice) is
  measured from the offer's `createdAt`, which must pass through every bridge.
  The caller sends exactly one `voice_call_timeout_v1`; when the page wakes up
  later and sees the shell already timed out, it records and does not send a
  second one.
- **Verify**: log `ring window ended` within 0.1 s of `createdAt + 60 s` (see the
  iOS timer lesson in `platform-ios.md`); the callee receives exactly one timeout.

### Lesson: a ring timeout must stop when the call is answered **[Confirmed]**

- **Symptom**: answered calls were cut at a fixed time after the dial: 70 s
  inside the native shells, 60 s in a browser. The cut came from the page itself
  (no input, no peer signal, no shell event before it), and the call was recorded
  as `timed_out`, with a `voice_call_timeout_v1` sent to the peer. When the ring
  window was shortened from 180 s to 60 s, a bug that had cut only calls longer
  than about three minutes started cutting ordinary calls.
- **Root cause**: the web app's ring-timeout effect depended only on the call
  state. The caller's state stays "outgoing" after the answer, and a callee who
  answers in the chat page reuses the caller's offer time, so the timer was never
  cleared and fired on both sides at the same moment.
- **Rule**:
  - A ring timeout covers the ringing phase only. Clear it on answer, and check
    again when it fires: if the page saw the answer, the call record says
    answered, or the shell marked the call answered, do nothing.
  - Apply the same check to every fallback timer that can end a call (invitation
    expiry, a browser "cannot connect" timer).
  - Do not use "a call screen is shown" as the answered signal; it is already
    true while dialing, so unanswered calls would never time out.
  - Keep the decision in a pure function with tests for caller and callee, in a
    browser and inside a shell.
- **Verify**: hold an answered call past 90 s in both directions (browser and
  phone); it ends only when someone hangs up. An unanswered call still ends at
  about 61 s with "Timed out".

### Lesson: a system-ended unanswered call is a timeout, not a reject **[Confirmed]**

- **Symptom**: when nobody answered, the iOS callee's system ended the call at
  60 s; the shell treated that as a user decline and sent a reject, so the caller
  recorded "Declined".
- **Rule**: if an incoming call has rung for 55 s or more when it ends without an
  answer, send `voice_call_timeout_v1` instead of a reject, and record
  `timed_out` on both sides.
- **Verify**: log `incoming ended callId=… as=timeout rang=60s`; caller record
  "Timed out".

## Lesson: pre-sign the cancel and the timeout, and re-sign them on a timer **[Confirmed]**

- **Symptom**: the caller's cancel had to be signed and encrypted at the moment
  the user tapped End, which was slow and impossible once the page was
  suspended. When it was pre-signed, the callee's record showed the call ending
  seconds before the user actually hung up.
- **Root cause**: the cancel's timestamp is the moment it was signed; the callee
  records the end time from it.
- **Rule**: the native dialer pre-builds signed, mailbox-wrapped `voice_end_v1`
  and timeout messages as soon as the dial starts, and re-signs them on a short
  interval so the embedded timestamp stays close to "now". With a 1 s interval
  the recorded end is at most about 2 s early. On End, post the freshest copy
  immediately (with the hedge described in
  [01-architecture.md](01-architecture.md)).
- **Measured**: post completes 0.2–0.6 s after End; `signedAgoMs` 0.1–1.9 s with a
  1 s interval (it was 2.7–3.5 s with a 2 s interval).
- **Verify**: log `dialer cancel posted … ms=N signedAgoMs=M`; callee record
  "Call cancelled" with an end time within 2 s of the real tap.

## Lesson: busy is a reject with `reason: "busy"`, sent immediately **[Records confirmed; immediate send pending device verification (RC3b)]**

- **Rule (wire)**: busy reuses `voice_call_reject_v1` with `reason` exactly
  `"busy"`; any other value is an ordinary decline. Only a caller whose offer
  signature verified receives it. The node sees an ordinary sealed chat message.
- **Rule (callee)**: when a new call arrives during a call, do not ring. Send the
  busy reject **as soon as the offer is resolved**, while the current call is
  still going, and record "Missed call · While on another call". No push, no
  extra decline.
- **Rule (caller)**: on busy, play about 3 s of busy tone, show "On another
  call", record "Call failed · On another call", then end.
- **Symptom that led to the "immediately" rule**: callers never heard the busy
  tone and rang for the full 60 s. The callee deferred the busy reject until its
  own call ended, because earlier code avoided creating a hidden crypto
  WebView during a call (creating one had once made the system drop the call
  banner). On iOS the deferred
  queue was flushed only on a local End action, so if the other party hung up
  first, the reject was never sent at all.
- **Fix direction**: the offer was already decrypted by the existing host, and
  native signing exists, so no new WebView is needed. If the offer is not yet
  resolved, queue it and send the moment it resolves; as a last resort, flush the
  queue when the own call ends (including when the peer hung up first).
- **Verify**: two devices in a call, a third dials one of them. The caller hears
  busy tone within 1–2 s; the callee's call is undisturbed. Logs
  `busy reject now` / `busy reject offer resolved; sending`.

## Lesson: call records must not overwrite each other in the wrong order **[Confirmed for busy and missed; browser caller records open]**

- **Rule**: terminal call states have priorities. `busy` and `unreachable` rank
  above the other terminal states, so a later `declined`, `cancelled`, `ended`,
  `timed_out` or `missed` cannot replace them, and an answered call can never
  become `busy`.
- **Missed vs cancelled**: a call that rang and was cancelled by the caller shows
  "Call cancelled"; a call the callee never saw ring (for example, push dropped
  while force-stopped) should read "Missed call" once the app opens. A call that
  replaced an earlier call from the same caller (same caller rang again while the
  first was still pending) ends the first as cancelled, without a busy check.
- **[Open]** In the browser, outgoing calls that were answered were sometimes
  recorded as "Call cancelled" or "Call ended" without duration; and a call the
  browser itself rejected was recorded as "Recipient declined".

## Lesson: measure the client, not the test harness **[Confirmed]**

- **Symptom**: UI automation reported 3.9–11 s from tapping Call to the call
  screen.
- **Root cause**: the harness time-stamped before it searched the accessibility
  tree for the button (1.5–4.3 s) and polled for the End button with full tree
  snapshots (1–5 s each). The app itself took 255–520 ms from touch to the
  native call screen.
- **Rule**: read latency from the app's own `[CallTiming]` trail (see
  [08-testing-and-release.md](08-testing-and-release.md)), keyed by dial ID. Treat
  harness numbers as an upper bound. In the harness, resolve element
  coordinates before starting the clock and tap by coordinate.
