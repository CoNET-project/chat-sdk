# 05. Hidden WebView crypto hosts

The native SDKs and shells run openpgp.js and ethers.js inside hidden WebViews
(`WKWebView` on iOS, `WebView` on Android) for OpenPGP and, as a fallback, for
signing. A hidden WebView is a separate process that the OS may reclaim at any
time, and nothing on screen shows that it died. Every silent failure in this
file came from forgetting that.

The browser SDK runs the same code in a Web Worker, which does not have this
problem.

## Lesson: a dead host fails silently and stays dead **[Confirmed]**

- **Symptom A (chat)**: an iPhone kept logging "listening" every 1–2 minutes (the
  sealed keepalive arrived), but no message appeared for minutes. After the app
  restarted, three messages arrived at once. In the same window, every dial
  logged that the pre-signed cancel could not be prepared.
- **Symptom B (call)**: after the app sat in the background for about 8 minutes,
  the next call connected with no sound in either direction. Channel ready, media
  frames and the pre-sealed hang-up all produced nothing, and the peer's hang-up
  could not reach the phone.
- **Root cause**: the OS reclaimed the WebView's content process. The wrapper
  object still existed and its `ready` flag was still true, so every later sign,
  encrypt or decrypt call failed. Decrypt failures were logged in one line and
  the message was dropped without an ACK. The node replays unacknowledged
  messages only on a new listen, and the connection itself was healthy, so
  nothing recovered until a restart. On Android, not handling a dead renderer
  kills the whole app process.
- **Rule**: every hidden crypto WebView must:
  1. Handle process death: `webViewWebContentProcessDidTerminate` on iOS,
     `onRenderProcessGone` on Android (return `true` so the app survives).
     Tear the WebView down and mark it not ready; rebuild on the next call.
  2. Treat "the page is gone" errors (process terminated, view invalidated,
     `openpgp` or `ethers` missing in the page) as a rebuild-and-retry-once
     condition.
  3. Have a watchdog (next lesson), because death is not always reported.
  4. Log failures with counts and milliseconds only. Never content or keys.
- **Verify**: background the app for 10+ minutes (or terminate the WebView
  process from a debug build), then send a message to it and place a call from
  it. Expect `host reset #n` in the log and normal delivery and audio.

## Lesson: after process death, a JS call may never call back **[Confirmed on a real WKWebView; device verification pending (RC3b)]**

- **Symptom**: with the content process killed through WebKit's private test
  hook, `callAsyncJavaScript` neither returned nor failed, and the "process
  terminated" delegate was not called. On a phone this matches calls where
  channel ready stayed "sending" forever and the in-flight media slots filled up.
- **Rule**: wrap every JS call in a watchdog, and judge **progress**, not single
  call duration:
  - Give each call a budget by kind: about 4 s for quick calls (sign, verify,
    address), and 5 s plus 3 s per MB for crypto (encrypt, decrypt, wrap). Warm
    real timings are milliseconds (sign 5–8 ms; encrypt 2 KB 2–4 ms, 1 MB about
    20 ms; decrypt 1 MB about 35 ms), so the budgets have 75–500× headroom.
  - When a budget expires, keep waiting if other calls on the same page have
    returned recently (the page is busy, not dead). Only when no call has
    returned for the whole budget, declare the page stuck, rebuild it (bump a
    generation number) and retry the call once.
  - Move every call still waiting on the old page to the new page at once.
    Discard late callbacks from an old generation, so each call completes once.
  - A hard cap (about 120 s) stops a call the page keeps skipping; give up with
    an error instead of looping.
  - A boot timeout (no `ready` within about 8 s) must also rebuild, not leave a
    "bootstrapped" flag set forever.
- **Tests worth keeping**: 40 queued 1 MB decrypts with budgets shrunk below the
  total run time cause zero rebuilds (queueing is not death); killing the
  process silently recovers the next encrypt in about one budget; five calls in
  flight at the kill all complete on the new page.

## Lesson: probe the host before the user needs it **[Pending device verification (RC3b)]**

- **Rule**: run a tiny JS liveness probe (at most every 2 s) on app foreground,
  on call-push wake, when ringing starts (before prebuilding channels) and when a
  dial starts. A failed probe rebuilds the host, moving the rebuild cost to
  before the user taps.

## Lesson: scan for every hidden WebView, not just the one that broke **[Confirmed]**

- **Symptom**: the chat SDK's host had been fixed, but a second hidden WebView in
  the iOS shell (used to encrypt media and control frames to relay keys) had no
  delegate, no watchdog and no failure log. It caused the silent calls.
- **Rule**: when you fix a host failure mode, search the whole app for other
  hidden WebViews and apply the same rules. Android's relay encryption is native
  (BouncyCastle) and not affected; the in-app browser on iOS still lacks a
  process-death handler (it shows a blank page until reload) and is a known
  follow-up.

## Lesson: a decrypt failure should reopen the listen **[Confirmed]**

- **Rule**: if an inbound message fails to decrypt for any reason other than "not
  for this key", reopen the listen (at most once every 30 s). B replays every
  unacknowledged message on the new listen, so a transient host failure costs a
  few seconds instead of losing messages until restart.

## Lesson: report "listening" only after the mailbox's sealed handshake **[Confirmed]**

- **Symptom**: the app claimed to be listening while its mailbox had no session
  for it, so messages and ringing receipts went nowhere.
- **Root cause**: "listening" was reported when the entry returned HTTP 200. That
  proves nothing about B. The mailbox handshake frame has no `ok` field and was
  being mistaken for a heartbeat.
- **Rule**: report listening only after opening B's sealed handshake frame,
  recognised by `kind: "mailbox"`.
- **Verify**: the SDK log shows the handshake before `listening`; the mailbox node
  shows a new mailbox session at the same moment.

## Lesson: never reuse a signed listen after the mailbox has answered **[Confirmed]**

- **Symptom**: after a stream dropped, the client reconnected with the same signed
  command on another entry; the node logged "listener offline" while the client
  believed it was listening.
- **Root cause**: the node removes pool entries by `wallet:instanceId` without
  checking identity, so the old socket's late close removed the new session.
- **Rule**: once a stream has received any sealed frame from B and then drops,
  build a new command (new `instanceId`, new `streamKey`) and reconnect within
  about 0.5 s. Reuse the same command on the next entry only when B never
  answered (no session can exist yet).
- **Note**: a node-side fix (identity check on remove, clear on half-close) was
  drafted and not adopted; nodes are unchanged and no TCP keepalive was added.
  Client rules carry the whole fix, so other client implementations must follow
  them too.

## Lesson: idle timeout must exceed the node's keepalive gap **[Confirmed]**

- **Rule**: B sends a sealed keepalive every 60–180 s at random. Native clients
  treat a stream as dead after 200 s without a frame; the browser uses 240 s. A
  120 s timeout cut healthy connections and caused reconnect churn.

## Lesson: on foreground, reopen a quiet listen **[Confirmed]**

- **Symptom**: after a few minutes in the background, the app came back, logged
  "listening" twice, and still received none of the messages sent meanwhile.
  Only a cold start delivered them.
- **Rule**: on resume, if the last sealed frame is more than 45 s old, force a new
  listen (new command) instead of trusting the "is listening" flag. B replays all
  unacknowledged messages. A healthy but quiet connection costs one extra
  reconnect, which is cheap because the SDK deduplicates.
- **Verify**: background for 2+ minutes while the peer sends several messages;
  all arrive within a few seconds of returning. Log
  `resume: mailbox quiet Ns; reopening the listen`.
