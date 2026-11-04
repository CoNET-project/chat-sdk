# iOS platform lessons

Specific to the iOS SDK (`ConetChatSDK`) and the iOS app shell that embeds it.
Read the shared topics first; this file only adds what is different on iOS.

## CallKit and PushKit

### Lesson: send the accept at the answer action, start media at audio activation **[Confirmed]**

- **Symptom**: the callee took about 1 s after tapping Answer before the accept
  even started, and 2.3 s on a cold start.
- **Root cause**: the accept waited for CallKit's `didActivate` audio callback
  plus a short delay.
- **Rule**: in `CXAnswerCallAction`, open channels and send the accept right away
  (media deferred). At `didActivate`, only start capture and playback. Guard with
  an "accept started" flag so the accept is sent once; if it was not sent at the
  answer action, send it at activation.

### Lesson: preload the crypto host on a VoIP push **[Confirmed]**

- **Rule**: on a PushKit wake, call the OpenPGP host's `ensureReady` and let the
  entry pool start warming (with its on-disk cache of public node addresses, valid
  for about 30 minutes) before the user can tap Answer.

### Lesson: CallKit shows no custom avatar **[Rule]**

- **Rule**: the system call UI shows only the name you report. Do not try to pass
  an avatar through contacts or any lookup. In-app call screens use the local
  avatar and the short address capsule (see shared file 02).

### Lesson: the system ending an unanswered call is not the user declining **[Confirmed]**

- **Rule**: iOS ends an unanswered incoming call at about 60 s by itself, and the
  shell sees the same end action as a user decline. Record when each incoming
  call first rang; if it rang 55 s or more, send a timeout, not a reject (shared
  file 04).

### Lesson: one active call gate, and busy rejects must not wait for a local End **[Pending device verification (RC3b)]**

- **Root cause found**: busy rejects were queued and flushed only from the
  `CXEndCallAction` handler. When the other party hung up first, the call ended
  through `reportCall(endedAt:)`, no end action fired, and the queued busy reject
  was never sent (it went out on some later local End instead).
- **Rule**: send busy as soon as the offer is resolved. As a fallback, flush the
  queue whenever the active call clears and no CallKit call remains (check at
  0 s and again at 1.5 s).

### Lesson: one call reported twice must keep its first record **[Open]**

- **Symptom**: a call arrived about 10 s after the web page had reloaded (the app
  had just come back to the foreground). The incoming banner showed, but
  answering gave CallKit's "Call failed", the call was then handled as a decline,
  and the caller saw "Recipient declined". Calling again a moment later worked.
- **Root cause (from logs)**: the page and PushKit each reported the same call.
  The native dedupe judged the existing record stale, removed it and reported
  again, then joined the report already in flight. The banner stayed, but the
  native call table no longer had the call, so the answer action found nothing.
- **Rule**: dedupe must never drop the record of the first report while CallKit
  still shows that call. A second report of the same call ID joins the existing
  record.
- **Verify** (once fixed): reload the page, then ring the phone within 10 s and
  answer: the call connects.

## App shell launch screen

### Lesson: a fade that only runs on change misses a signal sent while hidden **[Confirmed]**

- **Symptom**: after a call that had cold-launched the app (PushKit, answered on
  the lock screen), the call screen slid away to the app icon on a plain screen
  and stayed there. It looked like a crash and restart, but no crash report
  existed, and the web page under it kept working (it received chat and answered
  a second call).
- **Root cause**: the shell keeps its launch splash out of the view tree while
  the call screen is shown, so the splash does not cover the call. The page
  finished loading during the call and the "remove splash" flag was set, but no
  splash view was present to observe the change. After the call the splash was
  inserted with the flag already true; `.onChange` does not fire for an initial
  value, and later handoff attempts were blocked by the "already removing" guard.
  Nothing could remove it short of killing the app.
- **Rule**: a view that animates out on a flag must also check the flag in
  `.onAppear`. When the call screen closes and the page has already rendered,
  finish the splash handoff there as well. Keep the splash if the page has not
  rendered yet.
- **Verify**: kill the app, ring it, answer on the lock screen, wait 15 s or
  more, hang up: the home page shows. Repeat with a banner answer, with the peer
  hanging up first, and with the app already running.

## Lock to End Call and the speaker

### Lesson: the side button ends a CallKit call, speaker or not **[Confirmed]**

- **Symptom**: pressing the side button while dialing ended the call, also with
  the speaker on (RC3b: `speaker reapplied … out=Speaker`, then the end).
- **Root cause**: "Lock to End Call" is on by default. Once the call's audio is
  active, the side button sends a system `CXEndCallAction` (the app did not
  request it: our breadcrumb shows `intentional=no`). The speaker does not prevent
  it. Locking before the call's audio activates only locks. An app cannot opt
  out; the user can (Settings → Accessibility → Touch → Prevent Lock to End Call).
- **Rule**: treat "lock" during a dial as two cases. If the button ended the call,
  the native dialer must post its pre-signed cancel (it does, without the page and
  without unlocking). If the phone locked and kept ringing, the ring-window timer
  and pre-signed timeout must still fire.
- **Connected calls too**: a connected call with audio on the receiver ended a few
  seconds after the answer when the user pressed the side button. The log had
  only the system end action (`intentional=no`) and no in-app hang-up entry, and
  the app correctly sent the hang-up to the peer. This is the system rule, the same
  as in the Phone app, not an app bug. Do not reject a system `CXEndCallAction`
  (failing it leaves CallKit and the app out of step).
- **Testing**: lock-screen tests on a connected call must turn on "Prevent Lock
  to End Call" first. Do not rely on the speaker: in the dialing case above the
  speaker was on and the call still ended. Headphones have not been tested.
- **Logging to add**: the audio output at the moment a call ends, a separate
  entry for the in-app hang-up button, and audio session interruptions, so the
  next report shows who ended the call without inference.
- **Verify**: dial, then press the side button: the peer stops ringing within
  about 1 s (`dialer cancel posted ok=yes`). To test ringing while locked, lock
  before the ringback starts, or turn on "Prevent Lock to End Call": the call keeps
  ringing until the 60 s native timeout.

### Lesson: `setCategory` and CallKit activation clear the speaker override **[Confirmed (RC3b)]**

- **Symptom**: tapping Speaker right after dialing showed the button as on, but
  ringback still came from the receiver, and locking the phone hung up.
- **Root cause**: `overrideOutputAudioPort(.speaker)` was applied once. Then the
  start-call action called `setCategory(.playAndRecord, mode: .voiceChat)` and
  CallKit activated the session; each of these resets the output override. The
  ringback player follows the current route.
- **Rule**: keep the desired speaker state in the model and re-apply the override
  after `didActivate` (and after any category change). Log the actual output port
  on every tap and re-apply.
- **Verify**: dial, tap Speaker immediately: logs `speaker tap on=true` then
  `speaker reapplied after activate out=Speaker`; ringback from the speaker.

## Timers

### Lesson: long `asyncAfter` delays coalesce by up to about 10% **[Confirmed; fix pending device verification (RC3b)]**

- **Symptom**: the caller's 60 s ring window ended 0.94–1.1 s late, leaving only
  about 1 s of margin before the callee's own backup.
- **Root cause**: `DispatchQueue.global().asyncAfter` with a 56–59 s delay; GCD
  coalesces long timers. Earlier, the timer ran on the main queue, which UI
  automation could block for another second.
- **Rule**: deadline-critical call timers use `DispatchSourceTimer` with the strict
  flag and a small leeway (about 20 ms), on a background queue, scheduled from the
  offer's `createdAt`.
- **Verify**: `ring window ended` within 0.1 s of `createdAt + 60 s`.

## Keyboard and viewport

### Lesson: close the keyboard before CallKit starts a call **[Confirmed]**

- **Symptom**: a phone locked during "Connecting…" was killed by the system; the
  callee rang for 60 s.
- **Root cause**: the chat text field had focus. On lock, iOS rebuilt the keyboard
  for the app snapshot on the main thread, under thermal pressure, and the
  scene-update watchdog (8BADF00D) killed the app before the native dialer had
  even attached.
- **Rule**:
  - Close the keyboard when preparing and when starting a system call. Show the
    call screen first, then close the keyboard on the next main-queue turn
    (closing first added about 200 ms to tap → call screen).
  - Attach the native dialer **before** asking CallKit to start, and answer the
    page with `callDialerStarted` / `callDialerFailed`. If CallKit refuses, post
    the ready native cancel, clear the dialer and close the screen.
  - Persist a minimal pending dial (IDs and ring end only). On relaunch, if the
    app died inside the ring window, seal and post `voice_end_v1` once the local
    signer is ready.
- **Verify**: `dial keyboard closed stage=prepare` after `prepared`; `dialer
  attach ok`; `callkit start ok`. No new crash reports after lock tests.

### Lesson: WKWebView does not shrink the layout viewport for the keyboard **[Fix for new messages confirmed; keyboard case pending]**

- **Symptom**: with the keyboard open, the chat header (back and call buttons) was
  pushed off the top of the screen.
- **Root cause**: the shell ignores the keyboard safe area, so WebKit pans the
  visual viewport instead of resizing the layout viewport; `position: fixed` bars
  anchored to the layout viewport move off screen.
- **Rule**: the page follows `window.visualViewport` (see
  `platform-typescript.md`); the shell does not resize the WebView for the
  keyboard on its own.

### Lesson: keep the Passwords bar off the chat composer **[Confirmed]**

- **Symptom**: with a saved password for the app's domain in iCloud Keychain, iOS
  offered it above the keyboard on the chat input. Return could pick it, Face ID
  followed, and the draft was cleared.
- **Root cause**: `autocomplete="off"` gives WebKit no text content type, so iOS
  falls back to heuristics, which decided this was a login field.
- **Rule**: message inputs use `autocomplete="one-time-code"` (WebKit maps it to
  the one-time-code content type, which keeps the Passwords bar away), a `name`
  with no login words, and the common password-manager ignore attributes.
  Side effect: right after an SMS code arrives, iOS may offer the code (tap only).
- **Verify**: on a phone with a saved password for the domain, focus the chat
  input: no Passwords or passkey controls appear.

## Hidden WKWebView hosts

- Both hosts (SDK `BeamioOpenPgpHost` and the shell's relay encryption host)
  follow shared file 05: navigation delegate, process-death rebuild, per-call
  watchdog, liveness probe on foreground, push wake, ringing and dial.
- iOS suspends a backgrounded app's WebView content processes often; assume the
  first crypto call after several minutes in the background meets a dead host.
- Calls into a dead content process can hang without any callback; only the
  watchdog catches that.

## Key custody and signing

- Wallet and PGP keys are stored in the Keychain with
  `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` (not synced) and wiped by
  `clearIdentity`. Push-woken listens after first unlock work; nothing is
  readable before first unlock.
- Native secp256k1 comes from an exact-pinned Swift package that links the
  bitcoin-core C library only (not the package's unstable Swift wrapper). Pin the
  exact version and commit in `Package.resolved`, review the license, and check
  that the archive passes App Store validation. Keccak reuses the SDK's native
  implementation.

## Tooling notes

- When the local machine lacks a simulator runtime for the current iOS version,
  unit tests that do not need UIKit can run by compiling the same source files
  into a small macOS Swift package; tests that need a real `WKWebView` also run on
  macOS. State in the report that the tests ran on macOS, not iOS.
- Prefer `xcrun devicectl` for installing, copying app container files and
  listing crash reports (`--domain-type systemCrashLogs`). Third-party device
  tools that create their own pairing can trigger "Trust This Computer?" and
  break `devicectl` until `CoreDeviceService` is restarted.
- `devicectl` needs the full Xcode developer directory selected, not the
  command-line tools.
- Debug deep links work only in Debug builds; QA builds rely on the QA flag and
  file-sharing for their logs.
- While a device hub shares an iPhone's screen, iOS shows no on-screen keyboard:
  tapping a text field gives it focus (UI tests can still type into it), but no
  keyboard appears, in every app (RC3b, iPhone SE). Stopping the screen share
  brings the keyboard back. Stop the hub's screen share before any
  keyboard-related check. The "Hardware Keyboard" row in Settings → General →
  Keyboard is listed either way, so it does not show this state.
