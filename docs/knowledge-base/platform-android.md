# Android platform lessons

Specific to the Android SDK (`network.conet:chat`) and the Android app shell
that embeds it. Read the shared topics first; this file only adds what is
different on Android.

## Native crypto

### Lesson: sign natively with the BouncyCastle you already ship **[Confirmed]**

- **Rule**: v3 channel signatures (temporary wallet address, payment signature,
  listen signature) are computed with BouncyCastle, which the app already bundles
  for OpenPGP: secp256k1, deterministic `k` (`HMacDSAKCalculator`, RFC 6979),
  `KeccakDigest`, low-s, `v` recovered from the public key, EIP-55 addresses. No
  new dependency. The WebView path stays as a fallback.
- **Verify**: JVM unit tests against vectors generated with ethers (several keys ×
  several messages, including non-ASCII text) match byte for byte; on device the
  log shows `v3 sign path=native`. Re-check the vectors on a minified release
  build (R8/ProGuard).

### Lesson: relay encryption is native, inbound chat decryption is not (yet) **[Confirmed; cause of slow decrypts not yet confirmed]**

- **Fact**: frames to voice relays are encrypted natively, so the iOS silent-call
  failure mode (shared file 05) does not occur on Android.
- **Symptom**: as a caller, about 4 in 10 accepts took 0.5–1.6 s to decrypt in the
  SDK's hidden WebView, against 6–44 ms normally.
- **Likely cause**: the hidden WebView is called and calls back on the main thread,
  which is busy building the call screen, Telecom state and ringback at that
  moment.
- **Rule for now**: log, for each inbound decrypt, the main-queue wait, JS time
  and delivery time separately (milliseconds only). Decide on native OpenPGP
  decryption once those numbers are in.

## Hidden WebView host

- Handle `onRenderProcessGone`: rebuild the host and return `true`. Without it,
  a dead renderer takes the whole app process down.
- When the host is rebuilt, fail in-flight calls with a `host_reset` error and
  retry once on the new host; do the same for a JS bridge timeout.
- The original 25 s JS timeout was too long to be useful on a call path; the iOS
  watchdog rules in shared file 05 are the target.

## Call UI, Telecom and notifications

### Lesson: the incoming notification loses its avatar when CallStyle is downgraded **[Open]**

- **Symptom**: after unlocking during an incoming call, the shade notification
  showed no caller avatar, while the full-screen and lock-screen UIs did.
- **Root cause (observed)**: the custom "Glass" incoming overlay replaces the
  system `CallStyle` notification with a downgraded one that does not carry the
  person icon.
- **Rule**: whichever notification style ends up shown, set the local avatar on
  it (never a network URL; see shared file 02) and check the shade after unlock,
  not only the lock screen.

### Lesson: foreground services only for calls **[Rule]**

- **Rule**: the call foreground service runs only while ringing, dialing or in a
  call. There is no keep-alive service or persistent notification after the app
  exits. A push-started foreground service is allowed even for apps in Samsung's
  "sleeping apps" list (logged as "Background started FGS: Allowed"); it is not
  possible after a force stop because no code runs.

### Lesson: cleaning up stale incoming UI must not stop a live call **[Pending device verification (Android 1.0.161)]**

- **Symptom**: every time the user went back from the in-call screen to the main
  activity during a call, the call foreground service and the ongoing-call
  notification were stopped. After that, leaving the app left the call process
  without a foreground service, where Samsung may freeze or kill it.
- **Root cause**: `MainActivity.onResume` cleans up incoming-call UI that is left
  over from an ended ring. The cleanup skipped only a call that was still
  ringing; for a connected call it still stopped the service and cleared every
  foreground-service notification.
- **Rule**: any cleanup of call UI, notifications or the call service first
  checks that no call is live (dialing, connected or on hold). Keep that check in
  one small policy class with unit tests.
- **Verify**: during a call, go to the main activity, then Home: the service and
  the ongoing-call notification stay, and the call continues.

### Lesson: a `phoneCall`-only foreground service loses the microphone in the background **[Pending device verification (Android 1.0.161)]**

- **Symptom**: on Android 14+, about 5 s after the app left the screen during a
  call, the system silenced its recording (log: `App op 27 missing, silencing
  record`), and the peer heard nothing until the app came back. This happened
  even while the call service was running.
- **Root cause**: the manifest declared `phoneCall|microphone`, but
  `startForeground` passed only the phone-call type. The phone-call type does not
  give the process background microphone access.
- **Rule**: post the call service with `phoneCall|microphone` when
  `RECORD_AUDIO` is granted. Android 14+ throws `SecurityException` when a
  microphone-type service starts from the background, so fall back to
  `phoneCall` (then `shortService`) there, and upgrade the type when the main or
  in-call activity resumes.
- **Verify**: during a call, go Home for 30 s; there is no `silencing record`
  line and the peer keeps hearing you.

### Lesson: an unlocked phone shows a full-screen intent as a small card **[Confirmed; in-app prompt pending device verification (Android 1.0.161)]**

- **Symptom**: a call arriving while the phone was unlocked and in use (for
  example on Settings) showed only the system heads-up card, while the same call
  on a locked phone opened the full-screen incoming page.
- **Root cause**: while the phone is in use, Android shows a full-screen intent
  as a heads-up; it opens full screen only when locked or with the screen off.
  The app's own fallback, starting the incoming activity from the background, is
  blocked on Android 10+ (stricter on 14+) unless an exemption applies. A
  foreground service or a self-managed `ConnectionService` is not an exemption;
  the "Appear on top" permission (`SYSTEM_ALERT_WINDOW`) is. A fresh install does
  not have it, and nothing in the app asked for it, so an earlier test that used
  an install with the permission granted had hidden the gap.
- **Rule**: explain the purpose in a short native dialog, then open the system
  overlay permission page. Ask once after full-screen intent access is in place,
  never during a ringing or live call, and again at most once a day only after a
  call actually fell back to the small card. Log the fallback reason
  (`SYSTEM_ALERT_WINDOW not granted`) so the next report can tell a missing
  permission from a code regression.
- **Verify**: on a fresh install with the permission granted, ring the phone
  while it shows Settings: the full-screen incoming page opens. Without it, the
  log shows the fallback and the prompt appears on the next app open.

### Lesson: returning to a call must not use `CLEAR_TOP` **[Pending device verification (Android 1.0.161)]**

- **Symptom**: during a native call, tapping the status-bar call pill (the
  ongoing-call notification) landed on the app's home page, with no way back to
  the call.
- **Root cause**: the notification's content intent opened the main activity with
  `FLAG_ACTIVITY_CLEAR_TOP`, which destroyed the in-call activity stacked above
  it. The main activity then asked the web page, which has no screen for a
  native call. The in-call model still said "presented", so the return bar,
  shown only when the call is live and not presented, stayed hidden.
- **Rule**: intents that return to a call use `NEW_TASK | SINGLE_TOP |
  REORDER_TO_FRONT`, never `CLEAR_TOP`. A live native call goes straight back to
  the native in-call activity. If that activity is destroyed during a call
  without the user minimizing it, count it as minimized (so the return bar shows)
  and leave the audio route unchanged.
- **Verify**: during a call, go to the home page, then tap the call pill and the
  call notification: each returns to the in-call screen with the speaker state
  unchanged.

### Lesson: a microphone the page opens while ringing must be closed on every path **[Root cause confirmed; native gate pending device verification (Android 1.0.161); page-side release open]**

- **Symptom**: after calls, other apps (camera, screen recording) reported the
  microphone as in use. `dumpsys audio` showed a WebView input stream (48 kHz
  float) still recording, silenced because the app was in the background; the
  native call recorders had all stopped.
- **Root cause**: on Android the web page opens the microphone with
  `getUserMedia` while an incoming call rings, to avoid a later failure after the
  audio mode changes. Only the page's own answer and decline paths close it. The
  native shell now answers, declines and ends calls, so the stream was never
  closed. The shell granted every WebView audio-capture request once
  `RECORD_AUDIO` was granted.
- **Rule**:
  - The shell grants the WebView microphone only while a connected call exists
    that the page itself runs. Ringing, idle and native calls are refused; camera
    requests are unaffected.
  - Native calls record with the shell's own `AudioRecord`.
  - Pages must release any microphone they pre-open on every exit path, with a
    timeout (see `platform-typescript.md`).
- **Verify**: after an answered call and after a declined call, `dumpsys audio`
  lists no active recording for the app.

### Lesson: create notification channels before the first cold-start push **[Open]**

- **Symptom**: a push that started the process cold was shown in Firebase's
  fallback channel, with a log that the app's chat channel had not been created.
- **Root cause**: the chat channel was created only by a bridge class that runs
  after the UI starts.
- **Rule**: create all notification channels in `Application.onCreate` (or the
  messaging service) so a cold push finds them.

### Lesson: tones follow the network country **[Confirmed]**

- **Rule**: ringback uses `ToneGenerator.TONE_SUP_RINGTONE` and busy uses
  `TONE_SUP_BUSY`. Their cadence follows the network country (falling back to the
  SIM country), like AOSP. Any rule counted in "rings" (for example Unreachable
  after five) must convert using that cadence and clamp (20–30 s), rather than
  assume one second on, four off.

## Background, process state and push

### Lesson: `pagehide` never fires on Home; track activities instead **[Pending device verification (RC3b)]**

- **Rule**: the shell registers `ActivityLifecycleCallbacks` and counts visible
  activities: 0 → background, 1 → foreground. A process started by a push with no
  activity within about 2 s reports background. The SDK pauses and backs off on
  that signal (shared file 07) and uses `registerDefaultNetworkCallback` to retry
  at once when the network returns. This needs `ACCESS_NETWORK_STATE`, a normal
  permission merged from the SDK manifest.

### Lesson: `ApplicationStartInfo` needs cross-checking **[Confirmed; latest fix pending device verification (RC3b)]**

- **Facts measured on Android 17 / One UI 9**:
  - A force stop leaves an exit record with reason `USER_REQUESTED`, sub-reason
    `FORCE STOP`, description starting with "stop"; swiping the app from recents
    is sub-reason `REMOVE TASK` and does **not** force-stop; a background kill is
    `KILL BACKGROUND`.
  - The cold-start record has `pid = 0`, so matching on `pid == myPid()` never
    succeeds.
  - The newest exit record for the package UID is often the WebView sandbox
    process, not the main process.
  - After one force stop, `wasForceStopped()` stayed `true` on later normal
    launcher cold starts; only push-started cold starts reported `false`.
- **Rule**: on Android 15+, take the newest `START_TYPE_COLD` record (pid 0 or
  own pid). If it says force-stopped, confirm with the newest **main-process**
  exit record (`processName` equals the package name, not this process) and only
  trust the start record when no exit record exists. Key the one-time notice by
  that exit record's timestamp. On Android 11–14, infer from the exit record
  alone.
- **Verify**: force stop then open → notice shown; `am kill` then open → no
  notice; dismiss, kill again, open → no notice.

### Lesson: `isBackgroundRestricted()` cannot tell deep sleep from Restricted **[Confirmed]**

| State | App-op `RUN_ANY_IN_BACKGROUND` | Standby bucket | `isBackgroundRestricted()` | Pushes |
|---|---|---|---|---|
| Optimised (default) | allow | 10 | false | delivered |
| Samsung sleeping apps | ignore | 45 or 10 | true | delivered |
| Restricted | ignore | 45 | true | mostly delivered |
| Samsung deep sleeping | ignore | 10 | true | all dropped |
| Unrestricted | allow | 5 | false | delivered |

- **Samsung deep links (One UI 9)**: Device care's app list takes an
  `activity_type` extra: 0 sleeping apps, 1 deep sleeping apps, 2 never auto
  sleeping apps. Launch with `FLAG_ACTIVITY_NEW_TASK | FLAG_ACTIVITY_CLEAR_TASK`,
  or an open Device care task shows its previous list. Adding the app to
  "never auto sleeping" also moves it from Restricted back to Optimised.

## Voice channel

- A relay move and a watchdog reconnect must share a generation-based gate
  (shared file 03). The race was found on Android; keep the gate in a small pure
  class with multi-threaded randomized tests.
- The pre-signed cancel is re-signed every 1 s (it was 2 s; the recorded end time
  was 2.7–3.5 s early).
- If the voice-channel hang-up fails or the peer relay is unknown, send
  `voice_end_v1` through the peer's mailbox **[Pending device verification
  (RC3b)]**. Use the caller key from the offer as callee, and the chain-looked-up
  callee key as caller; never your own offer's key.
- Media uplinks retry `target_voice_session_not_found` only until the first frame
  is accepted (shared file 03). With 10 frames in flight at 160 ms each, the
  window covers 1.6 s.

## Tooling notes

- Pushing a test web bundle into the app's files directory (`run-as`) and reading
  page state over WebView remote debugging both require a debuggable build;
  release builds must not be debuggable.
- `uiautomator` exposes a button and its text label as separate nodes; tap the
  button node ("End Call"), not the label ("End").
- Test phones with a short screen timeout lock and need a PIN; record any change
  to `screen_off_timeout` and restore the original value after testing.
- After a force stop, a "was force stopped" card shifts the conversation list;
  automation scripts should not force-stop between steps unless that is the test.
- `dumpsys notification` also counts historical records; use
  `cmd notification list` for what is currently posted.
- Samsung's built-in screen recorder is stopped by the system when a Telecom
  call starts. Record call tests over USB with `scrcpy` instead.
- `dumpsys audio` (its recording activity list) shows which app and which stream
  still hold the microphone; check it after every call test.
