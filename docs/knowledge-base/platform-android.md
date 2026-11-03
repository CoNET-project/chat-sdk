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
