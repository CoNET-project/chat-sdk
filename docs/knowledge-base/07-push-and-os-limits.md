# 07. Push delivery and OS limits

Pushes only wake the app; messages and offers always come from the mailbox. So a
dropped push means "late", not "lost", for messages, and "missed" for calls.

## Lesson: Samsung force stop and deep sleep drop every FCM push on the device **[Confirmed]**

- **Symptom**: on a Samsung phone (One UI 9, Android 17), messages produced no
  notification and calls never rang. The server logged every push as sent.
- **Root cause**: FCM delivered the message to Google Play services on the phone.
  Play services then broadcast it to the app, and the system cancelled that
  broadcast (`result=CANCELLED`), so no app code ran at all.
  - Force stop puts the app in the "stopped" state; since Android 3.1 broadcasts
    exclude stopped packages unless the **sender** opts in, and Play services
    does not. Android 15 also cancels the app's pending intents on force stop.
  - Samsung "deep sleeping apps" behaves the same for pushes. It sets the
    background-restriction app-op (`RUN_ANY_IN_BACKGROUND: ignore`) but leaves
    the standby bucket at ACTIVE, so the bucket API cannot detect it.
  - The app cannot work around this at run time.

  | State | Chat push | Call push |
  |---|---|---|
  | Force stopped | dropped; messages arrive about 10 s after the user opens the app | dropped; call missed |
  | Deep sleeping | dropped; same as above | dropped; call missed |
  | Android "Restricted" battery setting | mostly delivered in 0.2–0.5 s, sometimes late (one push arrived 46 s late) | mostly rings |
  | Samsung "sleeping apps" | delivered | rings, foreground service allowed |
  | Normal kill (swipe away, process killed) | notification in about 0.3 s | rings in about 0.08 s |

- **Server side**: FCM's 200 only means "accepted". Only a receiver ack can show a
  drop per message, which is why the ringing receipt exists
  ([04-call-signaling-and-timing.md](04-call-signaling-and-timing.md)). The FCM
  Data API aggregates drops by day and label; add a fixed analytics label per
  push type (chat, call) so the numbers can be split.

## Lesson: detect the restriction and guide the user, nothing more **[Confirmed; force-stop false positive fixed, pending device verification (RC3b)]**

- **Rule**:
  - On every foreground, check `ActivityManager.isBackgroundRestricted()` and,
    on Android 15+, whether the last cold start followed a force stop.
  - If restricted: show a persistent banner ("Calls and messages may not reach
    you while Beamio is closed") with a Fix button. On Samsung, Fix opens the
    "Never auto sleeping apps" list directly (launch it with a new, cleared task,
    or an already-open Device care task shows the wrong list).
  - If force-stopped: show a one-time notice, dismissed per force-stop event.
  - The check cannot tell deep sleep (all pushes lost) from Restricted (most
    pushes arrive), so the wording says "may not".
- **Rejected, do not reintroduce**: asking for a battery-optimisation exemption
  (store policy does not accept it for chat apps), and keep-alive services or
  persistent notifications.
- **Evaluated, not adopted**: FCM notification messages with proxy display are
  shown by Play services during deep sleep (not after force stop, and never for
  calls). The project kept chat pushes unchanged.
- **Detection pitfalls** (see `platform-android.md` for details): on Android 17
  the cold-start record has pid 0, the newest exit record may belong to the
  WebView sandbox process, and `wasForceStopped()` can stay true on later normal
  launches. Confirm with the main process's own exit record.

## Lesson: iOS background modes `audio` and `voip` serve calls only **[Confirmed]**

- **Rule**: `voip` is for PushKit → CallKit incoming calls; `audio` is for
  in-call audio. There is no silent keep-alive audio and no other background
  audio. Apple's guidance is that CallKit apps declare both. Never describe VoIP
  as a keep-alive mechanism, and do not remove `audio` without a device test on a
  release-signed build, because call audio may stop when the app is backgrounded.

## Lesson: after the app exits, nothing keeps running **[Rule]**

- **Rule**: no persistent foreground service or notification on Android, and no
  extra background mode on iOS. The native SDK runs the mailbox listen only:
  in the foreground; while ringing after a call-push wake; and during a call,
  including with the screen locked. Messages received while no page is loaded
  stay as ciphertext until the page takes them, then they are ACKed.

## Lesson: pause the listen in the background, back off when offline **[Pending device verification (RC3b)]**

- **Symptom**: with a phone in the background and its network cut by the system,
  the chat listen retried about every 12 s, draining the battery.
- **Root cause**: the page paused the native module only on `pagehide`, which
  neither Android WebView nor WKWebView fires on Home. The retry interval was a
  fixed 6 s plus a connection attempt, with no back-off.
- **Rule** (in the SDK; shells only report foreground and background):

  | Situation | Behaviour |
  |---|---|
  | background, no call activity | pause after 10 s (room for an arriving call push or a dial in progress); no retries while paused |
  | background, ringing, dialing or in a call | keep the listen; pause as soon as the call ends |
  | woken by a call push | listen as before; pause after the call |
  | foreground | resume at once; retry at once if backing off; reopen if quiet for 45 s |
  | page asks to resume while in background | ignore, unless in a call |
  | offline | back off 2, 4, 8, 16 s, then every 30 s, with ±20% jitter; restart at 2 s once the mailbox answers; a stream that connected and then dropped still reopens after 0.5 s |
  | network returns | retry at once if backing off |

- **Verify**: background the app and cut the network: `app in the background`,
  then `idle paused` after 10 s, then no more listen attempts. Return: listening
  within a few seconds. Screen lock counts as background.

## Lesson: late pushes must not ring a finished call **[Confirmed on Android]**

- **Symptom**: a call push arrived 46 s late, after the caller had hung up; the
  phone rang for about 2 s until the mailbox's end message stopped it.
- **Root cause**: the push wake did not check the offer's expiry or look for an
  end signal before showing the incoming UI.
- **Rule**: a push wake checks the offer's `expiresAt` (and any end signal already
  in the mailbox) before ringing. An expired offer is recorded, not rung.
